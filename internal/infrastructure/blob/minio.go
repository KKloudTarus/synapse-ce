// Package blob provides content-addressed artifact storage for the evidence vault
// a MinIO/S3 adapter for deployments and an in-memory store for dev/tests.
// Keys are the artifact's lowercase-hex SHA-256, so identical content dedups and
// the stored bytes stay verifiable against the evidence chain.
package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Config configures the MinIO/S3 blob store.
type Config struct {
	Endpoint  string // host:port (no scheme)
	AccessKey string
	SecretKey string
	Bucket    string
	UseSSL    bool
}

// ObjectMetadata is integrity metadata derived from an object. SHA256 is never
// inferred from an object key or trusted solely from object metadata.
type ObjectMetadata = ports.ObjectMetadata

// ReadOnlyMinIO exposes only restore-verification operations. It intentionally
// has no Put method so a restore caller cannot obtain write capability.
type ReadOnlyMinIO struct {
	client *minio.Client
	bucket string
}

// MinIO is an S3-compatible content-addressed BlobStore.
type MinIO struct {
	client *minio.Client
	bucket string
}

var _ ports.BlobStore = (*MinIO)(nil)
var _ ports.ObjectStore = (*MinIO)(nil)
var _ ports.RestoreBlobReader = (*ReadOnlyMinIO)(nil)

// NewMinIO connects to the object store and ensures the bucket exists.
func NewMinIO(ctx context.Context, cfg Config) (*MinIO, error) {
	client, err := newClient(cfg)
	if err != nil {
		return nil, err
	}
	exists, err := client.BucketExists(ctx, cfg.Bucket)
	if err != nil {
		return nil, fmt.Errorf("minio bucket check: %w", err)
	}
	if !exists {
		if err := client.MakeBucket(ctx, cfg.Bucket, minio.MakeBucketOptions{}); err != nil {
			return nil, fmt.Errorf("minio make bucket: %w", err)
		}
	}
	return &MinIO{client: client, bucket: cfg.Bucket}, nil
}

// NewReadOnlyMinIO connects to an existing object store without creating or
// modifying the bucket. Its result is capability-constrained to read-only
// verification methods for future restore ports.
func NewReadOnlyMinIO(ctx context.Context, cfg Config) (*ReadOnlyMinIO, error) {
	client, err := newClient(cfg)
	if err != nil {
		return nil, err
	}
	exists, err := client.BucketExists(ctx, cfg.Bucket)
	if err != nil {
		return nil, fmt.Errorf("minio bucket check: %w", err)
	}
	if !exists {
		return nil, fmt.Errorf("minio bucket check: bucket is missing")
	}
	return &ReadOnlyMinIO{client: client, bucket: cfg.Bucket}, nil
}

func newClient(cfg Config) (*minio.Client, error) {
	if cfg.Endpoint == "" || cfg.Bucket == "" {
		return nil, fmt.Errorf("%w: blob store requires endpoint and bucket", shared.ErrValidation)
	}
	if (cfg.AccessKey == "") != (cfg.SecretKey == "") {
		return nil, fmt.Errorf("%w: blob access and secret keys must be set together", shared.ErrValidation)
	}
	creds := credentials.NewStaticV4(cfg.AccessKey, cfg.SecretKey, "")
	if cfg.AccessKey == "" {
		// NewIAM follows the AWS container, web-identity, and EC2 metadata credential
		// paths, so the same runtime supports EKS IRSA and EC2 instance profiles.
		creds = credentials.NewIAM("")
	}
	client, err := minio.New(cfg.Endpoint, &minio.Options{
		Creds:  creds,
		Secure: cfg.UseSSL,
	})
	if err != nil {
		return nil, fmt.Errorf("minio client: %w", err)
	}
	return client, nil
}

// Put stores data under the content-addressed key. Idempotent: re-putting the same
// content-addressed key is a harmless overwrite of identical bytes. (Object
// retention/immutability is a deployment-side concern.)
func (m *MinIO) Put(ctx context.Context, key string, data []byte) error {
	if _, err := m.client.PutObject(ctx, m.bucket, key, bytes.NewReader(data), int64(len(data)),
		minio.PutObjectOptions{ContentType: "application/octet-stream"}); err != nil {
		return fmt.Errorf("put artifact: %w", err)
	}
	return nil
}

// Get returns the bytes stored under key (shared.ErrNotFound if absent).
func (m *MinIO) Get(ctx context.Context, key string) ([]byte, error) {
	return get(m.client, ctx, m.bucket, key)
}

var _ ports.ObjectLister = (*MinIO)(nil)
var _ ports.ObjectCreator = (*MinIO)(nil)

// CreateObject stores the object only if the key is unused (If-None-Match: *).
func (m *MinIO) CreateObject(ctx context.Context, key string, src io.Reader, size int64) error {
	if size < 0 {
		return fmt.Errorf("object size must not be negative")
	}
	opts := minio.PutObjectOptions{ContentType: "application/octet-stream"}
	opts.SetMatchETagExcept("*")
	if _, err := m.client.PutObject(ctx, m.bucket, key, src, size, opts); err != nil {
		// PreconditionFailed when the key exists; ConditionalRequestConflict (409) when another conditional
		// write to the key is in flight. Either way this writer did not create it.
		if code := minio.ToErrorResponse(err).Code; code == "PreconditionFailed" || code == "ConditionalRequestConflict" {
			return shared.ErrConflict
		}
		return fmt.Errorf("create object: %w", err)
	}
	return nil
}

// ListObjects returns the objects under prefix in key order.
func (m *MinIO) ListObjects(ctx context.Context, prefix string) ([]ports.ObjectInfo, error) {
	out := make([]ports.ObjectInfo, 0)
	for object := range m.client.ListObjects(ctx, m.bucket, minio.ListObjectsOptions{Prefix: prefix, Recursive: true}) {
		if object.Err != nil {
			return nil, fmt.Errorf("list objects: %w", object.Err)
		}
		out = append(out, ports.ObjectInfo{Key: object.Key, Size: object.Size, Modified: object.LastModified.UTC()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

var _ ports.ObjectWalker = (*MinIO)(nil)

// WalkObjects streams the bucket listing, which S3 returns in key order, one object at a time.
func (m *MinIO) WalkObjects(ctx context.Context, prefix, startAfter string, fn func(ports.ObjectInfo) error) error {
	ctx, cancel := context.WithCancel(ctx)
	objects := m.client.ListObjects(ctx, m.bucket, minio.ListObjectsOptions{Prefix: prefix, StartAfter: startAfter, Recursive: true})
	defer func() {
		// The listing goroutine sends its final error on a full channel without a select, so a walk that
		// ends early must cancel and then read the channel until it closes, or the goroutine leaks. The
		// cancel stops the request in flight, so the drain reads at most a buffered object and that error.
		cancel()
		for range objects {
		}
	}()
	for object := range objects {
		if object.Err != nil {
			return fmt.Errorf("list objects: %w", object.Err)
		}
		// The listing goroutine may already hold the next object when the context is canceled, so a
		// canceled walk stops here rather than calling fn once more.
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fn(ports.ObjectInfo{Key: object.Key, Size: object.Size, Modified: object.LastModified.UTC()}); err != nil {
			return err
		}
	}
	return ctx.Err()
}

var _ ports.ObjectBatchDeleter = (*MinIO)(nil)

// DeleteObjects removes keys with S3 multi-object delete, up to 1000 keys per request, and returns every
// key's failure.
func (m *MinIO) DeleteObjects(ctx context.Context, keys []string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	objects := make(chan minio.ObjectInfo)
	go func() {
		defer close(objects)
		for _, key := range keys {
			select {
			case objects <- minio.ObjectInfo{Key: key}:
			case <-ctx.Done():
				return
			}
		}
	}()
	var errs []error
	for failure := range m.client.RemoveObjects(ctx, m.bucket, objects, minio.RemoveObjectsOptions{}) {
		errs = append(errs, fmt.Errorf("delete object %s: %w", failure.ObjectName, failure.Err))
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	return ctx.Err()
}

func (m *MinIO) PutObject(ctx context.Context, key string, src io.Reader, size int64) error {
	if size < 0 {
		return fmt.Errorf("object size must not be negative")
	}
	if _, err := m.client.PutObject(ctx, m.bucket, key, src, size, minio.PutObjectOptions{ContentType: "application/octet-stream"}); err != nil {
		return fmt.Errorf("put object: %w", err)
	}
	return nil
}

func (m *MinIO) OpenObject(ctx context.Context, key string) (io.ReadCloser, error) {
	if _, err := m.client.StatObject(ctx, m.bucket, key, minio.StatObjectOptions{}); err != nil {
		return nil, minioGetError("stat object", err)
	}
	obj, err := m.client.GetObject(ctx, m.bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, minioGetError("get object", err)
	}
	return obj, nil
}

func (m *MinIO) DeleteObject(ctx context.Context, key string) error {
	if err := m.client.RemoveObject(ctx, m.bucket, key, minio.RemoveObjectOptions{}); err != nil {
		return fmt.Errorf("delete object: %w", err)
	}
	return nil
}

// Stat reads and hashes the object so metadata-less legacy objects are verified
// securely. Object contents never appear in errors or logs.
func (m *ReadOnlyMinIO) Stat(ctx context.Context, key string) (ObjectMetadata, error) {
	return stat(m.client, ctx, m.bucket, key)
}

// Verify hashes object content and compares it to expected without exposing the
// object's bytes to the restore caller.
func (m *ReadOnlyMinIO) Verify(ctx context.Context, key, expected string) error {
	return verify(m.client, ctx, m.bucket, key, expected)
}

func get(client *minio.Client, ctx context.Context, bucket, key string) ([]byte, error) {
	obj, err := client.GetObject(ctx, bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, minioGetError("get artifact", err)
	}
	defer func() { _ = obj.Close() }()
	data, err := io.ReadAll(obj)
	if err != nil {
		return nil, minioGetError("read artifact", err)
	}
	return data, nil
}

func stat(client *minio.Client, ctx context.Context, bucket, key string) (ObjectMetadata, error) {
	obj, err := client.GetObject(ctx, bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return ObjectMetadata{}, minioGetError("get artifact", err)
	}
	defer func() { _ = obj.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, obj); err != nil {
		return ObjectMetadata{}, minioGetError("verify artifact", err)
	}
	return ObjectMetadata{SHA256: hex.EncodeToString(hash.Sum(nil))}, nil
}

func verify(client *minio.Client, ctx context.Context, bucket, key, expected string) error {
	obj, err := client.GetObject(ctx, bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return minioGetError("get artifact", err)
	}
	defer func() { _ = obj.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, obj); err != nil {
		return minioGetError("verify artifact", err)
	}
	if hex.EncodeToString(hash.Sum(nil)) != expected {
		return fmt.Errorf("artifact checksum does not match expected SHA-256")
	}
	return nil
}

func minioGetError(operation string, err error) error {
	code := minio.ToErrorResponse(err).Code
	if code == "NoSuchKey" || code == "NoSuchObject" {
		return shared.ErrNotFound
	}
	return fmt.Errorf("%s: %w", operation, err)
}

// CheckReady verifies that the configured evidence bucket remains reachable. It performs no object
// reads or writes and is safe to call from the unauthenticated readiness endpoint.
func (m *MinIO) CheckReady(ctx context.Context) error {
	exists, err := m.client.BucketExists(ctx, m.bucket)
	if err != nil {
		return fmt.Errorf("minio bucket readiness: %w", err)
	}
	if !exists {
		return fmt.Errorf("minio bucket readiness: bucket is missing")
	}
	return nil
}
