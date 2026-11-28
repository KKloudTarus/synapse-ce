package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Memory is an in-memory content-addressed BlobStore for dev + tests (no object
// store required). Not durable – artifacts are lost on restart.
type Memory struct {
	mu  sync.RWMutex
	m   map[string][]byte
	mod map[string]time.Time
}

// NewMemory returns an empty in-memory blob store.
func NewMemory() *Memory { return &Memory{m: map[string][]byte{}, mod: map[string]time.Time{}} }

var _ ports.BlobStore = (*Memory)(nil)
var _ ports.ObjectStore = (*Memory)(nil)
var _ ports.RestoreBlobReader = (*Memory)(nil)
var _ ports.ObjectLister = (*Memory)(nil)
var _ ports.ObjectCreator = (*Memory)(nil)

// CreateObject stores the object only if the key is unused.
func (s *Memory) CreateObject(ctx context.Context, key string, src io.Reader, size int64) error {
	if size < 0 {
		return fmt.Errorf("object size must not be negative")
	}
	data, err := io.ReadAll(io.LimitReader(src, size+1))
	if err != nil {
		return err
	}
	if int64(len(data)) != size {
		return fmt.Errorf("object size mismatch")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.m[key]; exists {
		return shared.ErrConflict
	}
	s.m[key] = data
	if s.mod == nil {
		s.mod = map[string]time.Time{}
	}
	s.mod[key] = time.Now().UTC()
	return nil
}

func (s *Memory) Put(_ context.Context, key string, data []byte) error {
	cp := make([]byte, len(data))
	copy(cp, data)
	s.mu.Lock()
	s.m[key] = cp
	if s.mod == nil {
		s.mod = map[string]time.Time{}
	}
	s.mod[key] = time.Now().UTC()
	s.mu.Unlock()
	return nil
}

func (s *Memory) Get(_ context.Context, key string) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.m[key]
	if !ok {
		return nil, shared.ErrNotFound
	}
	cp := make([]byte, len(d))
	copy(cp, d)
	return cp, nil
}

func (s *Memory) PutObject(ctx context.Context, key string, src io.Reader, size int64) error {
	if size < 0 {
		return fmt.Errorf("object size must not be negative")
	}
	data, err := io.ReadAll(io.LimitReader(src, size+1))
	if err != nil {
		return err
	}
	if int64(len(data)) != size {
		return fmt.Errorf("object size mismatch")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Put(ctx, key, data)
}

func (s *Memory) OpenObject(ctx context.Context, key string) (io.ReadCloser, error) {
	data, err := s.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func (s *Memory) DeleteObject(_ context.Context, key string) error {
	s.mu.Lock()
	delete(s.m, key)
	delete(s.mod, key)
	s.mu.Unlock()
	return nil
}

// ListObjects returns the objects under prefix in key order.
func (s *Memory) ListObjects(ctx context.Context, prefix string) ([]ports.ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ports.ObjectInfo, 0)
	for key, data := range s.m {
		if strings.HasPrefix(key, prefix) {
			out = append(out, ports.ObjectInfo{Key: key, Size: int64(len(data)), Modified: s.mod[key]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// SetModified backdates an object, so tests can exercise age-based expiry.
func (s *Memory) SetModified(key string, at time.Time) {
	s.mu.Lock()
	if s.mod == nil {
		s.mod = map[string]time.Time{}
	}
	s.mod[key] = at
	s.mu.Unlock()
}

// Verify streams the stored bytes into SHA-256 and compares them with expected.
// It deliberately derives the digest from data rather than trusting the key.
func (s *Memory) Verify(_ context.Context, key, expected string) error {
	s.mu.RLock()
	d, ok := s.m[key]
	if !ok {
		s.mu.RUnlock()
		return shared.ErrNotFound
	}
	actual := sha256.Sum256(d)
	s.mu.RUnlock()
	if hex.EncodeToString(actual[:]) != expected {
		return fmt.Errorf("artifact checksum does not match expected SHA-256")
	}
	return nil
}

// Stat reports the digest derived from the stored bytes. It exists for read-only
// restore verification; callers must compare SHA256 with their expected digest.
func (s *Memory) Stat(ctx context.Context, key string) (ObjectMetadata, error) {
	data, err := s.Get(ctx, key)
	if err != nil {
		return ObjectMetadata{}, err
	}
	sum := sha256.Sum256(data)
	return ObjectMetadata{SHA256: hex.EncodeToString(sum[:])}, nil
}
