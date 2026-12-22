package aws

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/KKloudTarus/synapse-ce/internal/domain/cloudposture"
)

const (
	accountBlockPath = "/v20180820/configuration/publicAccessBlock"
	// accountBlockTimeout bounds the only call that needs its own host. The sandbox drops traffic to a
	// host that is not allowlisted, so without a bound every such account would wait for a dial timeout.
	accountBlockTimeout = 5 * time.Second
	emptyPayloadSHA256  = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// errIncompleteResponse marks a successful response without the field that carries the answer.
var errIncompleteResponse = errors.New("provider response did not carry the setting")

// publicAccessBlock holds the block public access settings that change who can use existing grants.
// BlockPublicAcls and BlockPublicPolicy only refuse new grants, so they are not evidence here.
type publicAccessBlock struct {
	ignoreACLs     cloudposture.State
	restrictPolicy cloudposture.State
	err            error
}

func observedBlock(ignoreACLs, restrictPolicy *bool, err error) publicAccessBlock {
	if isAbsentConfig(err, "NoSuchPublicAccessBlockConfiguration") {
		return publicAccessBlock{ignoreACLs: cloudposture.StateDisabled, restrictPolicy: cloudposture.StateDisabled}
	}
	if err == nil && (ignoreACLs == nil || restrictPolicy == nil) {
		err = errIncompleteResponse
	}
	if err != nil {
		return publicAccessBlock{ignoreACLs: cloudposture.StateUnknown, restrictPolicy: cloudposture.StateUnknown, err: err}
	}
	return publicAccessBlock{ignoreACLs: stateOf(*ignoreACLs), restrictPolicy: stateOf(*restrictPolicy)}
}

func stateOf(enabled bool) cloudposture.State {
	if enabled {
		return cloudposture.StateEnabled
	}
	return cloudposture.StateDisabled
}

// mostRestrictive combines the bucket and account value of one setting the way S3 does.
func mostRestrictive(bucket, account cloudposture.State) cloudposture.State {
	switch {
	case bucket == cloudposture.StateEnabled || account == cloudposture.StateEnabled:
		return cloudposture.StateEnabled
	case bucket == cloudposture.StateUnknown || account == cloudposture.StateUnknown:
		return cloudposture.StateUnknown
	default:
		return cloudposture.StateDisabled
	}
}

// bucketPublicAccess decides whether the bucket policy or the bucket ACL makes a bucket public. It stops
// reading as soon as the answer is settled. When a setting that could change the answer cannot be read,
// the state is unknown and the coverage gap names the bucket and the unread settings.
func bucketPublicAccess(ctx context.Context, client *s3.Client, bucket string, limiter *limiter, accountBlock func() publicAccessBlock) (cloudposture.State, *cloudposture.CoverageIssue) {
	var unread []string
	var cause error
	note := func(setting string, err error) {
		if err == nil {
			return
		}
		unread = append(unread, setting)
		if cause == nil {
			cause = err
		}
	}

	block := bucketBlock(ctx, client, bucket, limiter)
	note("bucket public access block", block.err)
	if block.ignoreACLs != cloudposture.StateEnabled || block.restrictPolicy != cloudposture.StateEnabled {
		account := accountBlock()
		note("account public access block", account.err)
		block.ignoreACLs = mostRestrictive(block.ignoreACLs, account.ignoreACLs)
		block.restrictPolicy = mostRestrictive(block.restrictPolicy, account.restrictPolicy)
	}

	policy := cloudposture.StateDisabled
	if block.restrictPolicy != cloudposture.StateEnabled {
		var err error
		policy, err = bucketPolicyPublic(ctx, client, bucket, limiter)
		note("bucket policy status", err)
		if policy == cloudposture.StateEnabled {
			if block.restrictPolicy == cloudposture.StateDisabled {
				return cloudposture.StateEnabled, nil
			}
			policy = cloudposture.StateUnknown
		}
	}

	acl := cloudposture.StateDisabled
	if block.ignoreACLs != cloudposture.StateEnabled {
		var aclErr error
		acl, aclErr = bucketACLPublic(ctx, client, bucket, limiter)
		if acl != cloudposture.StateDisabled {
			disabled, err := bucketACLsDisabled(ctx, client, bucket, limiter)
			if disabled == cloudposture.StateEnabled {
				acl = cloudposture.StateDisabled
			} else {
				note("bucket ACL", aclErr)
				note("object ownership", err)
				if acl == cloudposture.StateEnabled && disabled == cloudposture.StateDisabled && block.ignoreACLs == cloudposture.StateDisabled {
					return cloudposture.StateEnabled, nil
				}
				acl = cloudposture.StateUnknown
			}
		}
	}

	if policy == cloudposture.StateDisabled && acl == cloudposture.StateDisabled {
		return cloudposture.StateDisabled, nil
	}
	gap := coverageGap("arn:aws:s3:::"+bucket, "storage", cause)
	gap.Detail = "public access is unknown, could not read: " + strings.Join(unread, ", ")
	return cloudposture.StateUnknown, gap
}

func bucketBlock(ctx context.Context, client *s3.Client, bucket string, limiter *limiter) publicAccessBlock {
	if err := limiter.wait(ctx); err != nil {
		return observedBlock(nil, nil, err)
	}
	result, err := client.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: awssdk.String(bucket)})
	if err != nil || result.PublicAccessBlockConfiguration == nil {
		return observedBlock(nil, nil, err)
	}
	return observedBlock(result.PublicAccessBlockConfiguration.IgnorePublicAcls, result.PublicAccessBlockConfiguration.RestrictPublicBuckets, nil)
}

func bucketPolicyPublic(ctx context.Context, client *s3.Client, bucket string, limiter *limiter) (cloudposture.State, error) {
	if err := limiter.wait(ctx); err != nil {
		return cloudposture.StateUnknown, err
	}
	result, err := client.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: awssdk.String(bucket)})
	switch {
	case isAbsentConfig(err, "NoSuchBucketPolicy"):
		// No policy is an observed negative: nothing is public through the policy.
		return cloudposture.StateDisabled, nil
	case err != nil:
		return cloudposture.StateUnknown, err
	case result.PolicyStatus == nil || result.PolicyStatus.IsPublic == nil:
		return cloudposture.StateUnknown, errIncompleteResponse
	default:
		return stateOf(*result.PolicyStatus.IsPublic), nil
	}
}

func bucketACLPublic(ctx context.Context, client *s3.Client, bucket string, limiter *limiter) (cloudposture.State, error) {
	if err := limiter.wait(ctx); err != nil {
		return cloudposture.StateUnknown, err
	}
	result, err := client.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: awssdk.String(bucket)})
	if err != nil {
		return cloudposture.StateUnknown, err
	}
	for _, grant := range result.Grants {
		if grant.Grantee == nil {
			continue
		}
		// Any permission for one of these groups makes an ACL public, not only READ.
		switch awssdk.ToString(grant.Grantee.URI) {
		case "http://acs.amazonaws.com/groups/global/AllUsers", "http://acs.amazonaws.com/groups/global/AuthenticatedUsers":
			return cloudposture.StateEnabled, nil
		}
	}
	if result.Owner == nil && len(result.Grants) == 0 {
		return cloudposture.StateUnknown, errIncompleteResponse
	}
	return cloudposture.StateDisabled, nil
}

// bucketACLsDisabled reports whether object ownership turns ACLs off for the bucket.
func bucketACLsDisabled(ctx context.Context, client *s3.Client, bucket string, limiter *limiter) (cloudposture.State, error) {
	if err := limiter.wait(ctx); err != nil {
		return cloudposture.StateUnknown, err
	}
	result, err := client.GetBucketOwnershipControls(ctx, &s3.GetBucketOwnershipControlsInput{Bucket: awssdk.String(bucket)})
	switch {
	case isAbsentConfig(err, "OwnershipControlsNotFoundError"):
		// Buckets without ownership controls keep the original behavior, where ACLs apply.
		return cloudposture.StateDisabled, nil
	case err != nil:
		return cloudposture.StateUnknown, err
	case result.OwnershipControls == nil || len(result.OwnershipControls.Rules) == 0:
		return cloudposture.StateUnknown, errIncompleteResponse
	default:
		return stateOf(result.OwnershipControls.Rules[0].ObjectOwnership == s3types.ObjectOwnershipBucketOwnerEnforced), nil
	}
}

// accountBlock reads the account-level settings with one signed request. They live in the S3 Control API,
// which has its own SDK module; the signer in the core SDK module covers this single read.
func (c *Connector) accountBlock(ctx context.Context, cfg awssdk.Config, accountID string, limiter *limiter) publicAccessBlock {
	if err := limiter.wait(ctx); err != nil {
		return observedBlock(nil, nil, err)
	}
	ctx, cancel := context.WithTimeout(ctx, accountBlockTimeout)
	defer cancel()
	endpoint := "https://" + accountID + ".s3-control." + c.opts.Region + ".amazonaws.com"
	if cfg.BaseEndpoint != nil {
		endpoint = strings.TrimSuffix(*cfg.BaseEndpoint, "/")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+accountBlockPath, nil)
	if err != nil {
		return observedBlock(nil, nil, fmt.Errorf("build account public access block request: %w", err))
	}
	request.Header.Set("X-Amz-Account-Id", accountID)
	request.Header.Set("X-Amz-Content-Sha256", emptyPayloadSHA256)
	credentials, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return observedBlock(nil, nil, fmt.Errorf("retrieve account credentials: %w", err))
	}
	if err := v4.NewSigner().SignHTTP(ctx, credentials, request, emptyPayloadSHA256, "s3", c.opts.Region, time.Now()); err != nil {
		return observedBlock(nil, nil, fmt.Errorf("sign account public access block request: %w", err))
	}
	response, err := cfg.HTTPClient.Do(request)
	if err != nil {
		return observedBlock(nil, nil, fmt.Errorf("read account public access block: %w", err))
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil {
		return observedBlock(nil, nil, fmt.Errorf("read account public access block: %w", err))
	}
	if response.StatusCode != http.StatusOK {
		// S3 Control wraps the error in ErrorResponse. Without a code the gap is classified by the status.
		var failure struct {
			Code string `xml:"Error>Code"`
		}
		cause := errors.New("account public access block request failed")
		if xml.Unmarshal(body, &failure) == nil && failure.Code != "" {
			cause = &smithy.GenericAPIError{Code: failure.Code, Message: cause.Error()}
		}
		return observedBlock(nil, nil, &smithyhttp.ResponseError{Response: &smithyhttp.Response{Response: response}, Err: cause})
	}
	var settings struct {
		XMLName               xml.Name `xml:"PublicAccessBlockConfiguration"`
		IgnorePublicAcls      *bool
		RestrictPublicBuckets *bool
	}
	if err := xml.Unmarshal(body, &settings); err != nil {
		return observedBlock(nil, nil, fmt.Errorf("decode account public access block: %w", err))
	}
	return observedBlock(settings.IgnorePublicAcls, settings.RestrictPublicBuckets, nil)
}
