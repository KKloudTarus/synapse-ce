package aws

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/asset"
	"github.com/KKloudTarus/synapse-ce/internal/domain/cloudposture"
)

// reply is one synthetic provider response; an empty code means a successful body.
type reply struct {
	status int
	code   string
	body   string
}

var (
	denied    = reply{status: http.StatusForbidden, code: "AccessDenied"}
	noContent = reply{status: http.StatusOK}
	noBlock   = reply{status: http.StatusNotFound, code: "NoSuchPublicAccessBlockConfiguration"}
	noPolicy  = reply{status: http.StatusNotFound, code: "NoSuchBucketPolicy"}
	noOwner   = reply{status: http.StatusNotFound, code: "OwnershipControlsNotFoundError"}

	publicPolicy  = reply{body: `<PolicyStatus><IsPublic>true</IsPublic></PolicyStatus>`}
	privatePolicy = reply{body: `<PolicyStatus><IsPublic>false</IsPublic></PolicyStatus>`}

	privateACL  = aclReply("")
	everyoneACL = aclReply("http://acs.amazonaws.com/groups/global/AllUsers")
	anyAWSACL   = aclReply("http://acs.amazonaws.com/groups/global/AuthenticatedUsers")
	logsACL     = aclReply("http://acs.amazonaws.com/groups/s3/LogDelivery")

	noGranteeACL       = grantReply(`<Grant><Permission>READ</Permission></Grant>`)
	emptyGranteeACL    = grantReply(`<Grant><Grantee/><Permission>READ</Permission></Grant>`)
	noGranteePublicACL = grantReply(`<Grant><Permission>READ</Permission></Grant><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant>`)

	enforced = reply{body: `<OwnershipControls><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>`}
	writer   = reply{body: `<OwnershipControls><Rule><ObjectOwnership>ObjectWriter</ObjectOwnership></Rule></OwnershipControls>`}
)

func aclReply(group string) reply {
	grant := ""
	if group != "" {
		grant = `<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>` + group + `</URI></Grantee><Permission>WRITE</Permission></Grant>`
	}
	return grantReply(grant)
}

// grantReply adds grants to the one that the bucket owner always has.
func grantReply(grants string) reply {
	return reply{body: `<AccessControlPolicy><Owner><ID>owner</ID></Owner><AccessControlList><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser"><ID>owner</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant>` + grants + `</AccessControlList></AccessControlPolicy>`}
}

func blockReply(blockNew, ignoreACLs, restrictPolicy bool) reply {
	return reply{body: fmt.Sprintf(`<PublicAccessBlockConfiguration><BlockPublicAcls>%t</BlockPublicAcls><IgnorePublicAcls>%t</IgnorePublicAcls><BlockPublicPolicy>%t</BlockPublicPolicy><RestrictPublicBuckets>%t</RestrictPublicBuckets></PublicAccessBlockConfiguration>`, blockNew, ignoreACLs, blockNew, restrictPolicy)}
}

// bucketEmulator serves one account that owns the given number of identical buckets.
type bucketEmulator struct {
	buckets                                int
	account, block, policy, acl, ownership reply
	instances                              string
	mu                                     sync.Mutex
	calls                                  map[string]int
	accountRequest                         *http.Request
	accounts                               int                               // organization size; zero means one
	accountRetry                           *reply                            // answer from the second account read on
	onCall                                 func(operation string, count int) // runs before the answer
}

func (e *bucketEmulator) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	operation := awsOperation(r)
	e.mu.Lock()
	e.calls[operation]++
	count := e.calls[operation]
	if operation == "GetAccountPublicAccessBlock" {
		e.accountRequest = r.Clone(context.Background())
	}
	e.mu.Unlock()
	if e.onCall != nil {
		e.onCall(operation, count)
	}
	answer := func(value reply, format string) {
		if value.status != 0 {
			w.WriteHeader(value.status)
		}
		if value.code != "" {
			value.body = fmt.Sprintf(format, value.code)
		}
		fmt.Fprint(w, value.body)
	}
	const s3Error = `<Error><Code>%s</Code><Message>synthetic</Message></Error>`
	switch operation {
	case "DescribeOrganization":
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		fmt.Fprint(w, `{"Organization":{"Id":"o-example","MasterAccountId":"111111111111"}}`)
	case "ListAccounts":
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		var accounts []string
		for i := range max(e.accounts, 1) {
			accounts = append(accounts, fmt.Sprintf(`{"Id":"%[1]d","Arn":"arn:aws:organizations::111111111111:account/o-example/%[1]d"}`, 111111111111*(i+1)))
		}
		fmt.Fprint(w, `{"Accounts":[`+strings.Join(accounts, ",")+`]}`)
	case "AssumeRole":
		fmt.Fprint(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>temporary</AccessKeyId><SecretAccessKey>temporary-secret</SecretAccessKey><SessionToken>temporary-token</SessionToken><Expiration>2100-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`)
	case "DescribeInstances":
		fmt.Fprint(w, `<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><reservationSet><item><instancesSet>`+e.instances+`</instancesSet></item></reservationSet></DescribeInstancesResponse>`)
	case "DescribeSecurityGroups":
		fmt.Fprint(w, `<DescribeSecurityGroupsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"/>`)
	case "ListUsers":
		fmt.Fprint(w, `<ListUsersResponse><ListUsersResult><Users/></ListUsersResult></ListUsersResponse>`)
	case "ListBuckets":
		fmt.Fprint(w, `<ListAllMyBucketsResult><Buckets>`)
		for i := range e.buckets {
			fmt.Fprintf(w, `<Bucket><Name>bucket-%d</Name></Bucket>`, i)
		}
		fmt.Fprint(w, `</Buckets></ListAllMyBucketsResult>`)
	case "GetBucketEncryption":
		fmt.Fprint(w, `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`)
	case "GetAccountPublicAccessBlock":
		if count > 1 && e.accountRetry != nil {
			e.account = *e.accountRetry
		}
		answer(e.account, `<ErrorResponse><Error><Code>%s</Code><Message>synthetic</Message></Error></ErrorResponse>`)
	case "GetPublicAccessBlock":
		answer(e.block, s3Error)
	case "GetBucketPolicyStatus":
		answer(e.policy, s3Error)
	case "GetBucketAcl":
		answer(e.acl, s3Error)
	case "GetBucketOwnershipControls":
		answer(e.ownership, s3Error)
	default:
		w.WriteHeader(http.StatusNotImplemented)
	}
}

func (e *bucketEmulator) enumerate(t *testing.T) (cloudposture.Inventory, []cloudposture.CoverageIssue) {
	t.Helper()
	return e.enumerateWithin(context.Background(), t)
}

func (e *bucketEmulator) enumerateWithin(ctx context.Context, t *testing.T) (cloudposture.Inventory, []cloudposture.CoverageIssue) {
	t.Helper()
	e.calls = map[string]int{}
	server := httptest.NewServer(e)
	defer server.Close()
	inventory, gaps, err := newTestConnector(t, server.URL, "SYNTHETIC").Enumerate(ctx, testScope())
	if err != nil {
		t.Fatal(err)
	}
	if e.calls["unknown-read-operation"] != 0 {
		t.Fatalf("an operation has no name for the authorizer: %v", e.calls)
	}
	return inventory, gaps
}

func TestBucketPublicAccess(t *testing.T) {
	const (
		public  = cloudposture.StateEnabled
		private = cloudposture.StateDisabled
		unknown = cloudposture.StateUnknown
	)
	off, on := blockReply(false, false, false), blockReply(true, true, true)
	for name, tc := range map[string]struct {
		account, block, policy, acl, ownership reply
		want                                   cloudposture.State
		code                                   string
		unread                                 string
	}{
		"nothing grants access":                   {noBlock, noBlock, noPolicy, privateACL, noOwner, private, "", ""},
		"all users acl without policy":            {noBlock, noBlock, noPolicy, everyoneACL, noOwner, public, "", ""},
		"authenticated users acl without policy":  {noBlock, noBlock, noPolicy, anyAWSACL, writer, public, "", ""},
		"public acl with private policy":          {off, off, privatePolicy, everyoneACL, writer, public, "", ""},
		"log delivery group is not public":        {off, off, noPolicy, logsACL, writer, private, "", ""},
		"public policy":                           {off, off, publicPolicy, privateACL, enforced, public, "", ""},
		"bucket ignores public acls":              {off, blockReply(false, true, false), noPolicy, everyoneACL, writer, private, "", ""},
		"account ignores public acls":             {blockReply(false, true, false), off, noPolicy, everyoneACL, writer, private, "", ""},
		"bucket restricts public policy":          {off, blockReply(false, false, true), publicPolicy, privateACL, writer, private, "", ""},
		"account restricts public policy":         {blockReply(false, false, true), noBlock, publicPolicy, privateACL, writer, private, "", ""},
		"settings combine across levels":          {blockReply(false, true, false), blockReply(false, false, true), publicPolicy, everyoneACL, writer, private, "", ""},
		"ignoring acls does not restrict policy":  {off, blockReply(true, true, false), publicPolicy, everyoneACL, writer, public, "", ""},
		"restricting policy does not ignore acls": {off, blockReply(true, false, true), publicPolicy, everyoneACL, writer, public, "", ""},
		"blocking new grants keeps old ones":      {blockReply(true, false, false), blockReply(true, false, false), noPolicy, everyoneACL, writer, public, "", ""},
		"ownership disables acls":                 {off, off, noPolicy, everyoneACL, enforced, private, "", ""},

		"denied reads do not matter behind a bucket block":  {denied, on, denied, denied, denied, private, "", ""},
		"denied reads do not matter behind an account":      {on, denied, denied, denied, denied, private, "", ""},
		"denied blocks do not matter without grants":        {denied, denied, privatePolicy, privateACL, denied, private, "", ""},
		"denied acl does not matter when ownership is read": {denied, denied, noPolicy, denied, enforced, private, "", ""},
		"denied acl does not matter for a public policy":    {off, off, publicPolicy, denied, denied, public, "", ""},
		"denied policy does not matter for a public acl":    {off, off, denied, everyoneACL, writer, public, "", ""},

		"policy status denied":         {off, off, denied, privateACL, writer, unknown, "permission_denied", "bucket policy status"},
		"acl and ownership denied":     {off, off, noPolicy, denied, denied, unknown, "permission_denied", "bucket ACL, object ownership"},
		"acl denied with acls enabled": {off, off, noPolicy, denied, writer, unknown, "permission_denied", "bucket ACL"},
		"ownership denied":             {off, off, noPolicy, everyoneACL, denied, unknown, "permission_denied", "object ownership"},
		"bucket block denied":          {off, denied, noPolicy, everyoneACL, writer, unknown, "permission_denied", "bucket public access block"},
		"account block denied":         {denied, off, publicPolicy, privateACL, writer, unknown, "permission_denied", "account public access block"},
		"account block unavailable":    {reply{status: http.StatusBadGateway}, off, publicPolicy, privateACL, writer, unknown, "unreachable_account", "account public access block"},
		"only the new reads are denied": {denied, denied, noPolicy, denied, denied, unknown, "permission_denied",
			"bucket public access block, account public access block, bucket ACL, object ownership"},

		"empty bucket block":                     {off, noContent, noPolicy, everyoneACL, writer, unknown, "provider_error", "bucket public access block"},
		"empty account block":                    {noContent, off, noPolicy, everyoneACL, writer, unknown, "provider_error", "account public access block"},
		"empty policy status":                    {off, off, noContent, privateACL, writer, unknown, "provider_error", "bucket policy status"},
		"empty acl":                              {off, off, noPolicy, noContent, writer, unknown, "provider_error", "bucket ACL"},
		"grant without grantee":                  {off, off, noPolicy, noGranteeACL, writer, unknown, "provider_error", "bucket ACL"},
		"grant with empty grantee":               {off, off, noPolicy, emptyGranteeACL, writer, unknown, "provider_error", "bucket ACL"},
		"grant without grantee next to public":   {off, off, noPolicy, noGranteePublicACL, writer, public, "", ""},
		"grant without grantee and acls off":     {off, off, noPolicy, noGranteeACL, enforced, private, "", ""},
		"unread acl does not hide public policy": {off, off, publicPolicy, noGranteeACL, writer, public, "", ""},
		"empty ownership":                        {off, off, noPolicy, everyoneACL, noContent, unknown, "provider_error", "object ownership"},
	} {
		t.Run(name, func(t *testing.T) {
			emulator := &bucketEmulator{buckets: 1, account: tc.account, block: tc.block, policy: tc.policy, acl: tc.acl, ownership: tc.ownership}
			inventory, gaps := emulator.enumerate(t)
			var bucket cloudposture.Resource
			for _, resource := range inventory.Resources {
				if resource.Kind == asset.KindStorage {
					bucket = resource
				}
			}
			if bucket.Public != tc.want || bucket.Encrypted != cloudposture.StateEnabled {
				t.Errorf("public = %q encrypted = %q, want public %q and encrypted", bucket.Public, bucket.Encrypted, tc.want)
			}
			var storage []cloudposture.CoverageIssue
			for _, gap := range gaps {
				if gap.Category == "storage" {
					storage = append(storage, gap)
				}
			}
			if tc.want != unknown {
				if len(storage) != 0 {
					t.Errorf("a settled answer reported gaps: %#v", storage)
				}
				return
			}
			if len(storage) != 1 || storage[0].Scope != "arn:aws:s3:::bucket-0" || storage[0].Code != tc.code || storage[0].Detail != "public access is unknown, could not read: "+tc.unread {
				t.Errorf("gaps = %#v, want one %s gap for the bucket naming %q", storage, tc.code, tc.unread)
			}
		})
	}
}

// The request rate is fixed, so extra calls per bucket decide how large an account one run can cover.
func TestBucketPublicAccessCallsAreBounded(t *testing.T) {
	on, off := blockReply(true, true, true), blockReply(false, false, false)
	for name, tc := range map[string]struct {
		emulator *bucketEmulator
		want     string
	}{
		"buckets block everything":  {&bucketEmulator{block: on}, "GetBucketEncryption=3 GetPublicAccessBlock=3"},
		"account blocks everything": {&bucketEmulator{block: noBlock, account: on}, "GetAccountPublicAccessBlock=1 GetBucketEncryption=3 GetPublicAccessBlock=1"},
		"nothing blocked and nothing granted": {&bucketEmulator{block: off, account: off, policy: noPolicy, acl: privateACL},
			"GetAccountPublicAccessBlock=1 GetBucketAcl=3 GetBucketEncryption=3 GetBucketPolicyStatus=3 GetPublicAccessBlock=3"},
		"public acl settles without the policy": {&bucketEmulator{block: off, account: off, policy: noPolicy, acl: everyoneACL, ownership: writer},
			"GetAccountPublicAccessBlock=1 GetBucketAcl=3 GetBucketEncryption=3 GetBucketOwnershipControls=3 GetPublicAccessBlock=3"},
		"role without the added permissions": {&bucketEmulator{block: denied, account: denied, policy: noPolicy, acl: denied, ownership: denied},
			"GetAccountPublicAccessBlock=1 GetBucketAcl=3 GetBucketEncryption=3 GetBucketOwnershipControls=3 GetPublicAccessBlock=3"},
		"worst case": {&bucketEmulator{block: off, account: off, policy: noPolicy, acl: everyoneACL, ownership: enforced},
			"GetAccountPublicAccessBlock=1 GetBucketAcl=3 GetBucketEncryption=3 GetBucketOwnershipControls=3 GetBucketPolicyStatus=3 GetPublicAccessBlock=3"},
	} {
		t.Run(name, func(t *testing.T) {
			emulator := tc.emulator
			emulator.buckets = 3
			emulator.enumerate(t)
			var got []string
			for operation, count := range emulator.calls {
				if strings.HasPrefix(operation, "Get") {
					got = append(got, fmt.Sprintf("%s=%d", operation, count))
				}
			}
			sort.Strings(got)
			if strings.Join(got, " ") != tc.want {
				t.Errorf("calls = %s, want %s", strings.Join(got, " "), tc.want)
			}
		})
	}
}

func TestAccountPublicAccessBlockRequestIsSignedForTheAccount(t *testing.T) {
	emulator := &bucketEmulator{buckets: 1, account: noBlock, block: noBlock, policy: noPolicy, acl: privateACL}
	emulator.enumerate(t)
	request := emulator.accountRequest
	if request == nil {
		t.Fatal("the account settings were not read")
	}
	authorization := request.Header.Get("Authorization")
	if request.Method != http.MethodGet || request.URL.Path != accountBlockPath || request.Header.Get("X-Amz-Account-Id") != "111111111111" {
		t.Errorf("request = %s %s account %q", request.Method, request.URL.Path, request.Header.Get("X-Amz-Account-Id"))
	}
	if !strings.Contains(authorization, "Credential=temporary/") || !strings.Contains(authorization, "/us-east-1/s3/aws4_request") || !strings.Contains(authorization, "x-amz-account-id") || request.Header.Get("X-Amz-Security-Token") != "temporary-token" {
		t.Errorf("request was not signed with the assumed role: %q", authorization)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

// Without an endpoint override the account ID is part of the host, which is what the egress allowlist names.
func TestAccountPublicAccessBlockHost(t *testing.T) {
	emulator := &bucketEmulator{buckets: 1, account: noBlock, block: noBlock, policy: noPolicy, acl: privateACL, calls: map[string]int{}}
	var host string
	var remaining time.Duration
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == accountBlockPath {
			host = request.URL.Scheme + "://" + request.URL.Host
			if deadline, ok := request.Context().Deadline(); ok {
				remaining = time.Until(deadline)
			}
		}
		if request.Body == nil {
			request.Body = http.NoBody
		}
		recorder := httptest.NewRecorder()
		emulator.ServeHTTP(recorder, request)
		response := recorder.Result()
		response.Request = request
		return response, nil
	})}
	t.Setenv("AWS_ENDPOINT_URL", "")
	t.Setenv("AWS_CONFIG_FILE", t.TempDir()+"/none")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", t.TempDir()+"/none")
	connector := newTestConnector(t, "", "SYNTHETIC")
	connector.opts.HTTPClient = client
	if _, _, err := connector.Enumerate(context.Background(), testScope()); err != nil {
		t.Fatal(err)
	}
	if host != "https://111111111111.s3-control.us-east-1.amazonaws.com" {
		t.Errorf("host = %q", host)
	}
	// The sandbox drops traffic to a host that is not allowlisted, so each such account costs this long.
	if remaining <= 0 || remaining > 5*time.Second {
		t.Errorf("time left for the request = %s, want at most 5s", remaining)
	}
}

func TestAccountPublicAccessBlockIsRetriedLikeSDKCalls(t *testing.T) {
	throttled := reply{status: http.StatusServiceUnavailable, code: "SlowDown"}
	gateway := reply{status: http.StatusBadGateway}
	on := blockReply(true, true, true)
	for name, tc := range map[string]struct {
		first, second reply
		calls         int
		want          cloudposture.State
	}{
		"throttled once":       {throttled, on, 2, cloudposture.StateDisabled},
		"server error once":    {gateway, on, 2, cloudposture.StateDisabled},
		"server error twice":   {gateway, gateway, 2, cloudposture.StateUnknown},
		"denied is final":      {denied, on, 1, cloudposture.StateUnknown},
		"not set is an answer": {noBlock, on, 1, cloudposture.StateEnabled},
	} {
		t.Run(name, func(t *testing.T) {
			emulator := &bucketEmulator{buckets: 1, account: tc.first, accountRetry: &tc.second, block: noBlock, policy: publicPolicy, acl: privateACL}
			inventory, _ := emulator.enumerate(t)
			if got := emulator.calls["GetAccountPublicAccessBlock"]; got != tc.calls {
				t.Errorf("account reads = %d, want %d", got, tc.calls)
			}
			for _, resource := range inventory.Resources {
				if resource.Kind == asset.KindStorage && resource.Public != tc.want {
					t.Errorf("public = %q, want %q", resource.Public, tc.want)
				}
			}
		})
	}
}

// expiringContext reaches its deadline when expire is called, so a test chooses the exact request.
type expiringContext struct {
	context.Context
	done chan struct{}
	once sync.Once
}

func (c *expiringContext) expire()               { c.once.Do(func() { close(c.done) }) }
func (c *expiringContext) Done() <-chan struct{} { return c.done }
func (c *expiringContext) Err() error {
	select {
	case <-c.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

func TestEnumerateKeepsWhatItReadBeforeTheTimeLimit(t *testing.T) {
	ctx := &expiringContext{Context: context.Background(), done: make(chan struct{})}
	emulator := &bucketEmulator{accounts: 2, buckets: 3, account: noBlock, block: noBlock, policy: noPolicy, acl: privateACL,
		onCall: func(operation string, count int) {
			if operation == "GetPublicAccessBlock" && count == 2 {
				ctx.expire()
				time.Sleep(50 * time.Millisecond) // the request in flight fails before it is answered
			}
		}}
	inventory, gaps := emulator.enumerateWithin(ctx, t)
	if inventory.Complete {
		t.Error("an interrupted run reported a complete inventory")
	}
	if emulator.calls["DescribeInstances"] != 2 || emulator.calls["DescribeSecurityGroups"] != 2 || emulator.calls["ListUsers"] != 2 {
		t.Errorf("bucket reads ran before the list calls of every account: %v", emulator.calls)
	}
	want := map[string]cloudposture.State{"bucket-0": cloudposture.StateDisabled, "bucket-1": cloudposture.StateUnknown, "bucket-2": cloudposture.StateUnknown}
	seen := 0
	for _, resource := range inventory.Resources {
		if resource.Kind != asset.KindStorage {
			continue
		}
		seen++
		if resource.Public != want[resource.Name] {
			t.Errorf("%s public = %q, want %q", resource.Name, resource.Public, want[resource.Name])
		}
		if resource.Name != "bucket-0" && resource.Encrypted != cloudposture.StateUnknown {
			t.Errorf("%s encrypted = %q, want unknown", resource.Name, resource.Encrypted)
		}
	}
	if seen != 3 {
		t.Errorf("listed buckets = %d, want 3", seen)
	}
	limited := map[string]bool{}
	for _, gap := range gaps {
		if gap.Code == "time_limit_reached" {
			limited[gap.Scope] = true
		}
	}
	for _, scope := range []string{"arn:aws:s3:::bucket-1", "arn:aws:s3:::bucket-2", "111111111111", "222222222222"} {
		if !limited[scope] {
			t.Errorf("no time limit gap for %s: %#v", scope, gaps)
		}
	}
}

func TestEnumerateReportsAccountsThatTheTimeLimitSkipped(t *testing.T) {
	ctx := &expiringContext{Context: context.Background(), done: make(chan struct{})}
	emulator := &bucketEmulator{accounts: 3, onCall: func(operation string, count int) {
		if operation == "AssumeRole" && count == 2 {
			ctx.expire()
		}
	}}
	_, gaps := emulator.enumerateWithin(ctx, t)
	for _, gap := range gaps {
		if gap.Scope == "333333333333" && gap.Category == "account" && gap.Code == "time_limit_reached" {
			return
		}
	}
	t.Errorf("no time limit gap for the skipped account: %#v", gaps)
}

func TestEnumerateDisclosesWhatItNeverReads(t *testing.T) {
	_, gaps := (&bucketEmulator{}).enumerate(t)
	var got []string
	for _, gap := range gaps {
		if gap.Code == "unsupported" && gap.Scope == testScope().Root {
			got = append(got, gap.Category)
		}
	}
	sort.Strings(got)
	if want := "identity-last-use identity-policy network-reachability regions storage-access-points storage-object-acls"; strings.Join(got, " ") != want {
		t.Errorf("unsupported categories = %v, want %s", got, want)
	}
}
