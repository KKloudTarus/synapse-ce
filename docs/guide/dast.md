# DAST scanning

Synapse runs two first-party DAST suites against a web target inside an engagement. The passive
suite reads responses the crawler already fetched. The active suite sends a fixed set of benign
payloads into the parameters the crawler discovered. Both run in `synapse-dast-helper`, never in the
API process, and both start only after a human approves the exact scan configuration.

## Passive checks

The passive suite evaluates crawl observations and sends no extra request.

| Check | CWE | Fires when |
| --- | --- | --- |
| `security-headers` | CWE-693 | A response with captured headers has no `Strict-Transport-Security`. |
| `cookie-security-flags` | CWE-614 | A `Set-Cookie` lacks `Secure`, `HttpOnly`, or `SameSite`. |
| `sensitive-public-artifact` | CWE-200 | A served, nonempty source map or `/.well-known/` artifact matches its signature. |
| `auth-configured-weakness` | CWE-287 | The configured `synapse-auth-weakness` marker appears in a body or header. |

Select a subset with `selected_check_ids`. An empty list runs all four.

Every passive proof is sealed and proposed as a judgment. A proof is confirmed, and becomes a finding,
only when its stored record carries the evidence for the claim. The scan response lists each proof
under `claims` with its `support`:

| `support` | Meaning | Confirmed |
| --- | --- | --- |
| `supported` | The proof records structural evidence. For `sensitive-public-artifact` that is `source_map_document`: a nonempty body that is a JSON object with a `version` key and a string `mappings` value, so an HTML fallback page or a JSON error body served at a `.map` path does not qualify. | yes |
| `unverified` | The proof records a keyword match only, such as a `/.well-known/` document whose body contains `source` or `private`. Ordinary public documents match this. | no, the judgment stays proposed |
| `unknown` | The proof predates the structural check (artifact proof version 1 or 2) or carries a predicate this version does not recognize. | no |

A version 3 artifact proof stored by an earlier release was produced with a looser shape check (a
source-map key anywhere in the captured body), and still classifies as `supported` when replayed.
A scan classifies only the proofs it has just produced, so this affects archived proofs only.

An unverified or unknown claim keeps its sealed proof and its judgment, so a verifier can review it
later. It is not refuted. The `claims` entries carry identifiers and closed tokens only, never response
content.

The console's API client matches a claim to its proof by the proof hash. It marks a proof as
confirmed only when that hash is not blank, names a single proof (one check, version and endpoint),
and carries one consistent `supported` claim. A blank hash, a proof row without its check, version
or endpoint, a hash two distinct proofs share, or claims that disagree leave the proof `unknown` and
unconfirmed. The DAST tab does not display support or confirmation yet.

### Recorded response policy

The helper never stores a `Strict-Transport-Security` or `Set-Cookie` value. It stores a state
instead:

- `Strict-Transport-Security: valid`, `disabled` (`max-age=0`), `malformed` (no numeric `max-age`, a
  repeated directive, or `includeSubDomains` with a value) or `conflicting` when valid headers in
  one response disagree on `max-age` or a directive, one entry per header line.
- `Set-Cookie: secure;httponly;samesite=<class>`, keeping only the attributes present. The class is
  `strict`, `lax`, `none`, `invalid`, or `conflicting` when the cookie repeats `SameSite` with
  different values. A value without a non-empty cookie name and `=` pair is `malformed`, and a
  `;conflicting` token is appended when the same cookie name is set more than once in one response
  with different attributes. The cookie name, its value and every other attribute are dropped.

A bare header name, `[REDACTED]` or any other token outside this vocabulary is recorded as
`unassessable` so a removed or unreadable header is not read as a weak or working policy.

A completed scan returns `policy_status` and seals the same list as `dast_policy_status`
evidence. Each entry names an endpoint (query string, fragment and user info removed) and gives
one state for `hsts` and one for `cookies`, with `cookie_states` counting each recorded cookie.
Responses for the same endpoint are merged into one entry: `hsts` keeps the most limiting state and
the cookie counts are added up. When the recorded URL cannot be parsed or is opaque (`scheme:rest`
without `//`), `endpoint` is empty, so no part of the raw URL is kept, and that
response gets its own entry:

| State | Meaning |
| --- | --- |
| `supported` | The record shows a protective policy. |
| `weak` | Present but not protective: HSTS `max-age=0`, a cookie missing an attribute, or `SameSite=None`. |
| `absent` | Headers were captured and the policy header was not among them. |
| `malformed` | The recorded policy could not be parsed. |
| `conflicting` | The record holds contradicting values for the same policy. |
| `not_applicable` | HSTS on a plain-HTTP response, which browsers ignore. |
| `not_captured` | The observation recorded no headers. |
| `unassessable` | The header was present but the record kept too little to judge it. Records written before these states existed kept only the HSTS header name and a bare `samesite`. |

`cookies` reports the most limiting state among the recorded cookies, so a weak cookie is never
hidden behind a supported one. The states describe the stored record and do not change when the
passive checks above fire.

## Active checks

The active suite is selected with the `active` object of the scan request. Each check replaces one
parameter at a time and leaves every other field at its crawled value.

| Check | CWE | Payloads | Confirmed when | Probes per parameter |
| --- | --- | --- | --- | --- |
| `xss-reflected` | CWE-79 | `'"><sx<marker>>`, an element named after a unique marker, with no attribute and no script | The response is `text/html` or `application/xhtml+xml` and the HTML tokenizer emits `sx<marker>` as an element. A reflection inside a comment, `textarea`, `title`, or an attribute value does not count. | 1 |
| `sqli-error` | CWE-89 | The crawled value followed by `'`, then by `"` | A MySQL, PostgreSQL, SQL Server, Oracle, SQLite, or `SQLSTATE[...]` error signature appears that the baseline response does not contain. | 2 |
| `sqli-boolean` | CWE-89 | `' AND '7'='7` / `' AND '7'='8`, then `' AND 'x'='x` / `' AND 'x'='y`. A numeric value first tries ` AND 7=7` / ` AND 7=8` and ` AND 3=3` / ` AND 3=4`. | Two identical baselines, both true conditions reproduce the baseline, and both false conditions change it. Reflections of the injected value are removed before comparing. | up to 8 |
| `path-traversal` | CWE-22 | `../` repeated to `/etc/os-release`, `/etc/os-release`, and `..\` repeated to `windows\win.ini` | The response carries the `ID=` and `NAME=` lines of `os-release`, or the `[fonts]` and `[extensions]` sections of `win.ini`, and the baseline does not. | up to 3 |
| `open-redirect` | CWE-601 | `https://<marker>.invalid/` and `//<marker>.invalid/` | A 3xx response has a `Location` whose host is `<marker>.invalid`. | up to 2 |
| `ssti-arithmetic` | CWE-1336 | `<marker>{{A*B}}<marker>`, then `${A*B}`, `<%= A*B %>`, and `#{A*B}` forms, with two random three-digit factors | The response contains `<marker><A*B><marker>` and the baseline does not. | up to 4 |

`path-traversal` runs only on parameters whose name or value looks like a file reference.
`open-redirect` runs only on parameters whose name or value looks like a URL or path. The marker is
`syn` followed by 12 hex characters. Each check run on a parameter draws a new marker, so a
reflection is attributed to the parameter and check that caused it.

The suite never sends a time-based payload, a stacked query, a `UNION`, or a data-extraction
query. It reads no file beyond the two release-metadata signatures, and the evidence keeps only the
matched signature lines. `.invalid` is reserved by RFC 6761 and never resolves. The helper never
follows a redirect.

### Insertion points

The helper derives insertion points from the crawl it just ran:

- query parameters of every same-origin `GET` URL in the crawl surface;
- fields of every same-origin `GET` form in a crawled page;
- fields of every same-origin `POST` form, only when `submit_post_forms` is `true`.

A field is sent unchanged and never probed when it is a password input, or when its name contains
`csrf`, `xsrf`, `token`, `secret`, `passw`, `session`, `auth`, `signature`, `apikey`, `api_key`,
`nonce`, `otp`, `reset`, or `verification`, ends in `key`, or is `sid`, `sig`, `code`, or `state`.
A path in the session `deny_paths` is skipped, as is a path with a `logout`, `signout`, `delete`,
`purge`, `destroy`, or `remove` segment (a `;jsessionid=` path parameter does not hide one). The
active phase also skips segments that commonly change state: `deactivate`, `disable`,
`unsubscribe`, `cancel`, `close`, `clear`, `reset`, `revoke`, `transfer`, `pay`, `payment`,
`checkout`, `order`, `invite`, `send`, `email`, `password`, `approve`, `reject`, `archive`, `import`,
and `upload`. A request shape whose encoded fields exceed 2048 bytes is skipped. At most 256
insertion points are tested. Forms are read from the first 4 KiB of each crawled page, which is what
the crawl keeps.

`submit_post_forms` replays each discovered POST form with its crawled field values, including a
valid anti-forgery token, once per probe. Enable it only against a test account and data you can
restore.

### Bounds

A scan configuration may lower each bound. A value above the ceiling is rejected at proposal time.

| Field | Default | Ceiling |
| --- | --- | --- |
| `max_requests` (whole active phase) | 400 | 2000 |
| `max_requests_per_parameter` | 24 | 32 |
| `max_response_bytes` (read per response) | 65536 | 262144 |
| `request_timeout` | `10s` | `30s` |
| `wall_clock` | `10m`, or a third of `SYNAPSE_DAST_MAX_WALL_CLOCK` when lower | crawl plus active plus a margin of `min(1m, SYNAPSE_DAST_MAX_WALL_CLOCK/10)` must fit in `SYNAPSE_DAST_MAX_WALL_CLOCK` |

The request rate is the scan's `rate_per_sec`, capped by `SYNAPSE_DAST_RATE_PER_SEC`. The baseline
request of each request shape, and the repeated baseline of `sqli-boolean`, count against
`max_requests` only. Each check stops on its first
confirmation for a request shape, so a page with three vulnerable parameters yields one finding per
check. The phase stops at 64 findings. A phase that stops early reports `incomplete` with a reason
(`request_budget`, `request_not_authorized`, `request_failed`, `wall_clock`, `crawl_incomplete`,
`certificate_expired`, `certificate_not_yet_valid`, `certificate_mismatched`,
`certificate_untrusted`) and keeps the proofs it already has. A crawl that stops at its page,
request, or wall-clock budget is still probed, over the requests it reached. A crawl that lost its
session or was refused is not, and
the phase reports `crawl_incomplete`.

Engagement reports (PDF, HTML and DOCX) list each recorded phase from the verified evidence chain:
the sealed record id, the phase, `complete` or `incomplete`, the reason, and the active phase's
request, insertion-point, skipped and proof counts. The preparation / check column splits the active
phase's requests as stored. `1 / 0` means that only shared preparation was sent and no check ran.
`unknown` means that the record has no usable split, as in records from before the split was stored.
The stored outcome in the console shows the same split. A complete passive phase appears with its proof
count. A passive crawl that stops early makes no claim, but the approver seals a
`dast_passive_incomplete` record with the stop reason (`page_or_request_limit`, `wall_clock`,
`context_cancelled`, `authentication_failed`, `login_request_failed`, `request_not_authorized`,
`request_failed`, `session_lost`, `certificate_expired`, `certificate_not_yet_valid`,
`certificate_mismatched`, `certificate_untrusted`), the number of requests the crawl issued, and
the number of discovered requests it did not issue. `authentication_failed` means the login response arrived and missed its
success signal; it is the only reason that points at the credentials. A login that failed in transport
for any other reason is `login_request_failed`. `session_lost` means a response missed the success
signal, or redirected out of scope, and logging in again did not restore the session. When neither the
session check nor a new login gets a response, the reason is `request_failed`; a check that is refused
before it is sent records `request_not_authorized`. When the client rejects the target's certificate
during verification, the login, session check or request records the certificate category instead:
`certificate_expired`, `certificate_not_yet_valid` (its validity period has not started),
`certificate_mismatched` (the certificate names another host) or
`certificate_untrusted` (unknown issuer or any other verification failure). The category comes from
the verifier's error type, plus the certificate's start date to tell a certificate that is not
valid yet from an expired one; no certificate field, host name or verifier text is stored, and
verification policy is unchanged. The record is written even when the scan request was cancelled after the partial
result existed: that single write runs detached from the cancellation and is bounded to 10 seconds.
The report shows that phase as `incomplete` with those counts, so a stopped scan reads
differently from one that never ran. The record stores no insertion-point or proof count, so those
two cells print `-`. A report never prints a count the record does not store as `0`. A record that
cannot be decoded shows as `unreadable` and never as `complete`. That covers an active record whose proof list is missing or
null, and any proof whose check id or hash is blank. An explicit empty list is a measured zero. An
active-phase reason outside the active list above, `context_cancelled` and `active_phase_missing`
prints as `unrecognized`, and so does a passive reason outside the passive list. A report lists the
newest 50 records and counts the older ones.

## Running a scan

```http
POST /api/v1/engagements/{id}/dast/proposals
{
  "target": "https://app.example",
  "session": {
    "scheme": "bearer",
    "credentials": [{"name": "token", "reference": "app-token"}],
    "login_request": {"method": "GET", "path": "/"},
    "check_request": {"method": "GET", "path": "/account"},
    "success": {"status_code": 200},
    "deny_paths": ["/admin"]
  },
  "crawler": {"seeds": [{"Method": "GET", "URL": "https://app.example/"}], "max_depth": 3},
  "active": {
    "check_ids": ["xss-reflected", "sqli-error", "sqli-boolean", "path-traversal", "open-redirect", "ssti-arithmetic"],
    "max_requests": 300,
    "max_requests_per_parameter": 16,
    "submit_post_forms": false
  }
}
```

The response is the pending approval. A different user decides it with
`POST /api/v1/engagements/{id}/dast/approvals/{aid}/decide`. The operator then sends the same body to
`POST /api/v1/engagements/{id}/dast/proposals/{aid}/run`. A body that differs in any field produces a
different configuration digest and is refused. Credentials are vault references; a request carrying a
`{{secret:...}}` placeholder or a plaintext value is rejected.

The `target` host must be a DNS name. The scan helper's egress policy pins that name to the
addresses it resolves to, so a URL whose host is an IP address cannot start. The proposal is refused
with `400` and "DAST scan target must use a host name, not an IP address" before any approval is
stored. The rule is the same for IPv4 (`http://203.0.113.50:8000/`), IPv6 (`http://[2001:db8::50]/`,
with or without a zone, and IPv4-mapped forms) and the numeric IPv4 spellings a URL parser accepts
(`2130706433`, `0x7f.0.0.1`). To scan a host you only know by address, add a DNS name that resolves
to it to the engagement scope and scan that name; scope and authorization checks apply to the name
as usual. A run whose body carries an address target is refused the same way before the helper is
started.

Verifier probes also require a host name. IP address proposals return `400` with
"DAST verifier probe must use a host name, not an IP address" and store no approval.
This also refuses address probes that previously worked without the egress broker,
and refuses previously approved address probes before execution, with or without the broker.
Add a DNS name for the host to the engagement scope and probe that name instead.

The run response carries `active.findings`, one entry per sealed proof, with its judgment ID, its
proof evidence ID, whether the verifier confirmed it, and `verify_error` when it did not.

`active.requests` is every request the phase sent. `active.accounting` splits it:
`preparation_requests` are the unmodified baselines, one per request shape, sent before the helper
knows whether any selected check applies; `check_requests` are the checks' own exchanges, including
the repeated baseline of `sqli-boolean`. Every discovered insertion point lands in one class:
`points_checked` received a check exchange, `points_not_applicable` had no selected check that
applies to it, `points_already_confirmed` had only checks already confirmed on that request shape,
and `points_not_reached` had a pending check that sent nothing because the phase stopped, a budget
ran out, or its baseline failed. A point that cost only its baseline is never counted as checked.

`active.activity` retains both stored totals, `requests` and `insertion_points`. Its `status` is
`recorded` only when all six accounting counters are present, non-null and nonnegative. The two
request counters and four point counters must add up to their respective totals. `check_requests`
must be at least `points_checked`, and if either is zero, both must be zero.
Otherwise, `status` is `unknown`. The `reason` is `not_recorded` if `accounting` is absent or `null`,
and `inconsistent` if the object is incomplete or its counts conflict. An unknown record omits
the breakdown and earns no check credit. The same rules apply to the sealed `dast_active_proofs`
evidence.

## Governance

Each guard below is enforced in code and covered by a test.

- **Approval.** A configuration with `active` becomes a `run_active_dast` / `dast_active.scan` action
  with `RiskIntrusive`. Intrusive actions are never auto-approved, in any approval mode. The proposer
  is recorded in the persisted approval's session ID. The DAST decide route refuses a self-approval,
  and the run refuses an approval its proposer decided, whichever route recorded it. The approval
  rationale lists the selected checks, the request budgets, and whether POST forms are submitted. The
  approval argv binds the SHA-256 of the canonical configuration, and the run refuses an approval
  whose tool, action, risk, or digest differs. A passive-scan approval cannot run an active scan. The
  approval is single-use, and its consumption is sealed as `agent_approval_consumed`.
- **Verifier probe approval.** A runtime verification probe becomes a `run_dast_verifier` /
  `dast.safe_http_probe` action with `RiskIntrusive`, and follows the same separation-of-duties rule
  as an active scan. The proposer is recorded in the persisted approval's session ID. The DAST decide
  route answers `403` when the proposer approves their own probe, however often it is retried, and
  records nothing. The proposer may still deny, which withdraws the probe. The run refuses an
  approval its proposer decided, or one that does not name a proposer, before the probe is admitted,
  so no packet is sent. The agent approval route does not decide DAST approvals at all. A probe
  proposed before this rule names no proposer: propose it again.
- **Scope and authorization window.** The safety gate authorizes the target against engagement
  scope, the authorization window, and the rules of engagement when the run is admitted. Active
  scans have their own rules-of-engagement tool class, `dast_active`, so an engagement whose
  `allowed_tool_classes` lists only `dast` permits passive scans and refuses active ones. The session
  service authorizes it again immediately before the helper starts (`phase=active_preflight`). The
  helper then asks the parent to authorize every request, including each active probe, over a pipe
  separate from its input; the parent runs the same execution guard. A refusal stops the phase. Every
  decision, allowed or denied, is written to the audit log. There a path parameter such as
  `;jsessionid=...` reads `;[REDACTED]`. The URL that a person submits for approval is recorded as it is,
  so do not put a secret in it.
- **Origin.** The helper probes only the crawl origin. It refuses any probe whose host differs, or
  whose path is denied, before the request exists. Cross-origin forms are never insertion points.
- **Execution.** The helper runs as an argv-only tool through the sandbox runner with the
  engagement's egress policy. Credentials reach it only as `SYNAPSE_DAST_SECRET_*` placeholders that
  the sandbox vault resolves.
- **Redaction.** A proof keeps only the text that matched the check, such as the marker element or the
  database error phrase, and nothing else of the page. A recorded `Location` keeps its host, path and
  query names. The helper still redacts both for `key=value` secrets (`authorization`, `cookie`, `token`,
  `secret`, `password`, `session`), its own credential values in raw, base64, and hex forms
  (`internal/platform/redact`), and URL userinfo. When the path or a query name of a `Location` holds one
  of these, or a crawled field value of eight bytes or more, only its scheme and host are kept, with the
  path `/[REDACTED]`. In the recorded request every sibling value is `[REDACTED]`, and the probed parameter's crawled value is
  `[ORIGINAL]`, so a payload built from it reads `[ORIGINAL]'`. The workflow refuses to seal a proof
  that still carries URL credentials or a malformed endpoint or parameter name. The session evidence
  record keeps only the active phase's counts; proofs are sealed one by one after those checks. Sealed
  endpoints carry no path parameter such as `;jsessionid=`, so active findings that differ only in one, such
  as `/orders;view=open` and `/orders;view=closed`, are one finding. A source map named `app;v=2.js.map` is
  recorded as `app;[REDACTED].map`. The session record also redacts every query
  value and replaces each page excerpt with `[REDACTED]`; the body hash stays. Parameter names, header
  names and plain path segments are kept, so a secret placed there, such as `/reset/<token>` or
  `?<token>`, stays visible in evidence.
- **Verifier probe evidence.** The sealed result of a runtime verification probe keeps the status, the
  body hash and whether the approved marker matched. A `GET` body is recorded only as `[REDACTED]`. A
  `HEAD` response keeps the header names; `Strict-Transport-Security` is reduced to `valid`, `disabled`,
  `malformed` or `conflicting`, `Set-Cookie` to its `Secure`, `HttpOnly` and `SameSite` state with
  `malformed` or `;conflicting` markers, and every other value is `[REDACTED]`. Records sealed earlier
  are not rewritten.
- **Evidence.** Each proof is sealed as `dast_active_proof` by `system:dast-engine`, and the active
  summary as `dast_active_proofs` by the approver. Both enter the engagement's hash-chained evidence.
- **Judgments.** Each sealed proof becomes a proposed `CapDAST` judgment from `system:dast-engine`.
  The verifier, `system:dast-verifier`, reloads the sealed record and re-derives the check's
  predicate from it: the hash, the closed payload template, the parameter the payload was sent in,
  the redaction of sibling values, that each excerpt can come from the recorded response body, and
  the check-specific condition. Only a proof that passes is
  confirmed through `dastverifier`. A proof that fails stays a proposed judgment and never projects to
  a finding. The proposer never confirms its own claim. The verifier checks the sealed record for
  consistency; it does not replay the request, so a compromised helper could still forge a
  self-consistent proof.
- **Production.** ADR 0008 refuses DAST execution in production until it has an authoritative
  aggregate and an independent egress-policy branch. The suite needs `SYNAPSE_DAST_ACTIVE_ENABLED=true`
  and an explicitly non-production `SYNAPSE_ENV`; production composition refuses it even with the
  opt-in (`Config.DASTActiveChecksAllowed`). Production APIs are also dispatch-only, so the scan routes
  are not registered there. The helper's egress execution kind, `dast-session`, has no branch in the
  egress grant issuer, so a native worker cannot obtain a grant for it either. With the opt-in, a
  `SYNAPSE_ENV` of `development`, `dev`, `local`, `test`, or `ci` enables the suite when the sandbox
  can enforce egress.

## Evidence and audit records from older versions

Version 0.5.0 and earlier, and builds of `main` whose changelog has no entry "DAST evidence and the audit log
keep fewer private values from a target", could store private values from a target:

- Evidence of verifier probes and of passive or active DAST scans could hold parts of a response, such as page
  text, cookies or tokens, and path parameters of URLs, such as `;jsessionid=...`.
- The audit log could hold the same path parameters.

An upgrade does not change these records. Evidence and audit records are append-only and hash-chained, so do not
edit or delete them: a report fails when its evidence chain does not verify.

If you ran DAST scans or verifier probes with such a version:

1. End the sessions that the scans used on the target.
2. Rotate the test credentials, and any token or key that the scanned pages or responses could show.
3. Restrict access to the old evidence, and to backups, reports and exports made from it.

A search for secrets in old evidence is not a reliable check. The older versions removed only values under known
names and the scan's own credentials, so a search by name misses the same values.

## Limits

- The verifier re-evaluates the sealed evidence. It does not replay the request against the target.
- The helper does not re-check session liveness during the active phase. An expired session turns
  probes into unauthenticated requests, which can hide findings and cannot create them.
- Stored and DOM-based XSS, blind or time-based SQL injection, and out-of-band checks are out of scope.
- A form deeper than the first 4 KiB of its page is not discovered.
- The dashboard has no control for the active suite yet. Use the API.
- Production execution needs an issuer branch for DAST sessions in the egress grant authority. Until
  that ships, the suite runs only in non-production.

Next: [Security model](security.md)
