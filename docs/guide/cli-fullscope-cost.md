# CLI full-scope cost baseline

`scripts/cli_fullscope_cost.py` records what one full `synapse-cli` run costs on a pinned dependency input, with every check left enabled. It times the stock binary only. It is a measurement harness, not a benchmark framework; the engine-neutral framework is [the benchmark core](benchmark-core.md).

The harness answers one question: what does the unchanged CLI cost on this input under these conditions? A run with an analysis dimension turned off answers a different question, and the harness gives it no equal-coverage credit.

## Freeze the manifest first

Write the manifest before any run and do not edit it afterwards. Every receipt carries the manifest's SHA-256, and `summarize` refuses receipts from more than one manifest.

```json
{
  "schema": "synapse-cli-fullscope-cost-manifest-v1",
  "cli": "bin/synapse-cli",
  "args": ["scan", "{input}", "--offline", "--json"],
  "inputs": [
    {"name": "original", "path": "/data/pinned-dependency-input"},
    {"name": "panel", "path": "/data/metadata-panel"}
  ],
  "repetitions": 3,
  "order": "interleaved",
  "accepted_exit_codes": [0],
  "settings": {},
  "cache": {"label": "cold", "dir": "/home/runner/.cache/synapse"},
  "build": {"commit": "<git sha>", "go": "go1.26.0", "cgo": "0"},
  "normalize": {"drop_keys": ["scan_id", "generated_at", "created_at"]}
}
```

| Field | Meaning |
| --- | --- |
| `cli` | The stock binary. A relative path or bare name is resolved against the working directory, never looked up on `PATH`, and that file is both hashed and run. Its SHA-256 is recorded with every attempt. |
| `args` | Argument list; `{input}` is replaced with the input's absolute path. No shell is involved. |
| `inputs` | The original dependency input and a separate metadata panel. Each attempt records the input's digest over relative path, size and content. |
| `repetitions` | At least 3. The manifest is refused otherwise. |
| `order` | `interleaved` runs original, panel, original, panel; `blocked` runs all repetitions of one input first. |
| `settings` | The only `SYNAPSE_*` variables the child sees. Every other `SYNAPSE_*` variable in the caller's environment is removed. The Go runtime settings `GOMAXPROCS`, `GOMEMLIMIT`, `GOGC`, `GODEBUG` and `GOTRACEBACK` are also removed from the caller's environment unless listed here, and the session records the ones in effect (`go_runtime`). The same applies to `GOEXPERIMENT`, `GO111MODULE`, `GOFLAGS`, `GOWORK`, `GOTOOLCHAIN`, `GOENV`, `GOFIPS140` and the architecture levels (`GO386`, `GOAMD64`, `GOARM`, `GOARM64`, `GOMIPS`, `GOMIPS64`, `GOPPC64`, `GORISCV64`, `GOWASM`), because an ambient value fails or redirects the `go` command the CLI runs for offline Go metadata; the session records the ones a manifest sets under `go_command`. `GOROOT`, `GOPATH` and `GOMODCACHE` pass through, because they choose the toolchain and the module cache that answers offline; the session records them under `go_toolchain` (or `unset`), together with the path and SHA-256 of the `go` executable the CLI runs (`SYNAPSE_GO_BIN`, default `go` on the child's `PATH`) and the values that executable resolves them to (`go_env`), since unset `GOPATH` and `GOMODCACHE` default from the home directory. Names containing TOKEN, SECRET, PASSWORD, KEY, CREDENTIAL, DSN, SEED or PRIVATE, and values holding credentials in a URL (`scheme://user:pass@host`, or a query key such as `access_token` or `X-Amz-Signature`), are recorded as `<redacted>`. |
| `cache` | A label for the cache condition (`cold`, `warm`) and the cache directory, whose presence and file count are recorded. The harness does not clear the cache; prepare it before the session. |
| `build` | Free-form build facts copied into the session record. |
| `normalize.drop_keys` | Volatile keys removed anywhere in the JSON output before hashing. The absolute input path is also replaced with `<input>`. Choose these before looking at either result. |

### Detection sources and the scan cache

A full-mode offline scan needs a detection source. With `SYNAPSE_DETECTION_SOURCES` empty and no synced advisory store, `synapse-cli scan --offline` exits 3 with `no detection sources resolved` before any engine runs, so every attempt lands in `not_counted`. List a source in `settings` and sync its data before the session. A run with `--mode licenses` or any other reduced mode skips analysis the full scope includes, so it is a trial of the harness, not a full-scope baseline, and its result must say so.

The SBOM cache changes what a run costs: on a warm cache the inventory stage reads the cached entry instead of rebuilding it. To measure the full processing cost, set `"SYNAPSE_SCAN_CACHE_ENABLED": "false"` in `settings` and label the cache `disabled`. A warm-cache session is a separate measurement with its own manifest.

The scan's JSON output carries per-stage timestamps (`started_at`, `finished_at`, `duration_ms` under `debug_events`) and the SBOM's `CreatedAt` and `UpdatedAt`. List them in `normalize.drop_keys`, or every attempt produces a different normalized digest and `summarize` refuses the session.

## Run

```bash
python3 scripts/cli_fullscope_cost.py run --manifest manifest.json --out receipts.jsonl
python3 scripts/cli_fullscope_cost.py summarize --receipts receipts.jsonl > summary.json
```

`run` appends one session record, then one receipt per attempt. A failed attempt, an exit code outside `accepted_exit_codes`, an output that is not one JSON document, or an unreadable input is kept with its reason and never removed.

### Measurement boundary

Each timed value covers the child process from spawn until `wait4` returns:

| Value | Source |
| --- | --- |
| `wall_seconds` | Monotonic clock around spawn and `wait4` |
| `cpu_user_seconds`, `cpu_system_seconds` | The child's `rusage` from `wait4` |
| `peak_rss_bytes` | The child's `ru_maxrss` (KiB on Linux, converted to bytes) |
| `output_bytes` | Bytes the CLI wrote to stdout |

Hashing the input, parsing and normalizing the output and writing the receipt happen outside the boundary. The session record holds the platform, CPU count, cgroup `cpu.max` and `memory.max`, the cache state and the recorded settings.

## Reconcile

`summarize` reports, per input, the median, minimum and maximum of each value over successful attempts, and exits 1 unless all of these hold:

- one manifest and one CLI binary across all receipts;
- every attempt each session scheduled has a receipt, summed over the sessions that scheduled the input, so a session cut short is not complete;
- at least 3 successful repetitions per input;
- one input identity per input;
- one normalized output digest per input;
- one coverage digest per input, built from `engine_outcomes`, `analysis_coverage`, `result_accounting`, `unreadable_coverage`, `source_warnings`, `sast_language_coverage`, `iac_unprocessed_inputs` and `risk_unavailable`.

A dropped finding changes the normalized output digest. A changed engine status, skipped input or truncation changes the coverage digest. Either one stops the summary from reporting a reconciled baseline. Attempts that did not count are listed under `not_counted` with their reasons.

## Profile separately

Take CPU profiles in their own session, never during a timed run; the stock binary has no profiling flag, so profiles come from a test overlay or an instrumented build. Then report cumulative attribution:

```bash
python3 scripts/cli_fullscope_cost.py profile-top --pprof cpu.pprof --focus sast.
```

`profile-top` reads `go tool pprof -top -cum` and lists each function's flat and cumulative share. Cumulative shares overlap whenever one listed function calls another, so the report never adds them. For each `--focus` substring it reports only the outermost match, the one with the largest cumulative share, which already contains its callees.

A projected saving from removing repeated work is an estimate until a full-scope run with the change reconciles to the same normalized output and coverage as the baseline. Report its uncertainty as the measured range of the baseline, not as a single number.
