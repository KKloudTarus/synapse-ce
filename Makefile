.PHONY: help install tools dev build run test keycloak-integration harness dataplane-e2e vet lint format typecheck tidy ebpf-generate ai-triage-eval ai-triage-compare ai-triage-release ai-triage-drift ai-triage-curate ai-triage-verify sca-accuracy-run sca-accuracy-test reachability-benchmark \
        rulepack-verify rulepack-replay rulepack-gate docker-build docker-up docker-down kind-smoke helm-render-test clean web-dev web-build smoke release-smoke

GO ?= go
# Cold PostgreSQL migration/teardown suites exceeded forty-four minutes in review.
# Keep a finite per-package budget with headroom; callers may override it.
GO_TEST_TIMEOUT ?= 90m
IMAGE ?= synapse-api:dev
AI_EVAL_DATASET ?= internal/usecase/sca/testdata/fptriage-golden-v2.json
AI_EVAL_OUTPUT ?= ai-triage-eval.json
AI_EVAL_BASELINE ?= ai-triage-baseline.json
AI_EVAL_CANDIDATE ?= ai-triage-candidate.json
AI_EVAL_COMPARISON ?= ai-triage-comparison.json
AI_RELEASE_MANIFEST ?= ai-triage-release-manifest.json
AI_RELEASE_LEDGER ?=
AI_RELEASE_OUTPUT ?= ai-triage-release-ledger.json
AI_DRIFT_BASELINE ?= ai-triage-drift-baseline.json
AI_DRIFT_OBSERVED ?= ai-triage-observability.json
AI_DRIFT_OUTPUT ?= ai-triage-drift-report.json
RULEPACK_ARTIFACT ?= rulepack.signed.json
RULEPACK_PUBLIC_KEY ?= rulepack-release.pub
RULEPACK_EVIDENCE ?= rulepack-gate-evidence.json
RULEPACK_EVIDENCE_PUBLIC_KEY ?= rulepack-evidence.pub
RULEPACK_PHASE ?= promotion
SCA_BENCHMARK_CORPUS_ROOT ?=
SCA_BENCHMARK_TRUSTED_INPUT_ROOT ?=
SCA_BENCHMARK_OUTPUT_ROOT ?=
SCA_BENCHMARK_RAW_RETENTION_ROOT ?=
SCA_BENCHMARK_IMPLEMENTATION_COMMIT ?=
SCA_BENCHMARK_RUN_KEY ?=

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

install: ## Install Go + web dependencies
	$(GO) mod download
	cd web && pnpm install

tools: ## Install optional third-party scan binaries for benchmarking and opt-in cross-check (syft+grype into ./bin; NOT needed to scan: the owned parsers and advisory store are the defaults; add RECON=1 for recon tools)
	scripts/install-tools.sh $(if $(RECON),--recon,)

dev: ## Run API + web dev servers together
	@$(MAKE) -j2 run web-dev

build: ## Build all Go binaries into ./bin
	$(GO) build -o bin/ ./cmd/...

run: ## Run the API server (:8080)
	$(GO) run ./cmd/synapse-api

test: ## Run Go tests
	$(GO) test -timeout $(GO_TEST_TIMEOUT) ./...

keycloak-integration: ## Test real Keycloak and enterprise admission with disposable local dependencies
	python3 scripts/run_keycloak_integration.py --go "$(GO)"

harness: ## Run the hostile tenant-isolation harness
	$(GO) test ./internal/adapter/httpapi -run '^TestHostileHarness$$'

edr-slo: ## Run the EDR data-plane SLO / scale / chaos release gates (#594 #636)
	$(GO) test ./test/slo/... -v

dataplane-e2e: ## Run the Phase-A data-plane e2e + failure-matrix + soak harness (A7, #628)
	$(GO) test -race ./test/e2e/...

vet: ## Run go vet
	$(GO) vet ./...

lint: ## Run golangci-lint v2.16.0, the CI version (install separately; it must support the go.mod Go version)
	golangci-lint run

format: ## Format Go code
	gofmt -w .

typecheck: ## Static checks: go vet + web tsc --noEmit
	$(GO) vet ./...
	cd web && pnpm run typecheck

tidy: ## Tidy go.mod / go.sum
	$(GO) mod tidy

ebpf-generate: ## Rebuild committed Linux amd64/arm64 eBPF objects (clang + llvm-strip required)
	scripts/ebpf/build.sh

ai-triage-eval: ## Evaluate FP triage against the versioned golden dataset (requires two model IDs)
	$(GO) run ./cmd/synapse-fptriage-eval --dataset $(AI_EVAL_DATASET) --output $(AI_EVAL_OUTPUT)

ai-triage-compare: ## Compare candidate and baseline AI-triage shadow reports for promotion review
	$(GO) run ./cmd/synapse-fptriage-compare --baseline $(AI_EVAL_BASELINE) --candidate $(AI_EVAL_CANDIDATE) --output $(AI_EVAL_COMPARISON)

ai-triage-release: ## Append a PM/Security-approved AI-triage promotion to a new release ledger
	$(GO) run ./cmd/synapse-fptriage-release --manifest $(AI_RELEASE_MANIFEST) $(if $(AI_RELEASE_LEDGER),--ledger $(AI_RELEASE_LEDGER),) --comparison $(AI_EVAL_COMPARISON) --baseline $(AI_EVAL_BASELINE) --candidate $(AI_EVAL_CANDIDATE) --output $(AI_RELEASE_OUTPUT)

ai-triage-drift: ## Compare AI triage input distribution with a human-approved baseline
	$(GO) run ./cmd/synapse-fptriage-drift --baseline $(AI_DRIFT_BASELINE) --observed $(AI_DRIFT_OBSERVED) --output $(AI_DRIFT_OUTPUT)

ai-triage-verify: ## Reproducibly verify AI-triage eval + shadow gate offline (no models, no prod data)
	$(GO) build ./cmd/synapse-fptriage-eval ./cmd/synapse-fptriage-compare ./cmd/synapse-fptriage-drift ./cmd/synapse-fptriage-release ./cmd/synapse-fptriage-curate
	$(GO) test -count=1 ./internal/usecase/sca/ -run 'AIEvaluation|FPTriage|AITriage|GoldenDataset|GatePolicy'
	$(GO) test -count=1 ./internal/usecase/fptriage/...
	$(GO) run ./cmd/synapse-fptriage-eval -replay internal/usecase/sca/testdata/fptriage-replay-panel-v1.json -output - > /dev/null

sca-accuracy-run: ## Run the fixed trusted SCA benchmark cycle
	@test -n "$(SCA_BENCHMARK_CORPUS_ROOT)" && test -n "$(SCA_BENCHMARK_TRUSTED_INPUT_ROOT)" && test -n "$(SCA_BENCHMARK_OUTPUT_ROOT)" && test -n "$(SCA_BENCHMARK_RAW_RETENTION_ROOT)" && test -n "$(SCA_BENCHMARK_IMPLEMENTATION_COMMIT)" && test -n "$(SCA_BENCHMARK_RUN_KEY)"
	bash scripts/run-sca-cycle-delegated.sh run --corpus-root "$(SCA_BENCHMARK_CORPUS_ROOT)" --trusted-input-root "$(SCA_BENCHMARK_TRUSTED_INPUT_ROOT)" --output-root "$(SCA_BENCHMARK_OUTPUT_ROOT)" --raw-retention-root "$(SCA_BENCHMARK_RAW_RETENTION_ROOT)" --implementation-commit "$(SCA_BENCHMARK_IMPLEMENTATION_COMMIT)" --run-key "$(SCA_BENCHMARK_RUN_KEY)"

sca-accuracy-test: ## Run focused SCA benchmark verification
	$(GO) test -count=1 ./internal/usecase/scabench ./internal/infrastructure/scabench ./cmd/synapse-sca-cycle ./cmd/synapse-sca-bench

reachability-benchmark: ## Run the no-argument reachability benchmark lifecycle
	@set -eu; \
	tools_root=""; \
	cleanup() { \
		if [ -n "$$tools_root" ]; then rm -rf -- "$$tools_root"; fi; \
	}; \
	trap cleanup EXIT; \
	trap 'exit 1' HUP INT TERM; \
	if [ -z "$${SYNAPSE_TAINT_CALLGRAPH_BIN:-}" ] || [ -z "$${SYNAPSE_AST_BIN:-}" ]; then \
		tools_root="$$(mktemp -d "$${TMPDIR:-/tmp}/synapse-reachability-tools.XXXXXX")"; \
		chmod 0700 -- "$$tools_root"; \
		if [ -z "$${SYNAPSE_TAINT_CALLGRAPH_BIN:-}" ]; then \
			$(GO) build -o "$$tools_root/synapse-callgraph" ./cmd/synapse-callgraph; \
			test -x "$$tools_root/synapse-callgraph"; \
			export SYNAPSE_TAINT_CALLGRAPH_BIN="$$tools_root/synapse-callgraph"; \
		fi; \
		if [ -z "$${SYNAPSE_AST_BIN:-}" ]; then \
			$(GO) build -o "$$tools_root/synapse-ast" ./cmd/synapse-ast; \
			test -x "$$tools_root/synapse-ast"; \
			export SYNAPSE_AST_BIN="$$tools_root/synapse-ast"; \
		fi; \
	fi; \
	export SYNAPSE_JSREACH_TIER2_ENABLED=true; \
	export SYNAPSE_JVM_REACH_TIER2_POINTS_TO_ENABLED=true; \
	$(GO) run ./cmd/synapse-reachability-cycle

rulepack-verify: ## Verify a signed RulePack against the externally pinned release key
	$(GO) run ./cmd/synapse-cli rulepack verify --artifact $(RULEPACK_ARTIFACT) --public-key $(RULEPACK_PUBLIC_KEY)

rulepack-replay: ## Verify and replay a RulePack's positive/negative deterministic fixtures
	$(GO) run ./cmd/synapse-cli rulepack replay --artifact $(RULEPACK_ARTIFACT) --public-key $(RULEPACK_PUBLIC_KEY)

rulepack-gate: ## Evaluate attested RulePack release evidence for pre-canary, canary, or promotion
	$(GO) run ./cmd/synapse-cli rulepack gate --artifact $(RULEPACK_ARTIFACT) --public-key $(RULEPACK_PUBLIC_KEY) --evidence $(RULEPACK_EVIDENCE) --evidence-public-key $(RULEPACK_EVIDENCE_PUBLIC_KEY) --phase $(RULEPACK_PHASE)

docker-build: ## Build the API container image
	docker build -t $(IMAGE) -f deploy/Dockerfile .

docker-up: ## Start dev dependencies (Postgres + S3 via versitygw)
	docker compose -f deploy/docker-compose.yml up -d

docker-down: ## Stop dev dependencies
	docker compose -f deploy/docker-compose.yml down

kind-smoke: ## Deploy execution.mode=controlPlaneOnly to a local kind cluster and assert the control plane serves
	bash deploy/kind/kind-smoke.sh

helm-render-test: ## Validate the Helm chart renders/lints across all execution modes
	sh deploy/helm/synapse/testdata/render_test.sh

clean: ## Remove build artifacts
	rm -rf bin web/dist

web-dev: ## Run the Vite dev server (proxies /api to :8080)
	cd web && pnpm dev

web-build: ## Build the web app
	cd web && pnpm build

smoke: build ## Build then probe /healthz
	./bin/synapse-api & sleep 1; curl -s localhost:8080/healthz; kill %1

release-smoke: ## Build synapse-cli into ./bin and run a real scan from it (packaged-binary smoke)
	$(GO) build -o bin/synapse-cli ./cmd/synapse-cli
	./scripts/release/smoke-scan.sh bin
