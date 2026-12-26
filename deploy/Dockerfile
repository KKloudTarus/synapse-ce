# Multi-stage image build for Synapse.
#
# Targets retained for local development:
#   --target api   minimal distroless API image
#   --target full  Debian development image with JVM dependency resolvers
# Production:
#   --target control     non-root control-plane image: API, worker (control role), migrator and the
#                        trusted backfill/restore utilities. No egress broker, sandbox helper,
#                        bubblewrap or scanner tool. The Helm chart runs the API, the control worker
#                        and the migration Job from it.
#   --target production  non-root all-in-one image: everything in control plus the egress broker,
#                        sandbox helpers and pinned scanner tools. The in-cluster execution worker
#                        (execution.mode=inClusterBroker) runs from it.
#
# The execution tier on native hosts ships as the packaging/ worker package, not as an image.
# deploy/control_image_test.go fails when the control target copies a binary outside its allowlist.
#
# The production target is published for Linux/amd64. The seccomp filter itself builds for
# linux/amd64 and linux/arm64 (internal/infrastructure/sandbox/seccomp_linux_*.go); the release
# does not publish an arm64 production image yet. Its Kubernetes workload must also permit
# unprivileged user namespaces for bubblewrap; it does not require privileged mode, SYS_ADMIN, or
# added capabilities.

FROM golang:1.27.3-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# VERSION is the release tag. Embedding it is what makes the control plane report the release it is
# actually running: the fleet agents compare their own version against the server's for skew, and an
# image that reported the build-time default made that comparison meaningless. It sits after
# `go mod download` so changing the tag does not invalidate the module layer.
ARG VERSION=dev
ENV SYNAPSE_LDFLAGS="-s -w -X github.com/KKloudTarus/synapse-ce/internal/platform/buildinfo.version=${VERSION}"
RUN CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-api ./cmd/synapse-api \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-worker ./cmd/synapse-worker \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-egress-broker ./cmd/synapse-egress-broker \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-sandbox-check ./cmd/synapse-sandbox-check \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-migrate ./cmd/synapse-migrate \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-assessment-backfill ./cmd/synapse-assessment-backfill \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-assessment-snapshot-backfill ./cmd/synapse-assessment-snapshot-backfill \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-assessment-comparison-backfill ./cmd/synapse-assessment-comparison-backfill \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-assessment-rollout-gate ./cmd/synapse-assessment-rollout-gate \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-finding-lineage-backfill ./cmd/synapse-finding-lineage-backfill \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-identity-backfill ./cmd/synapse-identity-backfill \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-source-backfill ./cmd/synapse-source-backfill \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-assessment-integrity ./cmd/synapse-assessment-integrity \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-dast-helper ./cmd/synapse-dast-helper \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-callgraph ./cmd/synapse-callgraph \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-cspm ./cmd/synapse-cspm \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-cli ./cmd/synapse-cli \
    && CGO_ENABLED=0 go build -trimpath -ldflags "$SYNAPSE_LDFLAGS" -o /out/synapse-verify-restore ./cmd/synapse-verify-restore \
    && mkdir -p /out/project-uploads /out/project-source-artifacts /out/engagement-sources

# The tree-sitter helper is CGO-linked, so build it against Debian glibc for the
# Debian production runtime rather than copying an Alpine/musl-linked executable.
FROM golang:1.27.3-trixie AS ast-build
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -trimpath -o /out/synapse-ast ./cmd/synapse-ast

# The same helper for the bookworm-based `full` image. A binary linked against trixie's glibc 2.41 does
# not start on bookworm's 2.36, so `full` gets its own build against the glibc it runs on, and the
# production stage above stays untouched.
FROM golang:1.27.3-bookworm AS ast-build-full
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -trimpath -o /out/synapse-ast ./cmd/synapse-ast

# Pinned Helm and Kustomize for the `full` image's chart and overlay rendering. Each archive is checked
# against the SHA-256 its project publishes before it is unpacked; a mismatch fails the build.
FROM debian:bookworm-slim AS iac-render
ARG TARGETARCH
ARG HELM_VERSION=v4.3.3
ARG HELM_SHA256_AMD64=6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656
ARG HELM_SHA256_ARM64=4df87b2eb63600185b960efb3eb16524e4cc50a0165555943639fae4ca462637
ARG KUSTOMIZE_VERSION=v5.8.3
ARG KUSTOMIZE_SHA256_AMD64=cb9e31198d3f63b44848bd0afc4c8efc56e6cfef9c93a4a39a211940e6decd61
ARG KUSTOMIZE_SHA256_ARM64=9867b76482cfc6d25b546abc1d2b5a32bd137505aba640649b4b378f64f6d68f
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
# The architecture comes from this stage's own platform, never from a default: a builder without
# automatic platform arguments would otherwise verify and install amd64 binaries on an arm64 image.
COPY deploy/iac-render-arch.sh /usr/local/bin/iac-render-arch
RUN set -eu; arch="$(sh /usr/local/bin/iac-render-arch)"; \
    case "$arch" in \
      amd64) helm_sum="$HELM_SHA256_AMD64"; kustomize_sum="$KUSTOMIZE_SHA256_AMD64" ;; \
      arm64) helm_sum="$HELM_SHA256_ARM64"; kustomize_sum="$KUSTOMIZE_SHA256_ARM64" ;; \
      *) echo "no pinned helm/kustomize checksum for $arch" >&2; exit 1 ;; \
    esac; \
    mkdir -p /out /tmp/helm /tmp/kustomize; \
    curl -fsSL "https://get.helm.sh/helm-${HELM_VERSION}-linux-${arch}.tar.gz" -o /tmp/helm.tar.gz; \
    echo "${helm_sum}  /tmp/helm.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/helm.tar.gz -C /tmp/helm; \
    install -m 0755 "/tmp/helm/linux-${arch}/helm" /out/helm; \
    curl -fsSL "https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2F${KUSTOMIZE_VERSION}/kustomize_${KUSTOMIZE_VERSION}_linux_${arch}.tar.gz" -o /tmp/kustomize.tar.gz; \
    echo "${kustomize_sum}  /tmp/kustomize.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/kustomize.tar.gz -C /tmp/kustomize; \
    install -m 0755 /tmp/kustomize/kustomize /out/kustomize

# Pinned SCA tools are copied as standalone binaries.
# grype/syft are rebuilt from their release tags with a patched golang.org/x/net: the published
# anchore images still ship x/net v0.61.0 (CVE-2026-78661) and grype pins brotli v1.2.0
# (GO-2026-6888), which fail the CI image scan.
FROM golang:1.27.3-alpine AS grype
RUN apk add --no-cache git
ARG GRYPE_VERSION=v0.121.2
# The commit the tag points at: a tag can move, and tool_versions must name the bytes that were built.
ARG GRYPE_COMMIT=82d7a0ea911946b99343c672056867d372f9b319
RUN git init -q /src \
    && cd /src && git remote add origin https://github.com/anchore/grype \
    && git fetch -q --depth 1 origin "$GRYPE_COMMIT" && git checkout -q FETCH_HEAD \
    && go get golang.org/x/net@v0.62.0 github.com/andybalholm/brotli@v1.2.7 && go mod tidy \
    && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${GRYPE_VERSION#v}" -o /grype ./cmd/grype

FROM golang:1.27.3-alpine AS syft
RUN apk add --no-cache git
ARG SYFT_VERSION=v1.57.0
# The commit the tag points at: a tag can move, and tool_versions must name the bytes that were built.
ARG SYFT_COMMIT=30f4bce762f31136e055f2965185f12eb95fbe47
RUN git init -q /src \
    && cd /src && git remote add origin https://github.com/anchore/syft \
    && git fetch -q --depth 1 origin "$SYFT_COMMIT" && git checkout -q FETCH_HEAD \
    && go get golang.org/x/net@v0.62.0 github.com/andybalholm/brotli@v1.2.7 && go mod tidy \
    && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${SYFT_VERSION#v}" -o /syft ./cmd/syft

# ---------------------------------------------------------------------------
# target: full – batteries-included local-development SCA image.
#
# LAYER ORDER IS LOAD-BEARING. The JVM toolchain below is the first instruction after the base
# image, and the compiled binaries arrive afterwards through COPY --from=build. BuildKit keys this
# RUN on the base image and the command text alone, so editing anything under cmd/ or internal/
# rebuilds only the Go compile stage and reuses the toolchain layer (measured: 70s of Go compile,
# JVM layer CACHED). Moving a COPY --from=build above this RUN, or inserting an ARG or a COPY of
# repository content before it, would put a one-minute apt install plus a Gradle download on the
# critical path of every rebuild.
#
# The toolchain itself stays: JVM SCA shells out to mvn and gradle to resolve transitive dependency
# trees. --target api is the build for anyone who does not need that (roughly 320 MB against 940).
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS full
ARG GRADLE_VERSION=8.10.2
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
         openjdk-17-jdk-headless maven git ca-certificates curl unzip tini \
    && curl -fsSL "https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip" -o /tmp/gradle.zip \
    && unzip -q /tmp/gradle.zip -d /opt \
    && ln -s "/opt/gradle-${GRADLE_VERSION}/bin/gradle" /usr/local/bin/gradle \
    && rm -f /tmp/gradle.zip \
    && ln -s "$(dirname "$(dirname "$(readlink -f "$(command -v java)")")")" /opt/java-home \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -m -d /home/synapse synapse \
    && mkdir -p /home/synapse/.m2 /home/synapse/.gradle /home/synapse/project-source-artifacts \
    && chown -R synapse:synapse /home/synapse
COPY LICENSE /usr/share/licenses/synapse-ce/LICENSE
COPY NOTICE /usr/share/licenses/synapse-ce/NOTICE
COPY internal/infrastructure/report/assets/LiberationSans-LICENSE.txt /usr/share/licenses/synapse-ce/LiberationSans-LICENSE.txt
COPY --from=build /out/synapse-api /usr/local/bin/synapse-api
COPY --from=build /out/synapse-dast-helper /usr/local/bin/synapse-dast-helper
COPY --from=build /out/synapse-cli /usr/local/bin/synapse-cli
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=grype /grype /usr/local/bin/grype
# The helpers the CLI's code-quality and IaC engines shell out to. Without them `synapse-cli scan` in
# this image reported AST complexity, Helm charts and Kustomize overlays as unprocessed inputs.
COPY --from=ast-build-full /out/synapse-ast /usr/local/bin/synapse-ast
COPY --from=iac-render /out/helm /usr/local/bin/helm
COPY --from=iac-render /out/kustomize /usr/local/bin/kustomize
ENV SYNAPSE_SYFT_BIN=/usr/local/bin/syft \
    SYNAPSE_GRYPE_BIN=/usr/local/bin/grype \
    SYNAPSE_AST_BIN=/usr/local/bin/synapse-ast \
    SYNAPSE_MVN_BIN=/usr/bin/mvn \
    SYNAPSE_GRADLE_BIN=/usr/local/bin/gradle \
    SYNAPSE_PROJECT_UPLOAD_DIR=/home/synapse/project-uploads \
    SYNAPSE_ENGAGEMENT_SOURCE_DIR=/home/synapse/engagement-sources \
    SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR=/home/synapse/project-source-artifacts \
    JAVA_HOME=/opt/java-home
EXPOSE 8080
# Relative defaults such as SYNAPSE_AUP_FILE=data/aup-accepted.json resolve against this directory;
# without it the API ran from /, which the synapse user cannot write (#2061).
WORKDIR /home/synapse
USER synapse:synapse
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/synapse-api"]

# ---------------------------------------------------------------------------
# target: api – minimal local-development API image (the historical default).
# ---------------------------------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot AS api
COPY internal/infrastructure/report/assets/LiberationSans-LICENSE.txt /usr/share/licenses/synapse-ce/LiberationSans-LICENSE.txt
COPY --from=build /out/synapse-api /synapse-api
COPY --from=build /out/synapse-dast-helper /synapse-dast-helper
COPY --from=build /out/synapse-cli /synapse-cli
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=grype /grype /usr/local/bin/grype
COPY --from=build --chown=nonroot:nonroot /out/project-uploads /project-uploads
COPY --from=build --chown=nonroot:nonroot /out/project-source-artifacts /project-source-artifacts
COPY --from=build --chown=nonroot:nonroot /out/engagement-sources /engagement-sources
ENV SYNAPSE_SYFT_BIN=/usr/local/bin/syft \
    SYNAPSE_GRYPE_BIN=/usr/local/bin/grype \
    SYNAPSE_PROJECT_UPLOAD_DIR=/project-uploads \
    SYNAPSE_ENGAGEMENT_SOURCE_DIR=/engagement-sources \
    SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR=/project-source-artifacts
EXPOSE 8080
# The distroless nonroot base already starts in /home/nonroot; stating it keeps the relative data paths
# writable if the base image ever changes (#2061).
WORKDIR /home/nonroot
USER nonroot:nonroot
ENTRYPOINT ["/synapse-api"]

# ---------------------------------------------------------------------------
# target: control – the shared control-plane image (#1559 section 6).
#
# It carries what the API, the control worker and the one-shot migration Job execute, plus the trusted
# operator utilities that run against the same database: the backfills, the rollout gate, the integrity
# check and the restore verifier. No control process runs a tool: the API is dispatch-only and the
# control worker claims only data-only kinds. So the image has no egress broker, no sandbox helper or
# conformance check, no bubblewrap, no version-control client and no scanner. A control process that
# reached for one fails on the missing binary instead of running it unconfined.
#
# The binary list is an allowlist. deploy/control_image_test.go compares it with the COPY lines below,
# so adding a binary here also changes that test.
# ---------------------------------------------------------------------------
FROM debian:trixie-slim AS control
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tini \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 synapse \
    && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/synapse --shell /usr/sbin/nologin synapse \
    && install -d -o synapse -g synapse -m 0750 \
         /var/lib/synapse/engagement-sources \
         /var/lib/synapse/project-uploads \
         /var/lib/synapse/project-source-artifacts \
         /var/lib/synapse/cache
COPY internal/infrastructure/report/assets/LiberationSans-LICENSE.txt /usr/share/licenses/synapse-ce/LiberationSans-LICENSE.txt
COPY --from=build /out/synapse-api /opt/synapse/synapse-api
COPY --from=build /out/synapse-worker /opt/synapse/synapse-worker
COPY --from=build /out/synapse-migrate /opt/synapse/synapse-migrate
COPY --from=build /out/synapse-assessment-backfill /opt/synapse/synapse-assessment-backfill
COPY --from=build /out/synapse-assessment-snapshot-backfill /opt/synapse/synapse-assessment-snapshot-backfill
COPY --from=build /out/synapse-assessment-comparison-backfill /opt/synapse/synapse-assessment-comparison-backfill
COPY --from=build /out/synapse-assessment-rollout-gate /opt/synapse/synapse-assessment-rollout-gate
COPY --from=build /out/synapse-finding-lineage-backfill /opt/synapse/synapse-finding-lineage-backfill
COPY --from=build /out/synapse-identity-backfill /opt/synapse/synapse-identity-backfill
COPY --from=build /out/synapse-source-backfill /opt/synapse/synapse-source-backfill
COPY --from=build /out/synapse-assessment-integrity /opt/synapse/synapse-assessment-integrity
COPY --from=build /out/synapse-verify-restore /opt/synapse/synapse-verify-restore
# The binaries stay root-owned and read-only to the runtime user, so a compromised process cannot
# replace one even where a pod runs without readOnlyRootFilesystem.
ENV PATH=/opt/synapse:/usr/bin:/bin \
    HOME=/home/synapse \
    SYNAPSE_PROJECT_UPLOAD_DIR=/var/lib/synapse/project-uploads \
    SYNAPSE_ENGAGEMENT_SOURCE_DIR=/var/lib/synapse/engagement-sources \
    SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR=/var/lib/synapse/project-source-artifacts
WORKDIR /home/synapse
EXPOSE 8080
USER synapse:synapse
ENTRYPOINT ["/usr/bin/tini", "--", "/opt/synapse/synapse-api"]

# ---------------------------------------------------------------------------
# target: production – hardened all-in-one runtime: the control binaries plus the egress broker,
# sandbox helpers and pinned scanners. The in-cluster execution worker runs from it.
#
# It stays the last stage, so a build without --target (make docker) still produces the image it
# always did.
#
# Debian supplies bwrap. Synapse creates its seccomp BPF program itself, so no
# libseccomp runtime is needed. The OCI/Kubernetes runtime must enable
# unprivileged user namespaces for bwrap; no privileged container or SYS_ADMIN
# capability is used or required.
# ---------------------------------------------------------------------------
FROM debian:trixie-slim AS production
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
         bubblewrap ca-certificates curl git tini \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 synapse \
    && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/synapse --shell /usr/sbin/nologin synapse \
    && install -d -o synapse -g synapse -m 0750 \
         /var/lib/synapse/project-uploads \
         /var/lib/synapse/project-source-artifacts \
         /var/lib/synapse/cache
COPY LICENSE /usr/share/licenses/synapse-ce/LICENSE
COPY NOTICE /usr/share/licenses/synapse-ce/NOTICE
COPY internal/infrastructure/report/assets/LiberationSans-LICENSE.txt /usr/share/licenses/synapse-ce/LiberationSans-LICENSE.txt
COPY --from=build /out/synapse-api /opt/synapse/synapse-api
COPY --from=build /out/synapse-worker /opt/synapse/synapse-worker
COPY --from=build /out/synapse-egress-broker /opt/synapse/synapse-egress-broker
COPY --from=build /out/synapse-sandbox-check /opt/synapse/synapse-sandbox-check
COPY --from=build /out/synapse-migrate /opt/synapse/synapse-migrate
COPY --from=build /out/synapse-assessment-backfill /opt/synapse/synapse-assessment-backfill
COPY --from=build /out/synapse-assessment-snapshot-backfill /opt/synapse/synapse-assessment-snapshot-backfill
COPY --from=build /out/synapse-assessment-comparison-backfill /opt/synapse/synapse-assessment-comparison-backfill
COPY --from=build /out/synapse-assessment-rollout-gate /opt/synapse/synapse-assessment-rollout-gate
COPY --from=build /out/synapse-finding-lineage-backfill /opt/synapse/synapse-finding-lineage-backfill
COPY --from=build /out/synapse-identity-backfill /opt/synapse/synapse-identity-backfill
COPY --from=build /out/synapse-source-backfill /opt/synapse/synapse-source-backfill
COPY --from=build /out/synapse-assessment-integrity /opt/synapse/synapse-assessment-integrity
COPY --from=build /out/synapse-dast-helper /opt/synapse/synapse-dast-helper
COPY --from=build /out/synapse-callgraph /opt/synapse/synapse-callgraph
COPY --from=build /out/synapse-cspm /opt/synapse/synapse-cspm
COPY --from=ast-build /out/synapse-ast /opt/synapse/synapse-ast
COPY --from=build /out/synapse-cli /opt/synapse/synapse-cli
COPY --from=build /out/synapse-verify-restore /opt/synapse/synapse-verify-restore
COPY --from=syft /syft /opt/synapse/syft
COPY --from=grype /grype /opt/synapse/grype
RUN chown -R synapse:synapse /opt/synapse
ENV PATH=/opt/synapse:/usr/bin:/bin \
    HOME=/home/synapse \
    SYNAPSE_SYFT_BIN=/opt/synapse/syft \
    SYNAPSE_GRYPE_BIN=/opt/synapse/grype \
    SYNAPSE_DAST_HELPER_BIN=/opt/synapse/synapse-dast-helper \
    SYNAPSE_CSPM_HELPER_BIN=/opt/synapse/synapse-cspm \
    SYNAPSE_TAINT_CALLGRAPH_BIN=/opt/synapse/synapse-callgraph \
    SYNAPSE_PROJECT_UPLOAD_DIR=/var/lib/synapse/project-uploads \
    SYNAPSE_ENGAGEMENT_SOURCE_DIR=/var/lib/synapse/engagement-sources \
    SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR=/var/lib/synapse/project-source-artifacts
WORKDIR /home/synapse
EXPOSE 8080
USER synapse:synapse
ENTRYPOINT ["/usr/bin/tini", "--", "/opt/synapse/synapse-api"]
