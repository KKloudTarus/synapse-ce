# Frozen OpenCode dependency graph

`frozen-opencode-graph.json.gz` is the dependency graph the dependency-index checks run on: 1,903 components
and 3,893 directed pairs. It holds component names, versions and package URLs, and the `depends_on` edges
between them. It holds no source code.

## Source

- Repository: https://github.com/anomalyco/opencode, commit `c9ae89a38b3330456c1349c40b757248eba00c43`.
- Input: the root `bun.lock` (SHA-256 `4454f3babd8f5dd692a77c541bc120d4b97756c53947ab8a482364154d749cc5`) with
  the root and workspace `package.json` files. `github/`, `sdks/vscode/` and `packages/console/resource/` are
  left out, because each carries its own `bun.lock`.
- Producer: the owned SBOM producer (`ownsbom.DefaultRegistry().Generate`) at
  `8182c72e08d762566b9170e543f4b4be976db6f8`. The producer on current main emits 4,413 pairs for the same
  input, so the graph is frozen at that revision rather than regenerated.
- License of the source project: MIT, Copyright (c) 2025 opencode.

## Checks that use it

- `TestFrozenOpenCodeGraphMatchesLegacy` compares the index against the previous implementation for every
  component (1,555 nonempty paths, 348 absent) and every node.
- `BenchmarkFrozenOpenCodeReach` times the previous implementation against the index for every component, 16
  components and one component.
- `BenchmarkFrozenOpenCodeLicenseAudit` (`internal/usecase/sca`) times the component license audit, which
  classifies dependencies without building paths.

One timed pass per fresh process, two CPUs and a 2 GiB address-space limit:

```
go test -c -o sbom.test ./internal/domain/sbom
cd internal/domain/sbom
(ulimit -v 2097152; GOMAXPROCS=2 taskset -c 0,1 ../../../sbom.test -test.run='^$' \
  -test.bench='FrozenOpenCodeReach/index/all$' -test.benchtime=1x -test.benchmem)
```
