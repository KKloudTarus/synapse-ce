# pnpm direct requests in the two offline CLI exports

Issue #2146 reconciles the native JSON and CycloneDX projections of direct pnpm
declarations. PR #2199 carried requests through the native SBOM, but left the two CLI
exports unmeasured against `web/` at `8182c72e`. The tested commit is `3e4502f6`.

The inputs are `web/package.json` and `web/pnpm-lock.yaml` from
`8182c72e08d762566b9170e543f4b4be976db6f8`. Their Git blob IDs are
`ba855bcb86f2a930f041d0da5358623da7fa9264` and
`65141c7147a49852feabf079b6b4cccc79c79289`. Extract only those two files with
`git show 8182c72e08d762566b9170e543f4b4be976db6f8:web/package.json` and
`git show 8182c72e08d762566b9170e543f4b4be976db6f8:web/pnpm-lock.yaml`. No dependency
installation is used. Put them in `<dir>/in` for scanning and keep identical copies in
`<dir>` for the checker's truth.

Run from the module root with `<dir>` outside the checkout:

```sh
go build ./cmd/synapse-cli
./synapse-cli scan <dir>/in --mode licenses --offline --json > <dir>/native.json
./synapse-cli scan <dir>/in --mode licenses --offline --sbom > <dir>/cdx.json
go run docs/evidence/pnpm-direct-requests/checker.go <dir>
```

Three repetitions (`/tmp/m2146-1`, `/tmp/m2146-2`, `/tmp/m2146-3`) all produced the same
line:

```text
ok lock_packages=535 lock_pairs=908 direct=46 caret=43 pins=3 production=25 development=21 native_packages=535 native_locations=535 native_direct=46 native_declarations=46 native_pairs=908 cdx_packages=535 cdx_locations=535 cdx_direct=46 cdx_pairs=908
```

The checker exits `0` only on a match; a mismatch prints one `mismatch:` line and exits
`1`. Truth comes only from `package.json` (project identity) and the `pnpm-lock.yaml` `.`
importer, packages and snapshots. Neither export supplies truth for the other. The
checker requires 535 package identities, 908 unique package pairs, 46 direct targets, 43
caret requests, 3 exact pins, 25 production and 21 development targets, including
`react` `^19.3.1`, `fflate` `0.8.3` and `@types/node` `26.6.11` by exact declaration. It
compares native project rows, declarations, `RequestedRanges` and package pairs, and
CycloneDX direct endpoints and package pairs. Every native `Location`/`Locations` and
CycloneDX occurrence must name the supplied `pnpm-lock.yaml`, and dangling or duplicate
references are rejected. CycloneDX has no request metadata, so only its endpoints and
pairs are compared.

Three negative controls were tested on copies with locations rewritten to each copy's
lockfile (the edge-owner control in both exports):

- Changing one native request (`react` `^19.3.1` to `~19.3.1`) produced
  `mismatch: native declarations[19] = "pkg:npm/react@19.3.1|dependencies|react|~19.3.1", want "pkg:npm/react@19.3.1|dependencies|react|^19.3.1"`.
- Moving one edge owner
  (`pkg:npm/%40babel/code-frame@7.29.7 -> pkg:npm/%40babel/helper-validator-identifier@7.29.7`
  to `pkg:npm/%40babel/code-frame@8.1.5`) produced
  `mismatch: native package pair missing pair pkg:npm/%40babel/code-frame@7.29.7 -> pkg:npm/%40babel/helper-validator-identifier@7.29.7`
  in native JSON and
  `mismatch: cdx package pair missing pair pkg:npm/%40babel/code-frame@7.29.7 -> pkg:npm/%40babel/helper-validator-identifier@7.29.7`
  in CycloneDX.
- Changing one lockfile importer request (`react` `^19.3.1` to `~19.3.1`) produced
  `mismatch: lockfile declaration dependencies/react = "^19.3.1" not found`.

These measurements ran offline in a Go 1.27.3 Linux/amd64 container on the two pinned
input files only. `checker.go` carries `//go:build ignore` and is not part of the module
build. No claim is made for other lockfiles or revisions.
