# Renderer and AST coverage in the full Compose image

All three repetitions matched on seven rendered inputs and 26 outcomes across eight rules.
The configured and independent runs had no remaining rule differences. Removing either
renderer made coverage partial, even when scanning the raw sources produced more findings.

## Runtime

The measured revision was `90ae15e5e214499c9f52ab82f0cfafcdd769b6e7`.
The unmodified [full Compose stack](../../../deploy/docker-compose.full.yml) ran on Docker
Desktop for Linux/amd64. A local override suppressed host port publication and set limits.
Both init jobs exited successfully and the API, database, S3 and web services were healthy.
The API container had 2 CPUs and 1,536 MiB throughout. PostgreSQL, S3 and web had
384, 256 and 128 MiB respectively.

| Component | Observed identity |
| --- | --- |
| Running API image ID | `sha256:55323bbcc07a53b845ac0a27327b099aa63849d336780cf48b9dcf255b99fcad` |
| Helm | `v4.3.3+gcd79a89` |
| Kustomize | `v5.8.3` |
| synapse-ast | Go 1.27.3, module `(devel)`, SHA-256 `57c8a90abddf4524b781410aecf8561e2c073b34029f412a2709a01721e85ea5` |

The image was built locally. The digest identifies its image configuration. The AST binary
has no version subcommand, so its identity comes from Go build metadata and the binary hash.

## Results per repetition

| Rendering | Coverage | Outcomes | Distinct rules | Missing overlays | Missing charts |
| --- | --- | ---: | ---: | ---: | ---: |
| Both helpers | Complete | 26 | 8 | 0 | 0 |
| Independent renders | Complete | 26 | 8 | 0 | 0 |
| Helm only | Partial | 65 | 22 | 6 | 0 |
| Kustomize only | Partial | 23 | 8 | 0 | 1 |
| Neither | Partial | 62 | 22 | 6 | 1 |

[Run counts](comparisons.csv) and [per-rule counts](rules.csv) cover all 15 scans.
The CLI returned status 1 in each case at the high-severity threshold. The table uses the
IaC engine's coverage field. The CLI's `iac_unprocessed_inputs` entries matched every
expected path, kind and reason, including multiplicity, in [all 15 runs](unprocessed.csv).
[Isolating each input](isolated-inputs.csv) reproduced the missing input and partial
coverage in 21 of 21 runs.

## Reproduction and comparison

1. Use the [helper panel](../../../internal/infrastructure/tools/misconfig/testdata/helper_panel)
   from the measured revision with LF line endings. Verify all 23 [identities](identities.csv)
   inside the running API container before scanning.
2. Run `helm template synapse-scan inputs/helm/benign --skip-tests` and
   `kustomize build` on each directory under `inputs/kustomize/overlays`. Write a new
   output directory for each repeat. All [21 rendered hashes](independent-sha256.txt)
   matched the corresponding frozen YAML files.
3. Run `synapse-cli scan --offline --json` separately on the inputs and on each fresh
   output directory. Compare the multiset of input, rule, resource and title after removing
   the display location suffix. Overlay findings can point at the shared base file, so take
   their input from the overlay named in the description's `Rendered by` clause. Take the
   chart from its path and each independent input from its file name. All six normalized
   lists were identical. The [common outcome list](outcomes.txt) preserves duplicates.
4. Repeat the input scans with process-local `PATH=/usr/bin:/bin` and with a directory
   containing just one renderer prepended. Keep the installed binaries unchanged.
   The [unaffected helper checks](unaffected.csv) compare deduplication keys, titles
   and descriptions. All three Helm outcomes survived the loss of Kustomize and all
   23 Kustomize outcomes survived the loss of Helm in every repeat.
5. In each of the four availability combinations, set `SYNAPSE_AST_BIN` to the installed
   path and then to a missing path. Repeat three times. The [24 doctor checks](doctor.csv)
   showed full rendering support only with both renderers and full code quality support
   whenever AST was available. The [24 metrics checks](ast.csv) on a Python function
   named `twice` counted one function with AST enabled and reported unavailability when
   disabled. Neither change affected the other capability.

A first image export stopped for low host memory. A separate export and load succeeded.
An initial Windows archive had converted line endings. The reported measurements all used
the verified LF archive. These controls cover installed and unavailable helpers on this
image. They do not measure broken version commands or other engines.
