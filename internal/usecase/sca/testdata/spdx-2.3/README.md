# Pinned SPDX 2.3 JSON schema

`spdx-schema.json` is a byte-for-byte copy of the official SPDX 2.3 JSON schema from the
SPDX specification repository:

- URL: `https://raw.githubusercontent.com/spdx/spdx-spec/03e110136bf4fc22a8503617c615a1bf73a1a88d/schemas/spdx-schema.json`
- Commit: `03e110136bf4fc22a8503617c615a1bf73a1a88d` (branch `support/2.3`)
- SHA-256: `4126dc29f15e92feec92e9622f4939131ad58b125d6f578aa93e980a6e6f3212`

The schema is published under the Creative Commons Attribution 3.0 Unported license; the
upstream license text is in `LICENSE`. It is used only by tests, which validate the SPDX 2.3
export against it. `TestVendoredSPDXSchemaProvenance` checks the SHA-256 above.

Do not edit the schema to fit an export. To upgrade, download the file from a new upstream
commit, update the URL, commit and SHA-256 here and in the test, and rerun the export tests.
