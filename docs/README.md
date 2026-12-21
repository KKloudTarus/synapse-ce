# Documentation in this repository

Start with the [user guide](guide/README.md) to install Synapse, run a scan, or operate a deployment. The [published guide](https://synapse.kkloudtarus.net/docs/) has the same pages and a searchable sidebar.

| If you are looking for | Go to |
| --- | --- |
| Product guides and operator runbooks | [Guide](guide/README.md) |
| Connect a provider or set up delivery | [Connect services](guide/integrations.md) and [notifications](guide/notifications.md) |
| Ticket and report delivery contracts | [Ticketing architecture](guide/ticketing-foundation.md) and [publishing architecture](guide/docpublish-foundation.md) |
| The reasons behind an architecture decision | [Architecture decision records](adr/) |
| Subsystem designs and policy details | [Architecture notes](architecture/) and the [offensive policy](redteam/offensive-policy.md) |
| Finding ownership API endpoints or shipped rule coverage | [Finding ownership API](ownership-api.md) and [rule coverage matrix](reference/rule-coverage-matrix.md) |
| Benchmark manifests and performance measurements | [Benchmark data](benchmarks/) |
| Evidence from delivery, publishing, and certification checks | [Evidence](evidence/) |

## Editing the guide

Edit the page in [guide/](guide/). Pages in [guide/repository/](guide/repository/) carry a link to their canonical source. For those pages, edit the source and refresh the published copy.

When adding a guide, include it in the [MkDocs navigation](../mkdocs.yml). The [Pages workflow](../.github/workflows/docs.yml) builds the guide under `/docs/` and serves the [landing page](index.html) at `/`.
