# Recorded subfinder output

Output of the real subfinder v2.6.6 (`go install` of the version pinned in `scripts/install-tools.sh`),
run with the production arguments `-json -stats -nc -duc -d example.com`.

Each run used a container with no network except loopback. For a source that should answer, `/etc/hosts`
pointed its host name at a local HTTPS server that sent the response below. Every other host name failed
to resolve, and nothing listened on the crt.sh database port. No real source was contacted. API keys are
fake (`FAKEKEY...`) and were set in the provider configuration file. Standard output was empty except in
`names-partial`.

| File | Sources |
| --- | --- |
| `offline` | none reachable |
| `empty` | every source without a key answers with no names, except dnsdumpster (unreachable) and the crt.sh database |
| `crtsh-https-only` | only `https://crt.sh` answers, with no names |
| `partial` | only hackertarget answers, with no names |
| `names-partial` | only hackertarget answers, with two names |
| `keyed-offline` | none reachable; keys for builtwith, shodan, bevigil, c99, virustotal and hunter |
| `keyed-empty` | only virustotal answers, with no names; key for virustotal |
| `keyed-verbose` | builtwith answers 403, the rest are unreachable; keys for builtwith and shodan; `-v` added, so that the source errors with their request URLs are printed |

Trailing spaces of the banner and empty lines at the end were removed after recording.
