# Security policy

## Reporting a vulnerability

Please report vulnerabilities in prompthunter privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue.

Include what you found, how to reproduce it and what an attacker could do with it. You should get a first answer within a week. Fixes are released as a new version, and the advisory credits you unless you ask otherwise.

Only the latest release is supported.

## In scope

prompthunter runs on the internet and handles requests from untrusted clients, so these matter most:

- the public callback listener and the DNS listener (anything that lets a request read data, change data, crash the server or run code)
- the admin API's protections (loopback `Host` check, `X-Prompthunter` header, admin token)
- output from `hits`, `hit`, `watch`, `report` and webhook alerts that lets request data escape (terminal escape sequences, markdown or mention injection)
- the lab's sandbox, which must only let the model reach the prompthunter server
- the release pipeline and published binaries

## Out of scope

- Payload text that works as prompt injection: that is what the tool is for.
- Floods that the per-minute recording limits already handle (requests are answered but not stored).
- Problems that need access to the machine running the server or to its data directory.

## How prompthunter protects itself

- The public listener never reflects request data. The stage-2 page is built only from stored values.
- Recording is rate-limited per source and in total, unmatched bodies are cut to 2 KB, and HTTP headers are capped at 32 KB.
- The admin API listens on localhost by default and requires a token when it doesn't.
- The DNS listener answers only for its own zone, never recurses and never answers with more than one record.
- Request data shown in the terminal, in reports and in webhook alerts is escaped or defanged.
- Data files are created readable only by the user running the server.
- Release binaries are built by GitHub Actions with pinned action versions and ship with SHA-256 checksums and a signed build provenance attestation.
