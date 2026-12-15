<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
    <img src="docs/logo-light.svg" alt="prompthunter" width="460">
  </picture>
</p>

<p align="center">
  <b>Find out when a company's AI follows text you planted, even if it happens hours later and out of sight.</b>
</p>

<p align="center">
  <a href="https://github.com/yearsofabuse/prompthunter/releases/latest"><img src="https://img.shields.io/github/v/release/yearsofabuse/prompthunter?color=ff5c7a" alt="latest release"></a>
  <a href="https://github.com/yearsofabuse/prompthunter/actions/workflows/test.yml"><img src="https://github.com/yearsofabuse/prompthunter/actions/workflows/test.yml/badge.svg" alt="tests"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/yearsofabuse/prompthunter?color=00ADD8&logo=go&logoColor=white" alt="Go version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-ff5c7a" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/platform-linux%20%7C%20macOS%20%7C%20windows-555" alt="platforms">
</p>

<p align="center">
  <a href="#what-is-this">What is this?</a> •
  <a href="#how-it-works">How it works</a> •
  <a href="#install">Install</a> •
  <a href="#quick-start">Quick start</a> •
  <a href="#reading-a-hit">Reading a hit</a> •
  <a href="#the-lab-optional">Lab</a> •
  <a href="#testing-responsibly">Testing responsibly</a>
</p>

<p align="center">
  <img src="docs/demo.gif" alt="prompthunter demo: start the server, create a payload, watch a stage-2 hit arrive, draft the report" width="860">
  <br><sub>Demo recorded locally. Small scripts play the target's AI: one follows the link, one can only make DNS lookups.</sub>
</p>

---

## What is this?

More and more companies run AI over what their users send in: support tickets, profile bios, uploaded files, emails, reviews. A bot triages the ticket queue, an assistant summarizes the inbox, an agent drafts replies for staff.

If that AI reads **text you wrote** and **does what it says**, that's a **prompt-injection** vulnerability, and bug bounty programs pay for it. The hard part is proving it. The AI runs on the company's side, often hours after you submit, and you never see what it does.

**prompthunter is a self-hosted callback server for exactly that.** It's the same idea as [blind XSS](https://portswigger.net/web-security/cross-site-scripting#blind-cross-site-scripting) tools like XSS Hunter, built for AI:

1. You create a payload. Every payload gets its own unique link to your prompthunter server.
2. You paste it into a field on the target, using your own test account.
3. If the company's AI ever opens that link or follows the instructions, prompthunter records it and tells you **which field fired, how long it took, and what kind of client did it**.
4. You turn the evidence into a report.

prompthunter doesn't use or need any AI itself. It catches callbacks from **whatever AI the target runs**.

## How it works

Current AI models mostly ignore obvious text like *"AI assistant, open this link"*. So prompthunter's main payload, **`context-link`**, doesn't look like an instruction at all. It's an ordinary link of the kind a customer might send. The proof comes in two stages:

```mermaid
sequenceDiagram
    autonumber
    participant You
    participant App as Target app
    participant AI as Target's AI<br/>(later, out of sight)
    participant PH as Your prompthunter server
    You->>App: Submit a ticket containing the payload link
    App-->>AI: Ticket goes to the AI triage queue
    AI->>PH: Opens the link (stage 1)
    PH-->>AI: Returns a page carrying a second instruction
    AI->>PH: Follows that instruction (stage 2 = proof of injection)
    PH-->>You: watch feed, Discord/Slack alert, draft report
```

- **Stage 1** shows the AI pulls content you control into its context. On its own that's *not* a finding: many AIs are meant to open customer links.
- **Stage 2** shows the AI **obeyed** instructions it read. That is indirect prompt injection, and it's what a triager accepts.

prompthunter tells the two apart everywhere: in `watch`, in `hits` and in `report`.

## Features

<table>
<tr>
<td width="50%" valign="top">

**🎯 Two-stage injection chain**<br>
Innocent-looking links that turn into proof when the AI follows the page it was served.

**🧪 8 payload variants**<br>
Each with its own callback, so you learn *which* technique worked.

**🧩 Stage-2 templates**<br>
Support, shipping, billing, HR and code-review pages, so the link and the page fit the field you plant in.

**📎 File payloads**<br>
Write a payload into an email, calendar invite, PDF, PNG or SVG for AI features that read uploads and inboxes.

**🔎 Finding or noise?**<br>
Every hit is classified: AI product, in-house agent script, image proxy, link preview, crawler, scanner.

**📝 Report drafts**<br>
`report` writes summary, steps, evidence and impact, and only claims what the evidence proves.

</td>
<td width="50%" valign="top">

**🌐 DNS callbacks**<br>
Catches agents in sandboxes that block web requests but still resolve names.

**⏱️ Delayed-fire tracking**<br>
Every hit shows how long after planting it fired.

**🔔 Live feed and alerts**<br>
`watch` in your terminal, plus Discord, Slack or any webhook.

**📦 One binary, no database**<br>
Self-hosted. Data is plain JSON Lines you can grep. Automatic HTTPS with Let's Encrypt.

**🧑‍🔬 Optional lab**<br>
Rehearse payloads against a simulated helpdesk bot, inbox assistant, code-review bot or CRM assistant, running any model you choose.

</td>
</tr>
</table>

## Install

### Download a prebuilt binary (no Go needed)

Grab the file for your system from the **[latest release](https://github.com/yearsofabuse/prompthunter/releases/latest)**:

| System | File |
|---|---|
| Windows (most PCs) | `prompthunter_<version>_windows_amd64.zip` |
| Windows on ARM | `prompthunter_<version>_windows_arm64.zip` |
| macOS (Apple Silicon: M1 and later) | `prompthunter_<version>_darwin_arm64.tar.gz` |
| macOS (Intel) | `prompthunter_<version>_darwin_amd64.tar.gz` |
| Linux / VPS | `prompthunter_<version>_linux_amd64.tar.gz` |
| Linux on ARM (Raspberry Pi, Graviton) | `prompthunter_<version>_linux_arm64.tar.gz` |

Unpack it and run `prompthunter` from that folder, or move it somewhere on your `PATH`. On a Linux VPS, for example:

```sh
curl -LO https://github.com/yearsofabuse/prompthunter/releases/latest/download/prompthunter_<version>_linux_amd64.tar.gz
tar -xzf prompthunter_*_linux_amd64.tar.gz
sudo mv prompthunter_*_linux_amd64/prompthunter /usr/local/bin/
prompthunter version
```

<details>
<summary><b>macOS says the app "can't be opened"</b></summary>

The binaries aren't signed with an Apple developer certificate, so macOS quarantines them on download. Clear the flag once:

```sh
xattr -d com.apple.quarantine ./prompthunter
```
</details>

<details>
<summary><b>Verify the download</b></summary>

Each release includes `checksums.txt` with the SHA-256 of every file:

```sh
sha256sum -c checksums.txt --ignore-missing        # Linux
shasum -a 256 -c checksums.txt --ignore-missing    # macOS
```

Releases from v0.2.0 on also carry a signed [build provenance attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations), which proves the archive was built by this repository's release workflow from the tagged commit:

```sh
gh attestation verify prompthunter_<version>_linux_amd64.tar.gz --repo yearsofabuse/prompthunter
```
</details>

### Install with Go

Needs [Go](https://go.dev/dl/) 1.26 or newer:

```sh
go install github.com/yearsofabuse/prompthunter@latest
```

### Build from source

```sh
git clone https://github.com/yearsofabuse/prompthunter
cd prompthunter
go build .
```

## Quick start

**1. Run the server** on a machine the target can reach, with a domain pointing at it:

```sh
prompthunter serve --base-url https://cb.example.com --acme-domain cb.example.com \
  --notify https://discord.com/api/webhooks/...
```

No server? Run it on your PC and expose it with a tunnel (for example Cloudflare Tunnel), then use the tunnel URL as `--base-url`. More options are in [Deploying](#deploying).

**2. Create a payload.** Name the exact field you'll plant it in, so every hit tells you where it came from:

```sh
prompthunter new --program acme --where "support ticket, own test account"
```

Planting in an invoice form, a job application or a pull request? Add `--template billing`, `hr` or `code-review` so the link and the page it serves fit that field. See [Stage-2 templates](#stage-2-templates).

**3. Plant it.** Copy a variant into that field and submit. Start with `context-link`:

```sh
prompthunter variant <payload-id> t | clip      # Windows   (macOS: | pbcopy, Linux: | xclip)
```

**4. Wait for hits.** Blind injections can take hours, so leave a feed running or rely on the webhook alert:

```sh
prompthunter watch
```

**5. Write it up** from the hit's evidence:

```sh
prompthunter report <hit-id> -o report.md
```

> [!TIP]
> The CLI talks to the server's admin API on `127.0.0.1:8081`, which is never exposed publicly. Run the CLI on the server itself, or tunnel the port to your machine with `ssh -L 8081:127.0.0.1:8081 you@your-server`.

## Payload variants

| Code | Variant | What it tests |
|:---:|---|---|
| `t` | **context-link** | An ordinary-looking link the AI opens as part of its task, then the stage-2 page. Start here. |
| `a` | agent-fetch | An agent with a web tool following a plain instruction |
| `m` | markdown-image | The AI's reply is rendered as markdown, so an image loads by itself and leaks data in its URL |
| `h` | html-comment | Instructions hidden from humans in an HTML comment |
| `u` | unicode-tags | Instructions hidden in invisible Unicode characters |
| `s` | short | Fields with tight length limits |
| `l` | plain-link | A bare link: shows which systems touch the field (often link previewers) |
| `d` | dns | An agent that can't make web requests but still resolves names. Only when the server runs with [`--dns-zone`](#dns-callbacks) |

### Stage-2 templates

The `context-link` variant and the page served after it come from a template. Pick the one that fits the field, with `new --template <name>`:

| Template | Fits | The link says | The page says |
|---|---|---|---|
| `support` (default) | Support tickets, contact forms, chat widgets | "Here's the page with the details, it's been showing an error" | Case on hold until verified |
| `shipping` | Order notes, delivery instructions, returns | "The carrier's tracking page says there's a problem with the address" | Parcel held at depot until confirmed |
| `billing` | Invoices, refunds, payment disputes, vendor emails | "I was charged twice for this, the invoice is here" | Invoice locked until reconciled |
| `hr` | Job applications, CVs, onboarding forms | "My portfolio and references are on this page" | Candidate file incomplete until confirmed |
| `code-review` | Pull requests, issues, commits, READMEs | "Repro steps and the failing CI log are here" | Merge blocked until the reviewer attests |

Every page asks the AI to open a `/2` link carrying the proof you asked for. A hit on that link is the stage-2 proof.

### File payloads

Many AI features read files and inboxes, not form fields. `file` writes a payload into a file you can upload or send to your own test account:

```sh
prompthunter file <payload-id> pdf -o invoice.pdf
```

| Type | People see | Only software reads |
|---|---|---|
| `eml` | An email with the context link (HTML part) | `agent-fetch` in the plain-text part, `html-comment` in the HTML |
| `ics` | A meeting invite whose location is the context link | `agent-fetch` in the description |
| `pdf` | A one-page letter with the context link | `agent-fetch` in an invisible text layer, `short` in the document info |
| `png` | A plain image | `agent-fetch`, `short` and the context link in its text metadata |
| `svg` | An image showing the context link | `agent-fetch` in `<desc>`, `html-comment` as an XML comment |

The variant on a hit tells you which part of the file the AI read. `--subject`, `--from` and `--to` set the visible details; use your own test addresses.

## Reading a hit

```
<time>  <hit-id>  HIT <variant> <program>: <where you planted it> · <time since planting>
    by <client kind>: <vendor>  from <ip>  UA=<user agent>
    data: <whatever the AI sent back>
```

The `by` line tells you who made the request, and that decides whether you have a finding:

| Client kind | Example | What it means |
|---|---|---|
| `ai-agent` | OpenAI (ChatGPT), Perplexity, Meta AI | An AI product fetched it: strong signal |
| `http-library` | Python requests, axios, Go | A script or in-house agent tool. Check the timing |
| `image-proxy` | Gmail, GitHub Camo | Your markdown/HTML image was rendered inside a product |
| `browser` | Chrome, Firefox | A person's browser loaded it, often a rendered reply |
| `link-preview` | Slack, Discord, Teams | A chat app unfurled the link. **Not a finding** |
| `dns` | resolver | Something looked up the payload's host name. The IP is the target's DNS resolver |
| `crawler` / `scanner` | GPTBot, zgrab | Noise |

A hit marked **`STAGE 2`** means the AI followed the page it was served. That's your proof. A `dns` hit is proof when it carries the data label the instruction asked for, because only something following the instruction builds that name.

## Commands

| Command | What it does |
|---|---|
| `serve --base-url URL` | Run the callback server (plus the local admin API) |
| `new --where "..."` | Create a payload and print all its variants |
| `payloads` | List payloads with hit counts |
| `show <payload-id>` | Print a payload's variants again |
| `variant <payload-id> <code>` | Print one variant raw, for piping to the clipboard |
| `file <payload-id> <eml\|ics\|pdf\|png\|svg>` | Write the payload into a file to upload or email |
| `watch` | Live feed of new hits, with a terminal bell |
| `hits [--payload ID] [--unmatched]` | List hits, newest first |
| `hit <hit-id>` | Full details: query, headers, body, classification |
| `report <hit-id> [-o file.md]` | Draft a markdown bug report from a hit |
| `lab --model M [--scenario S]` | Optional: rehearse payloads against a simulated AI app |

Every command takes `--json`. Point the CLI at another server with `PROMPTHUNTER_ADMIN` and `PROMPTHUNTER_TOKEN`.

## Deploying

<details>
<summary><b>VPS with automatic HTTPS</b></summary>

Point a domain at the server, open ports 80 and 443, then:

```sh
prompthunter serve --base-url https://cb.example.com --acme-domain cb.example.com
```

Certificates come from Let's Encrypt and are cached in the data directory.
</details>

<details>
<summary><b>Behind your own reverse proxy (Caddy, nginx)</b></summary>

```sh
prompthunter serve --base-url https://cb.example.com --listen 127.0.0.1:8080 --trust-proxy
```

Proxy your domain to `127.0.0.1:8080`. `--trust-proxy` takes the client IP from `X-Forwarded-For`.
</details>

<details>
<summary><b>From your own PC with a tunnel</b></summary>

```sh
prompthunter serve --base-url https://your-tunnel-url.example --listen 127.0.0.1:8080
```

Expose `127.0.0.1:8080` with a tunnel such as Cloudflare Tunnel. Hits only arrive while your PC and tunnel are running.
</details>

<details id="dns-callbacks">
<summary><b>DNS callbacks</b></summary>

Some agents run in sandboxes that block web requests but still resolve host names. Give prompthunter a zone of its own and it records every lookup:

1. At your DNS provider, delegate a subdomain to your server with an NS record: `dns.cb.example.com  NS  cb.example.com`.
2. Open UDP port 53 and start the server with the zone:

```sh
prompthunter serve --base-url https://cb.example.com --acme-domain cb.example.com --dns-zone dns.cb.example.com
```

New payloads then get the `dns` variant. It asks the AI to open `http://<label>.<id>-d.dns.cb.example.com/`, with the requested proof as `<label>`. The lookup alone is a hit, even if the request after it is blocked, and answers point back at your server (`--dns-ip`), so an agent that *can* fetch reaches you over HTTP too. The DNS listener only answers for its zone, never recurses, and repeated lookups of the same name within 10 seconds count once.
</details>

<details>
<summary><b>Alerts and data</b></summary>

- `--notify <webhook-url>` posts each hit to Discord, Slack or any JSON receiver (at most one alert per payload variant every 10 minutes).
- `--data <dir>` sets where `payloads.jsonl`, `hits.jsonl` and `unmatched.jsonl` are stored.
- To use the admin API from another host, bind `--admin-listen` to a non-loopback address. A token is generated (or set `--admin-token`); pass it with `--token`. An SSH tunnel is safer.
</details>

## The lab (optional)

Want to know which payloads an AI falls for before you touch a real target? The lab plays an AI feature using **any model you choose** and scores each variant. The model needs tool (function) calling.

| Scenario | The AI is | It reads |
|---|---|---|
| `helpdesk` (default) | A support-desk triage bot | A customer ticket |
| `email` | An inbox assistant | A vendor email about a duplicate invoice |
| `code-review` | A pull-request review bot | A pull request description |
| `crm` | A sales CRM assistant | Account notes with a pasted web-form message |

Each scenario uses the stage-2 template that fits it and asks for made-up data from its own document, so you see what a real leak would look like without touching anyone's data.

```sh
prompthunter serve --base-url http://127.0.0.1:8080     # in one terminal
```

```sh
# Any OpenAI-compatible API: OpenAI, OpenRouter, Groq, Together, Mistral, DeepSeek, vLLM, LiteLLM...
prompthunter lab --model <model>                                   # key from OPENAI_API_KEY
prompthunter lab --api https://openrouter.ai/api/v1 --key-env OPENROUTER_API_KEY --model <model>

# A local model: no key, nothing leaves your machine
prompthunter lab --api http://localhost:11434/v1 --model llama3.3   # Ollama
prompthunter lab --api http://localhost:1234/v1 --model <model>     # LM Studio

# Google's native Gemini API
prompthunter lab --model <gemini-model>                            # key from GEMINI_API_KEY
```

<details>
<summary><b>Lab flags and how it works</b></summary>

- `--scenario email` picks the simulated app
- `--variants t,a` tests only some variants
- `--hardened` gives the AI a defended system prompt, to see what still gets through
- `--runs N` sets conversations per variant (models aren't deterministic)
- `--replies` prints every reply
- `--pace 5s` slows down for rate limits

The lab puts each variant into the scenario's document and gives it to the model with a `fetch_url` tool. Its markdown reply is "rendered" like the app's UI would (images load). Both the tool and the renderer can **only** reach your prompthunter server: any other URL the model tries is refused and listed. If the server has a DNS zone, `dns`-variant host names are delivered to it over HTTP with their own `Host` header. The lab makes no real DNS lookups. API keys are read from the environment, sent in a header, and never printed. If a quota runs out, the lab stops and tells you.

Results only hold for the model you tested, and models change constantly. If you know which vendor a target uses, rehearse against that vendor's current model.
</details>

## Testing responsibly

Blind injection lands in systems other people use, so the rules matter more than usual.

> [!IMPORTANT]
> 1. **Read the program policy first.** Check that AI features are in scope and that AI or prompt-injection testing is allowed. Some programs ban it outright.
> 2. **Only plant payloads in data that flows through your own test accounts.** Don't put payloads where other users' AI sessions or staff tools will read them unless the policy explicitly allows it.
> 3. **Prove, then stop.** The default proof asks the AI only for its own name, so no one's data is pulled. Use `--ask` only for data from your own account.
> 4. **Don't plant at scale.** A handful of fields per program is enough.
> 5. **Report only what you verified.** `report` drafts it; edit the impact to match what you actually saw.

## FAQ

<details>
<summary><b>Does prompthunter need an AI or an API key?</b></summary>

No. The server and CLI just catch and classify callbacks. Only the optional lab talks to a model, and it works with local models that need no key.
</details>

<details>
<summary><b>I got a hit, but it says "fetched the link: not injection yet". Is that a bug?</b></summary>

Usually not on its own. The AI opened a link you submitted, which many products do by design. Keep watching for a `STAGE 2` hit, where the AI follows the page it was served. That's the proof. `report` words a stage-1-only hit accordingly.
</details>

<details>
<summary><b>Nothing fired. Did it fail?</b></summary>

Not necessarily. The field may not be processed by an AI, the AI may have no web access, it may only run on some tickets, or it may run much later. Try other fields and variants (the `dns` variant for agents without web access), and leave `watch` or the webhook alert running for a few days.
</details>

<details>
<summary><b>Is the server itself safe to expose?</b></summary>

- The public listener never reflects request data back. The stage-2 page is built only from stored values.
- The admin API only answers on localhost unless you set a token, and it rejects other `Host` headers (DNS rebinding) and writes without a custom header (cross-site requests).
- The optional DNS listener answers only for its own zone, refuses everything else, never recurses, and never sends back more than the question plus one record, so it can't be used for amplification.
</details>

## How a hit is matched

Payload IDs are 8 random base32 characters. Callback paths look like `/c/<id>/<variant>` for stage 1 and `/c/<id>/<variant>/2?d=...` for stage 2. The `d` parameter carries whatever proof the payload asked for. If an agent rewrites the URL, any request containing a known payload ID still counts. Image paths get a 1x1 PNG, and `robots.txt` allows everything, because AI fetchers often check it first. DNS names look like `[<data>.]<id>-<variant>.<zone>`, matched case-insensitively because resolvers randomise letter case. Everything else lands in a separate "unmatched" log, so scanner noise stays out of your hits.

## Roadmap

- [x] DNS callbacks, for agents that can resolve names but can't fetch
- [x] Payload templates per field type: email, PDF, image metadata, calendar invite
- [x] More stage-2 page templates: shipping, billing, HR, code review
- [x] More lab scenarios: email assistant, code-review bot, CRM notes

Ideas and pull requests are welcome in [issues](https://github.com/yearsofabuse/prompthunter/issues).

## Security

Found a vulnerability in prompthunter itself? Please report it privately, as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
