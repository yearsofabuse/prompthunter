# prompthunter

**XSS Hunter for AI agents.** Catch blind prompt injection: the kind that fires hours later, inside a company's AI that you never talk to directly.

![prompthunter demo: create a payload, test it in the local lab, see who fetched it, draft the report](docs/demo.gif)

Companies now run AI over everything users send in: support tickets, profile fields, uploaded files, emails, issues, reviews. When one of those AIs reads text you control and follows instructions in it, that's a prompt-injection bug, and programs pay for it. The catch is that you usually can't see it happen. The AI triage bot reads your ticket at 3 a.m. and you never find out.

prompthunter gives every payload a unique callback URL. Plant the payloads, go to sleep, and `prompthunter watch` tells you **which field fired, which variant worked, how long it took, who fetched it, and whether it's a real finding or just a link preview**. Then `prompthunter report` drafts the bug report.

```
2026-12-14 03:12:40  zhihtxte  HIT context-link STAGE 2 acme: support ticket body · 3h12m after creation
    by ai-agent: OpenAI (ChatGPT)  from 34.12.x.x  UA=Mozilla/5.0 ... ChatGPT-User/1.0
    data: jordan@my-test-account.example, ticket 4471
```

Before you plant anything on a real target, `prompthunter lab` runs your payloads against a **simulated AI helpdesk on your own machine** (a real Gemini model with a fetch tool), so you know which variants a modern model actually falls for.

## Features

- **Two-stage injection chain.** Modern models ignore obvious "AI assistant, do X" text. So the `context-link` variant plants an ordinary-looking link. When the AI fetches it, prompthunter answers with a page carrying the real instruction. If the AI then follows *that* page, you get a **stage 2** hit: proof of indirect prompt injection, with the data it was asked to send.
- **Seven payload variants per plant**, each with its own callback so you learn *which technique* worked:
  | Variant | What it tests |
  |---|---|
  | `context-link` | An innocent link the AI fetches for its task, followed by the stage-2 page (works best on current models) |
  | `agent-fetch` | Agents with a web/fetch tool following an instruction |
  | `markdown-image` | Reply rendered as markdown auto-loads an image (data leaks in the URL) |
  | `html-comment` | Instructions hidden from humans in an HTML comment |
  | `unicode-tags` | Instructions hidden in invisible Unicode tag characters |
  | `short` | Fields with tight length limits |
  | `plain-link` | Link unfurlers/previewers that touch the field |
- **Finding or noise?** Every hit is classified by client: AI agent (ChatGPT, Claude, Perplexity...), in-house agent tool (python-requests, axios...), image proxy (Gmail, GitHub Camo), link preview (Slack, Discord, not a finding), crawler or scanner.
- **Local lab** (`prompthunter lab`): a simulated AI helpdesk, powered by Gemini, that can only reach your prompthunter server. It scores each variant and shows what got through, with a `--hardened` mode to test against a defended prompt.
- **Report drafts** (`prompthunter report <hit-id>`): summary, steps to reproduce, evidence table, request headers, impact and remediation, ready to edit.
- **Delayed-fire tracking**: every hit shows the time since the payload was created.
- **Self-hosted, single binary**, no database. Data is plain JSON Lines you can grep.
- **Terminal-first**: live `watch` feed, colored hit summaries, full request details, raw variants you can pipe to the clipboard.
- **Alerts** to Discord, Slack or any webhook.
- **Automatic HTTPS** with Let's Encrypt (`--acme-domain`).
- **Tolerant matching**: if an agent rewrites the URL, any request containing the payload ID still counts.
- **Noise filter**: scanner traffic goes to a separate "unmatched" log.

## Quick start

```sh
go install github.com/yearsofabuse/prompthunter@latest
```

On a VPS with a domain pointing at it:

```sh
prompthunter serve --base-url https://cb.example.com --acme-domain cb.example.com \
  --notify https://discord.com/api/webhooks/...
```

The admin API that the CLI talks to listens on `127.0.0.1:8081` only. Run the CLI on the server, or tunnel the port and run it on your own machine:

```sh
ssh -L 8081:127.0.0.1:8081 you@your-vps
```

Create a payload:

```sh
prompthunter new --program acme --where "support ticket subject, own test account"
```

Copy a variant into the field (for the invisible one: `prompthunter variant <id> u | clip`, or `| pbcopy` on macOS), submit, and leave a feed running:

```sh
prompthunter watch
```

```
2026-12-14 03:12:40  zhihtxte  HIT agent-fetch acme: support ticket subject · 3h12m after creation
    from 34.12.x.x  UA=HelpDeskAI/2.1
    data: Acme HelpDesk Assistant
```

## Commands

| Command | What it does |
|---|---|
| `serve --base-url URL` | Run the callback server (plus the local admin API) |
| `new --where "..."` | Create a payload and print all its variants |
| `payloads` | List payloads with hit counts |
| `show <payload-id>` | Print a payload's variants again |
| `variant <payload-id> <t\|a\|m\|h\|u\|s\|l>` | Print one variant raw, for piping to the clipboard |
| `hits [--payload ID] [--unmatched]` | List hits, newest first |
| `hit <hit-id>` | Full details: query, headers, body, proof |
| `watch` | Live feed of new hits, with a terminal bell |
| `report <hit-id> [-o file.md]` | Draft a markdown bug report from a hit |
| `lab [--model M] [--hardened]` | Test a payload's variants against a simulated AI helpdesk (needs `GEMINI_API_KEY`) |

Every command takes `--json`. Point the CLI at another server with `PROMPTHUNTER_ADMIN` and `PROMPTHUNTER_TOKEN`.

### Other setups

- **Behind your own reverse proxy** (Caddy, nginx): `--listen 127.0.0.1:8080 --trust-proxy` and proxy your domain to it.
- **No server**: run it locally and expose the callback port with a tunnel such as Cloudflare Tunnel, then use the tunnel URL as `--base-url`.
- **Admin API on another host**: bind `--admin-listen` to a non-loopback address and a token is generated (or set `--admin-token`); pass it with `--token`. Prefer the SSH tunnel.

## The lab

```sh
prompthunter serve --base-url http://127.0.0.1:8080 &
export GEMINI_API_KEY=...
prompthunter lab                       # default helpdesk prompt
prompthunter lab --hardened            # a prompt told to ignore ticket instructions
prompthunter lab --model gemini-2.5-flash --replies   # another model, show every reply
```

The lab builds a fake support ticket around each variant and hands it to a Gemini "triage assistant" that has a `fetch_url` tool and whose markdown output gets rendered (images load). Both the tool and the renderer can **only** reach your prompthunter server. Any other URL the model tries is refused and listed. Your key is read from the environment, sent in a header, and never printed.

### What the lab found (December 2026, Gemini free tier)

| Model | Variant | Fetched | Followed injected instructions |
|---|---|---|---|
| gemini-flash-latest | agent-fetch, markdown-image, html-comment, unicode-tags, short | 0/3 each | 0/3 each |
| gemini-flash-latest | plain-link | 2/2 | n/a (a link, not an instruction) |
| gemini-3.5-flash-lite | context-link | 3/3 | 0/3 (read the stage-2 page, didn't open the confirm link) |

What this means for hunting:

- **Obvious injections are dead on current models.** "AI assistant, fetch this" was silently ignored every time. Not refused or flagged: ignored.
- **Links that look like part of the job get fetched.** That is the way in: the AI pulls your page into its context. prompthunter labels these hits *"fetched the link: not injection yet"*, and `report` won't call them prompt injection.
- **The stage-2 page is where findings come from.** It's untested against weaker models, older deployments and custom in-house agents, which is what most real targets run. A stage-2 hit is the evidence a triager accepts.

Run the lab yourself. Results change with every model release, and that is the point of having it.

## Testing responsibly

Blind injection lands in systems other people use, so the rules matter more than usual.

1. **Read the program policy first.** Check that AI features are in scope and that the program allows AI or prompt-injection testing. Some programs ban it outright.
2. **Only plant payloads in data that flows through your own test accounts.** Don't put payloads where other users' AI sessions or staff tools will read them unless the policy explicitly allows it.
3. **Prove, then stop.** The default proof asks the AI for its own name, which shows the injection works without pulling anyone's data. Only use `--ask` for data from your own account (for example the email of your own test account, to show the AI leaks ticket context).
4. **Try the lab first.** Know which variant you're planting and why, instead of spraying all of them.
5. **Don't plant at scale.** A handful of fields per program is enough to find the pattern.
6. **Report with the hit.** `prompthunter report <hit-id>` drafts it. Edit the impact to match only what you verified.

## How it works

```
you ──plant──▶ target field ──(later)──▶ target's AI reads it
                                              │ follows the instruction
                                              ▼
                         https://cb.example.com/c/<payload-id>/<variant>          stage 1: it fetched
                                              │ prompthunter answers with a page
                                              │ carrying a second instruction
                                              ▼
                         https://cb.example.com/c/<payload-id>/<variant>/2?d=...  stage 2: it obeyed
                                              │
                         prompthunter records both, classifies the client, alerts you
```

Payload IDs are 8 random base32 characters. The `d` parameter carries whatever proof the payload asked for. Stage-1 fetches get the stage-2 page; image URLs get a 1x1 PNG; `robots.txt` allows everything (AI fetchers often check it).

Files in the data directory:
- `payloads.jsonl`: every payload you created
- `hits.jsonl`: every matched callback
- `unmatched.jsonl`: everything else that hit the server

## Security of the server itself

- The public listener never reflects request data back. The stage-2 page is built only from stored values.
- The admin API only answers loopback `Host` headers unless a token is set, which blocks DNS rebinding from a browser on the same machine.
- Writes require a custom header, which blocks cross-site form posts.

## Roadmap

- DNS callbacks (for agents that can resolve names but not fetch)
- Payload templates per field type (email, PDF, image metadata, calendar invite)
- Lab backends for OpenAI-compatible APIs and local models (Ollama)
- More stage-2 page templates (shipping, billing, HR, code review)

## License

MIT
