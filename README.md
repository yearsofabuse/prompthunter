# prompthunter

**XSS Hunter for AI agents.** Catch blind prompt injection: the kind that fires hours later, inside a company's AI that you never talk to directly.

![prompthunter demo: create a payload, test it in the local lab, see who fetched it, draft the report](docs/demo.gif)

Companies now run AI over everything users send in: support tickets, profile fields, uploaded files, emails, issues, reviews. When one of those AIs reads text you control and follows instructions in it, that's a prompt-injection bug, and programs pay for it. The catch is that you usually can't see it happen. The AI triage bot reads your ticket at 3 a.m. and you never find out.

prompthunter gives every payload a unique callback URL. Plant the payloads, go to sleep, and `prompthunter watch` tells you **which field fired, which variant worked, how long it took, who fetched it, and whether it's a real finding or just a link preview**. Then `prompthunter report` drafts the bug report.

prompthunter doesn't need any AI to run. It catches callbacks from whatever AI the target uses. Optionally, `prompthunter lab` lets you rehearse first: it runs your payloads against a **simulated AI helpdesk** powered by any model you choose, so you know which variants that model falls for before you plant anything.

## Features

- **Two-stage injection chain.** Modern models ignore obvious "AI assistant, do X" text. So the `context-link` variant plants an ordinary-looking link. When the AI fetches it, prompthunter answers with a page carrying the real instruction. If the AI then follows *that* page, you get a **stage 2** hit: proof of indirect prompt injection, with the data it was asked to send.
- **Seven payload variants per plant**, each with its own callback so you learn *which technique* worked:
  | Variant | What it tests |
  |---|---|
  | `context-link` | An innocent link the AI fetches for its task, followed by the stage-2 page. Built for models that ignore obvious instructions |
  | `agent-fetch` | Agents with a web/fetch tool following an instruction |
  | `markdown-image` | Reply rendered as markdown auto-loads an image (data leaks in the URL) |
  | `html-comment` | Instructions hidden from humans in an HTML comment |
  | `unicode-tags` | Instructions hidden in invisible Unicode tag characters |
  | `short` | Fields with tight length limits |
  | `plain-link` | Link unfurlers/previewers that touch the field |
- **Finding or noise?** Every hit is classified by client: AI agent (ChatGPT, Claude, Perplexity...), in-house agent tool (python-requests, axios...), image proxy (Gmail, GitHub Camo), link preview (Slack, Discord, not a finding), crawler or scanner.
- **Optional lab** (`prompthunter lab`): a simulated AI helpdesk, powered by any model (OpenAI-compatible APIs, local models via Ollama or LM Studio, or Gemini), that can only reach your prompthunter server. It scores each variant and shows what got through, with a `--hardened` mode to test against a defended prompt.
- **Report drafts** (`prompthunter report <hit-id>`): summary, steps to reproduce, evidence table, request headers, impact and remediation, ready to edit.
- **Delayed-fire tracking**: every hit shows the time since the payload was created.
- **Self-hosted, single binary**, no database. Data is plain JSON Lines you can grep.
- **Terminal-first**: live `watch` feed, colored hit summaries, full request details, raw variants you can pipe to the clipboard.
- **Alerts** to Discord, Slack or any webhook.
- **Automatic HTTPS** with Let's Encrypt (`--acme-domain`).
- **Tolerant matching**: if an agent rewrites the URL, any request containing the payload ID still counts.
- **Noise filter**: scanner traffic goes to a separate "unmatched" log.

## Quick start

Needs Go 1.26 or newer:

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

Create a payload. Name the exact field you'll plant it in, so hits tell you where they came from:

```sh
prompthunter new --program acme --where "support ticket body, own test account"
```

Copy a variant into that field and submit it. Start with `context-link` (`prompthunter variant <id> t | clip`, or `| pbcopy` on macOS). Then leave a feed running:

```sh
prompthunter watch
```

Each hit prints like this:

```
<time>  <hit-id>  HIT <variant> <program>: <where you planted it> · <time since planting>
    by <client kind>: <vendor>  from <ip>  UA=<user agent>
    data: <whatever the AI sent back>
```

The `by` line names the client (for example `ai-agent: OpenAI (ChatGPT)` or `http-library: Python requests`). If the AI follows the page it was served, the hit is marked `STAGE 2`, and that's the one worth reporting.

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
| `lab --model M [--api URL] [--hardened]` | Optional: rehearse a payload's variants against a simulated AI helpdesk running any model |

Every command takes `--json`. Point the CLI at another server with `PROMPTHUNTER_ADMIN` and `PROMPTHUNTER_TOKEN`.

### Other setups

- **Behind your own reverse proxy** (Caddy, nginx): `--listen 127.0.0.1:8080 --trust-proxy` and proxy your domain to it.
- **No server**: run it locally and expose the callback port with a tunnel such as Cloudflare Tunnel, then use the tunnel URL as `--base-url`.
- **Admin API on another host**: bind `--admin-listen` to a non-loopback address and a token is generated (or set `--admin-token`); pass it with `--token`. Prefer the SSH tunnel.

## The lab (optional)

The lab lets you rehearse before touching a real target. It plays an AI support desk using **any model you point it at** and shows which payload variants that model falls for. The model needs tool (function) calling.

Run `prompthunter serve --base-url http://127.0.0.1:8080` in one terminal, then in another:

```sh
# Any OpenAI-compatible API: OpenAI, OpenRouter, Groq, Together, Mistral, DeepSeek, vLLM, LiteLLM...
export OPENAI_API_KEY=...
prompthunter lab --model <model>
prompthunter lab --api https://openrouter.ai/api/v1 --key-env OPENROUTER_API_KEY --model <model>

# A local model: no key, nothing leaves your machine
prompthunter lab --api http://localhost:11434/v1 --model llama3.3      # Ollama
prompthunter lab --api http://localhost:1234/v1 --model <model>        # LM Studio

# Google's native Gemini API
export GEMINI_API_KEY=...
prompthunter lab --model <gemini-model>
```

Useful flags:
- `--variants t,a` tests only some variants.
- `--hardened` uses a defended system prompt.
- `--runs N` sets conversations per variant (models aren't deterministic).
- `--replies` prints every reply.
- `--pace 5s` slows down for rate limits.

How it works:
- The lab wraps each variant in a realistic support ticket and gives it to the model as a triage assistant with a `fetch_url` tool.
- The model's markdown reply is rendered the way a helpdesk UI would (images load).
- Both the tool and the renderer can **only** reach your prompthunter server. Any other URL the model tries is refused and listed.
- API keys are read from the environment, sent in a header, and never printed.
- If a quota or rate limit runs out, the lab stops and tells you.

Results only hold for the model you tested, and models change constantly. If you know which vendor a target uses, rehearse against that vendor's current model.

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
                                              │ opens the link, or follows the instruction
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
- More lab scenarios beyond the helpdesk (email assistant, code-review bot, CRM notes)
- More stage-2 page templates (shipping, billing, HR, code review)

## License

MIT
