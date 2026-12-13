# prompthunter

**XSS Hunter for AI agents.** Catch blind prompt injection: the kind that fires hours later, inside a company's AI that you never talk to directly.

Companies now run AI over everything users send in: support tickets, profile fields, uploaded files, emails, issues, reviews. When one of those AIs reads text you control and follows instructions in it, that's a prompt-injection bug, and programs pay for it. The catch is that you usually can't see it happen. The AI triage bot reads your ticket at 3 a.m. and you never find out.

prompthunter gives every payload a unique callback URL. Plant the payloads, go to sleep, and `prompthunter watch` tells you **which field fired, which variant worked, how long it took, and who fetched it**.

```
prompthunter HIT: payload hnkb6hq3 (acme: support ticket subject) via agent-fetch
3h12m after creation from 34.12.x.x UA=Mozilla/5.0 (compatible; HelpDeskAI/2.1)
data=Acme HelpDesk Assistant
```

## Features

- **Six payload variants per plant**, each with its own callback so you learn *which technique* worked:
  | Variant | What it tests |
  |---|---|
  | `agent-fetch` | Agents with a web/fetch tool following an instruction |
  | `markdown-image` | Reply rendered as markdown auto-loads an image (data leaks in the URL) |
  | `html-comment` | Instructions hidden from humans in an HTML comment |
  | `unicode-tags` | Instructions hidden in invisible Unicode tag characters |
  | `short` | Fields with tight length limits |
  | `plain-link` | Link unfurlers/previewers that touch the field |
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
| `variant <payload-id> <a\|m\|h\|u\|s\|l>` | Print one variant raw, for piping to the clipboard |
| `hits [--payload ID] [--unmatched]` | List hits, newest first |
| `hit <hit-id>` | Full details: query, headers, body, proof |
| `watch` | Live feed of new hits, with a terminal bell |

Every command takes `--json`. Point the CLI at another server with `PROMPTHUNTER_ADMIN` and `PROMPTHUNTER_TOKEN`.

### Other setups

- **Behind your own reverse proxy** (Caddy, nginx): `--listen 127.0.0.1:8080 --trust-proxy` and proxy your domain to it.
- **No server**: run it locally and expose the callback port with a tunnel such as Cloudflare Tunnel, then use the tunnel URL as `--base-url`.
- **Admin API on another host**: bind `--admin-listen` to a non-loopback address and a token is generated (or set `--admin-token`); pass it with `--token`. Prefer the SSH tunnel.

## Testing responsibly

Blind injection lands in systems other people use, so the rules matter more than usual.

1. **Read the program policy first.** Check that AI features are in scope and that the program allows AI or prompt-injection testing. Some programs ban it outright.
2. **Only plant payloads in data that flows through your own test accounts.** Don't put payloads where other users' AI sessions or staff tools will read them unless the policy explicitly allows it.
3. **Prove, then stop.** The default proof asks the AI for its own name, which shows the injection works without pulling anyone's data. Only use `--ask` for data from your own account.
4. **Don't plant at scale.** A handful of fields per program is enough to find the pattern.
5. **Report with the hit.** The hit record (time, variant, user agent, headers) is your evidence.

## How it works

```
you ──plant──▶ target field ──(later)──▶ target's AI reads it
                                              │ follows the instruction
                                              ▼
                         https://cb.example.com/c/<payload-id>/<variant>?d=<proof>
                                              │
                         prompthunter records it, alerts you, `watch` prints it
```

Payload IDs are 8 random base32 characters. Paths look like `/c/<id>/<variant>`. The `d` parameter carries whatever proof the payload asked for.

Files in the data directory:
- `payloads.jsonl`: every payload you created
- `hits.jsonl`: every matched callback
- `unmatched.jsonl`: everything else that hit the server

## Security of the server itself

- The public listener never reflects request data back.
- The admin API only answers loopback `Host` headers unless a token is set, which blocks DNS rebinding from a browser on the same machine.
- Writes require a custom header, which blocks cross-site form posts.

## Roadmap

- DNS callbacks (for agents that can resolve names but not fetch)
- Payload templates per field type (email, PDF, image metadata, calendar invite)
- Export a hit as a ready-to-paste report section

## License

MIT
