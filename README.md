# bounty-submitgate

[![bounty-submitgate MCP server](https://glama.ai/mcp/servers/Fuma2514/bounty-submitgate/badges/score.svg)](https://glama.ai/mcp/servers/Fuma2514/bounty-submitgate)

**The 10-second gate between "report ready" and "report bounced, blocked, or sent to a guessed address."**

A tiny CLI + MCP server for bug bounty hunters. Pure Python standard library —
no dependencies, no API keys, no account. It checks the boring things that
silently kill submissions:

| Check | What it catches |
|---|---|
| `mx` | Submission domain has no MX records (or doesn't exist) — your report would bounce |
| `attachments` | Files Gmail refuses to send (`.js`, `.mjs`, `.exe`, 50+ types, double extensions) |
| `address` | A submission address you *guessed* (`security@…`) instead of read on the official program page / `SECURITY.md` / `security.txt` |
| `ev` | Whether the hunt is worth your hours: expected value, $/hour, `HUNT` / `MAYBE` / `SKIP` |
| `gate` | All of the above at once → `CLEAR` / `CAUTION` / `BLOCKED` |

Born from real losses: reports bounced off a domain with no mail server,
PoCs rejected by Gmail for a `.mjs` attachment, and hours burned on hunts
whose math never worked.

## Install

```bash
pip install git+https://github.com/Fuma2514/bounty-submitgate
```

Or run it with zero install from a clone (Python ≥ 3.10):

```bash
PYTHONPATH=src python3 -m bounty_submitgate --help
```

## Usage

### Is this hunt worth it?

```console
$ bounty-submitgate ev --reward 750 --prob 0.4 --hours 6 --dup-risk 0.2
EV $240.00  ($750 x 40% valid x 80% not-duplicate - $0 fee)
$40.00/hour over 6h  ->  HUNT
thresholds: HUNT >= $25/h, MAYBE >= $8/h, else SKIP
```

`EV = reward × P(valid & paid) × (1 − P(duplicate)) − fee`. Add `--fee` for
paid-submission programs and `--json` for scripting.

### Will Gmail even send my PoC?

```console
$ bounty-submitgate attachments report.md poc.mjs screenshot.png
[BLOCK] Gmail blocks: poc.mjs; rename scripts to .txt or paste the PoC inline / link a gist
```

Exit code `2` on any block, so it drops straight into scripts and CI.

### Did I guess that submission address?

```console
$ bounty-submitgate address security@someprogram.io --source guessed
[BLOCK] address was GUESSED, not read on an official program page / SECURITY.md / security.txt — never send a report to a guessed address; 'security@' is the classic guessed pattern
```

Pass `--source official` only when you actually read the address on the
program page. `--official-domain` flags look-alike domains, and free-mail
domains (gmail.com etc.) are flagged as unverified.

### Does the domain accept mail at all?

```console
$ bounty-submitgate mx this-domain-does-not-exist-12345.example
[BLOCK] this-domain-does-not-exist-12345.example does not exist (NXDOMAIN) — mail will bounce
```

MX is checked over DNS-over-HTTPS (Google), so no `dnspython` and no local
resolver config needed. If the network is unreachable it reports `SKIP`
(unverified) — never a false pass.

### The full gate, right before you hit send

```console
$ bounty-submitgate gate --email security@example.com --source official \
    --official-domain example.com --attach report.md --offline
[PASS] address: security@example.com marked as read from an official source
[SKIP] mx: offline mode — MX not checked
[PASS] attachments: 1 attachment(s) OK for Gmail
VERDICT: CAUTION — verify the warnings first
```

Drop `--offline` to include the live MX check; a fully verified submission
prints `VERDICT: CLEAR — safe to send` and exits `0`.

## MCP server

Same checks, exposed to your AI agent (Claude Code, Cursor, …) over stdio:

```bash
bounty-submitgate mcp
```

```json
{
  "mcpServers": {
    "bounty-submitgate": { "command": "bounty-submitgate", "args": ["mcp"] }
  }
}
```

Tools: `check_mx`, `check_attachments`, `expected_value`, `check_address`,
`run_gate`. Your agent can now verify a submission address and price a hunt
before it drafts anything — instead of confidently emailing a guessed
`security@` address with a blocked `.js` attachment.

## Design

- **Stdlib only.** One package, zero dependencies, works offline except the
  optional MX lookup.
- **Honest states.** `PASS` / `WARN` / `BLOCK` / `SKIP` — "couldn't check" is
  never reported as "fine".
- **Scriptable.** Every command takes `--json`; exit `0` = clear, `2` = stop.

## Tests

```bash
python3 -m unittest discover -s tests   # 21 tests, no network needed
```

## Roadmap

- Duplicate-send guard (local sent-report log)
- `security.txt` fetch + parse to auto-verify `--source official`
- Severity → reward-range presets per platform

## License

MIT

## Go further

- **TriageDesk** ($19, coming soon) — the full offline bounty ops desk:
  pipeline, EV scoring, stale flags, follow-up reminders, and SubmitGate
  built in. One HTML file, no account. No similar product found in our
  research. The listing is still a draft and not live yet, so it cannot be
  bought today: https://fuma251.gumroad.com/l/vyndbk — this section will be
  updated once it opens.
- **Sponsor** — if this gate saved you a bounced report, sponsorship keeps
  it maintained: https://github.com/sponsors/Fuma2514 (visible once GitHub
  Sponsors is active for the account).
