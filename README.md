# secu-check

Zero-dependency Node.js CLI for running live web security, First 14 KiB TCP budget, email authentication, AI crawler visibility, and frontend vibe-security checks against the keyless [secu.tools MCP endpoint](https://secu.tools/mcp).

Requires Node.js >= 18. No API key, no login, no runtime dependencies.

## Quickstart

```sh
npx secu-check example.com
```

Run a subset of checks and print README badge markdown:

```sh
npx secu-check secu.tools --only headers,14kb --badge
```

### Sample output

```text
SECU-CHECK  secu.tools  (2 checks · 309ms)
────────────────────────────────────────────────────────────────────────
PASS  Security Headers    Grade A+  ·  100/100  257ms
      Final URL: https://secu.tools/ (HTTP 200) · Redirects: 0
      Checks: 9 pass · 0 warn · 0 fail
      Cross-Origin Isolation (SharedArrayBuffer): Not isolated (COOP: same-origin, COEP: missing)
      Report: https://secu.tools/tools/security-headers-checker?domain=secu.tools

PASS  First 14 KiB        PASS  224ms
      Sizes: HTML: 14,374 B · Transfer: 4,221 B · <head>: 2,945 B
      <title>: 303 B — PASS (in Packet 1)
      <link rel="canonical">: 849 B — PASS (in Packet 1)
      <h1>: 4,084 B — PASS (in Packet 1)
      Report: https://secu.tools/tools/first-14kb?domain=secu.tools

────────────────────────────────────────────────────────────────────────
Summary  2 pass · 0 warn · 0 fail · 0 error

Pro 24/7 alerts & PDF reports: https://secu.tools/pro?domain=secu.tools
```

## Checks

All 5 checks run in parallel by default. Pass `--only` with a comma-separated list to run a subset.

| Short name | MCP tool | What it checks |
| --- | --- | --- |
| `headers` | `check_security_headers` | CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, technical SEO headers, COOP/COEP SharedArrayBuffer isolation |
| `14kb` | `check_first_14kb` | First 14,336-byte TCP slow-start (IW10) window for `<title>`, `<link rel="canonical">`, and `<h1>` |
| `mail` | `check_mail_auth` | SPF (10-lookup limit & loops), DMARC, DKIM, MTA-STS, BIMI, and bulk-sender readiness |
| `ai` | `check_ai_visibility` | Live responses for GPTBot, ClaudeBot, PerplexityBot, OAI-SearchBot, `/robots.txt` SPA fallback, `/llms.txt`, and SPA shell risk |
| `vibe` | `check_vibe_security` | Exposed frontend API key patterns, public `.js.map` source maps, third-party script inventory, and Report-Only Auto-CSP |

## Flags & environment variables

| Flag | Description |
| --- | --- |
| `--only <list>` | Comma-separated checks to run (`headers,14kb,mail,ai,vibe`). Defaults to all 5. |
| `--json` | Output structured JSON to stdout. |
| `--badge` | Include live GitHub README SVG badge Markdown snippets. |
| `--ci` | Exit with code `1` if any check returns `isError=true`, Grade `D` or `F`, leaked secrets, or a critical fail / `FAIL` verdict. |
| `--endpoint <url>` | Override the Streamable-HTTP MCP endpoint (default: `https://secu.tools/mcp`). |
| `--no-color` | Disable ANSI colors (also disabled automatically when stdout is not a TTY or `NO_COLOR` is set). |
| `-h`, `--help` | Print usage help. |
| `-v`, `--version` | Print package version. |

Environment variables:

- `SECU_MCP_ENDPOINT`: Default MCP endpoint URL when `--endpoint` is omitted.
- `NO_COLOR`: Disables ANSI colors when non-empty.

## GitHub Actions CI gating

Fail a deploy or scheduled workflow if security headers drop to Grade D/F, the First 14 KiB budget fails, or frontend keys leak:

```yaml
name: Production Security & 14 KiB Gate

on:
  push:
    branches: [main]
  schedule:
    - cron: '0 6 * * 1'

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Run secu-check CI gate
        run: npx --yes secu-check@latest example.com --only headers,14kb,vibe --ci
```

To archive machine-readable results as a workflow artifact, add `--json > secu-report.json`.

## Live SVG badges

Run `npx secu-check example.com --only headers --badge` to print ready-to-paste Markdown for all four live SVG badges:

```markdown
[![Security Headers](https://secu.tools/badge/headers/example.com.svg)](https://secu.tools/tools/security-headers-checker?domain=example.com)
[![First 14 KiB](https://secu.tools/badge/first-14kb/example.com.svg)](https://secu.tools/tools/first-14kb?domain=example.com)
[![AI Visibility](https://secu.tools/badge/ai-visibility/example.com.svg)](https://secu.tools/ai-visibility?domain=example.com)
[![Game Audit](https://secu.tools/badge/game-audit/example.com.svg)](https://secu.tools/tools/security-headers-checker?domain=example.com)
```

## Related

- Remote MCP server docs & interactive tester: [secu.tools/mcp](https://secu.tools/mcp)
- Portable agent skill (`SKILL.md`): [singer0503/secu-tools-skill](https://github.com/singer0503/secu-tools-skill)
- Dedicated First 14 KiB GitHub Action: [singer0503/first-14kb-action](https://github.com/singer0503/first-14kb-action)

## License

MIT
