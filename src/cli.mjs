import { parseArgs } from 'node:util';
import {
  CHECK_ORDER,
  DEFAULT_ENDPOINT,
  PKG_VERSION,
  ValidationError,
  runChecks,
} from './client.mjs';
import { formatJsonReport, formatTerminalReport } from './format.mjs';

export function getHelpText() {
  return `secu-check v${PKG_VERSION} — live web security, 14 KiB, mail auth, AI visibility & vibe-security CLI

Usage:
  secu-check <domain> [options]

Checks (--only):
  headers   HTTP security headers, CSP, HSTS, COOP/COEP (check_security_headers)
  14kb      First 14 KiB TCP slow-start budget (check_first_14kb)
  mail      SPF, DMARC, DKIM, MTA-STS, BIMI audit (check_mail_auth)
  ai        AI crawler access, robots.txt, llms.txt (check_ai_visibility)
  vibe      Exposed keys, source maps, Auto-CSP (check_vibe_security)

Options:
  --only <list>      Comma-separated subset of checks (${CHECK_ORDER.join(',')})
  --json             Emit structured JSON report to stdout
  --badge            Include live GitHub README SVG badge snippets
  --ci               Exit 1 on tool error, Grade D/F, leaked secrets, or critical fail
  --endpoint <url>   Override MCP endpoint (default: ${DEFAULT_ENDPOINT})
  --no-color         Disable ANSI color output (also respects NO_COLOR)
  -h, --help         Show this help message
  -v, --version      Show CLI version

Environment:
  SECU_MCP_ENDPOINT  Default MCP endpoint URL when --endpoint is not set
  NO_COLOR           Disable ANSI terminal colors when non-empty

Examples:
  npx secu-check example.com
  npx secu-check example.com --only headers,14kb --badge
  npx secu-check example.com --ci --json
`;
}

export function parseCliArgs(argv) {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      strict: true,
      options: {
        only: { type: 'string' },
        json: { type: 'boolean', default: false },
        badge: { type: 'boolean', default: false },
        ci: { type: 'boolean', default: false },
        endpoint: { type: 'string' },
        'no-color': { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'v', default: false },
      },
    });
  } catch (err) {
    throw new ValidationError(err.message);
  }

  return {
    values: parsed.values,
    positionals: parsed.positionals,
  };
}

export async function runCli(argv, io = {}) {
  const stdout = io.stdout || process.stdout;
  const stderr = io.stderr || process.stderr;
  const env = io.env || process.env;
  const isTTY = io.isTTY !== undefined ? io.isTTY : Boolean(stdout.isTTY);

  let parsed;
  try {
    parsed = parseCliArgs(argv);
  } catch (err) {
    stderr.write(`Error: ${err.message}\nRun "secu-check --help" for usage.\n`);
    return 2;
  }

  const { values, positionals } = parsed;

  if (values.help) {
    stdout.write(getHelpText());
    return 0;
  }

  if (values.version) {
    stdout.write(`secu-check ${PKG_VERSION}\n`);
    return 0;
  }

  if (positionals.length === 0) {
    stderr.write('Error: missing <domain> argument.\nRun "secu-check --help" for usage.\n');
    return 2;
  }

  if (positionals.length > 1) {
    stderr.write(
      `Error: expected a single <domain> argument, received ${positionals.length}.\nRun "secu-check --help" for usage.\n`,
    );
    return 2;
  }

  let runResult;
  try {
    runResult = await runChecks(positionals[0], {
      only: values.only,
      endpoint: values.endpoint,
      env,
      fetchImpl: io.fetchImpl,
      timeoutMs: io.timeoutMs,
      concurrency: io.concurrency,
    });
  } catch (err) {
    if (err instanceof ValidationError) {
      stderr.write(`Error: ${err.message}\n`);
      return 2;
    }
    stderr.write(`Error: ${err?.message || String(err)}\n`);
    return 1;
  }

  const formatted = values.json
    ? formatJsonReport(runResult, { badge: values.badge })
    : formatTerminalReport(runResult, {
        isTTY,
        env,
        noColor: values['no-color'],
        badge: values.badge,
        ci: values.ci,
      });

  stdout.write(formatted.output);

  if (values.ci) {
    return formatted.ci.exitCode;
  }

  const hasToolError = formatted.summaries.some((item) => item.isError);
  return hasToolError ? 1 : 0;
}
