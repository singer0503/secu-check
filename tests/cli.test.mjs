import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { runCli } from '../src/cli.mjs';

const execFileAsync = promisify(execFile);
const BIN_PATH = fileURLToPath(new URL('../bin/secu-check.mjs', import.meta.url));
const ANSI_RE = /\x1b\[[0-9;]*m/;

function createBufferStream() {
  let buf = '';
  return {
    write(chunk) {
      buf += String(chunk);
      return true;
    },
    toString() {
      return buf;
    },
  };
}

let server;
let endpoint;
let requestLog = [];
let mockBehavior = 'pass';

function buildToolResponse(toolName, domain) {
  if (domain === '127.0.0.1' || domain === 'localhost') {
    return {
      isError: true,
      content: [
        {
          type: 'text',
          text: `Blocked by secu.tools input/SSRF validation (PRIVATE_OR_RESERVED_IP): IP "${domain}" is blocked.`,
        },
      ],
      structuredContent: {
        error: `Blocked by secu.tools input/SSRF validation (PRIVATE_OR_RESERVED_IP): IP "${domain}" is blocked.`,
        code: 'PRIVATE_OR_RESERVED_IP',
      },
    };
  }

  if (mockBehavior === 'grade-d' && toolName === 'check_security_headers') {
    return {
      isError: false,
      content: [
        {
          type: 'text',
          text: [
            `## Security Headers Audit — ${domain}`,
            '- **Grade**: D (55/100)',
            '- **Checks**: 3 pass · 2 warn · 4 fail',
            '',
            `Web report: https://secu.tools/tools/security-headers-checker?domain=${domain}`,
          ].join('\n'),
        },
      ],
      structuredContent: { grade: 'D', score: 55 },
    };
  }

  if (mockBehavior === 'leaked-secret' && toolName === 'check_vibe_security') {
    return {
      isError: false,
      content: [
        {
          type: 'text',
          text: [
            `## Vibe-Code Frontend Security Audit — ${domain}`,
            '- **Score**: 30/100 · Verdict: FAIL',
            '- **Exposed Frontend Key Patterns**: 1',
            '- **Public Source Maps (.js.map)**: 2',
            '',
            `Web report: https://secu.tools/vibe?domain=${domain}`,
          ].join('\n'),
        },
      ],
      structuredContent: { score: 30, verdict: 'fail' },
    };
  }

  switch (toolName) {
    case 'check_security_headers':
      return {
        isError: false,
        content: [
          {
            type: 'text',
            text: [
              `## Security Headers Audit — ${domain}`,
              '- **Grade**: A+ (100/100)',
              `- **Final URL**: https://${domain}/ (HTTP 200) · Redirects: 0`,
              '- **Checks**: 9 pass · 0 warn · 0 fail',
              '',
              `Web report: https://secu.tools/tools/security-headers-checker?domain=${domain}`,
            ].join('\n'),
          },
        ],
        structuredContent: { grade: 'A+', score: 100 },
      };
    case 'check_first_14kb':
      return {
        isError: false,
        content: [
          {
            type: 'text',
            text: [
              `## First 14 KiB TCP Budget — ${domain}`,
              '- **Verdict**: PASS (IW10 budget: 14,336 B)',
              '- **Sizes**: HTML: 10,200 B · Transfer: 3,400 B · <head>: 1,800 B',
              '',
              `Web report: https://secu.tools/tools/first-14kb?domain=${domain}`,
            ].join('\n'),
          },
        ],
        structuredContent: { verdict: 'pass', total_bytes: 10200 },
      };
    case 'check_mail_auth':
      return {
        isError: false,
        content: [
          {
            type: 'text',
            text: [
              `## Email Authentication Audit — ${domain}`,
              '- **Grade**: A (94/100)',
              '- **SPF**: Valid (2/10 lookups)',
              '- **DMARC**: Enforced (p=reject)',
              '',
              `Web report: https://secu.tools/mail?domain=${domain}`,
            ].join('\n'),
          },
        ],
        structuredContent: { grade: 'A', score: 94 },
      };
    case 'check_ai_visibility':
      return {
        isError: false,
        content: [
          {
            type: 'text',
            text: [
              `## AI Search Visibility Audit — ${domain}`,
              '- **Score**: 98/100 (PASS)',
              '- **AI Crawlers**: 8/8 allowed',
              '',
              `Web report: https://secu.tools/ai-visibility?domain=${domain}`,
            ].join('\n'),
          },
        ],
        structuredContent: { score: 98, verdict: 'pass' },
      };
    case 'check_vibe_security':
      return {
        isError: false,
        content: [
          {
            type: 'text',
            text: [
              `## Vibe-Code Frontend Security Audit — ${domain}`,
              '- **Score**: 100/100 · Verdict: PASS',
              '- **Exposed Frontend Key Patterns**: 0',
              '- **Public Source Maps (.js.map)**: 0',
              '',
              `Web report: https://secu.tools/vibe?domain=${domain}`,
            ].join('\n'),
          },
        ],
        structuredContent: { score: 100, verdict: 'pass' },
      };
    default:
      return { isError: true, content: [{ type: 'text', text: `Unknown tool ${toolName}` }] };
  }
}

describe('CLI + Mock Streamable-HTTP MCP Server', () => {
  before(async () => {
    server = http.createServer(async (req, res) => {
      if (req.method !== 'POST' || req.url !== '/mcp') {
        res.writeHead(404).end('Not Found');
        return;
      }

      let raw = '';
      for await (const chunk of req) {
        raw += chunk;
      }
      const rpc = JSON.parse(raw);
      requestLog.push({ headers: req.headers, body: rpc });

      if (mockBehavior === 'timeout') {
        // Intentionally hold open until client aborts
        const timer = setTimeout(() => {
          if (!res.writableEnded) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: { isError: false, content: [] } }));
          }
        }, 5_000);
        req.on('close', () => clearTimeout(timer));
        return;
      }

      if (mockBehavior === 'http-502') {
        res.writeHead(502, { 'Content-Type': 'text/plain' });
        res.end('Bad Gateway');
        return;
      }

      const result = buildToolResponse(rpc.params.name, rpc.params.arguments.domain);
      const envelope = { jsonrpc: '2.0', id: rpc.id, result };

      if (mockBehavior === 'sse') {
        res.writeHead(200, { 'Content-Type': 'text/event-stream' });
        res.end(`event: message\ndata: ${JSON.stringify(envelope)}\n\n`);
        return;
      }

      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(envelope));
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    endpoint = `http://127.0.0.1:${addr.port}/mcp`;
  });

  after(async () => {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  });

  it('runs all 5 checks by default and sends proper Streamable-HTTP headers', async () => {
    requestLog = [];
    mockBehavior = 'pass';
    const stdout = createBufferStream();
    const stderr = createBufferStream();

    const code = await runCli(['https://Example.COM/path?foo=1', '--endpoint', endpoint], {
      stdout,
      stderr,
      isTTY: false,
      env: {},
    });

    assert.equal(code, 0);
    assert.equal(stderr.toString(), '');
    assert.equal(requestLog.length, 5);
    assert.equal(requestLog[0].headers['content-type'], 'application/json');
    assert.equal(requestLog[0].headers.accept, 'application/json, text/event-stream');
    assert.equal(requestLog[0].body.params.arguments.domain, 'example.com');
    assert.match(stdout.toString(), /SECU-CHECK\s+example\.com/);
    assert.match(stdout.toString(), /Grade A\+/);
    assert.match(stdout.toString(), /https:\/\/secu\.tools\/pro\?domain=example\.com/);
    assert.doesNotMatch(stdout.toString(), ANSI_RE);
  });

  it('supports --only, --badge, and --json', async () => {
    requestLog = [];
    mockBehavior = 'pass';
    const stdout = createBufferStream();
    const stderr = createBufferStream();

    const code = await runCli(
      ['example.com', '--only', 'headers,14kb', '--badge', '--json', '--endpoint', endpoint],
      { stdout, stderr, isTTY: false, env: {} },
    );

    assert.equal(code, 0);
    assert.equal(requestLog.length, 2);
    const parsed = JSON.parse(stdout.toString());
    assert.equal(parsed.domain, 'example.com');
    assert.deepEqual(
      parsed.checks.map((c) => c.id),
      ['headers', '14kb'],
    );
    assert.equal(parsed.checks[0].grade, 'A+');
    assert.equal(parsed.checks[1].verdict, 'PASS');
    assert.equal(parsed.summary.ciPassed, true);
    assert.ok(parsed.badges.headers.markdown.includes('/badge/headers/example.com.svg'));
    assert.ok(parsed.badges['first-14kb'].markdown.includes('/badge/first-14kb/example.com.svg'));
    assert.ok(parsed.badges['ai-visibility'].markdown.includes('/badge/ai-visibility/example.com.svg'));
    assert.ok(parsed.badges['game-audit'].markdown.includes('/badge/game-audit/example.com.svg'));
  });

  it('passes --ci with exit 0 when all checks pass and fails --ci with exit 1 on Grade D, leaked secrets, or SSRF error', async () => {
    // 1. Clean pass
    mockBehavior = 'pass';
    let stdout = createBufferStream();
    let code = await runCli(['example.com', '--only', 'headers,14kb', '--ci', '--endpoint', endpoint], {
      stdout,
      stderr: createBufferStream(),
      isTTY: false,
      env: {},
    });
    assert.equal(code, 0);
    assert.match(stdout.toString(), /CI Gate\s+PASS/);

    // 2. Grade D failure
    mockBehavior = 'grade-d';
    stdout = createBufferStream();
    code = await runCli(['example.com', '--only', 'headers', '--ci', '--endpoint', endpoint], {
      stdout,
      stderr: createBufferStream(),
      isTTY: false,
      env: {},
    });
    assert.equal(code, 1);
    assert.match(stdout.toString(), /CI Gate\s+FAIL/);
    assert.match(stdout.toString(), /Grade D/);

    // 3. Leaked secret failure
    mockBehavior = 'leaked-secret';
    stdout = createBufferStream();
    code = await runCli(['example.com', '--only', 'vibe', '--ci', '--endpoint', endpoint], {
      stdout,
      stderr: createBufferStream(),
      isTTY: false,
      env: {},
    });
    assert.equal(code, 1);
    assert.match(stdout.toString(), /Leaked secrets detected \(1\)/);

    // 4. SSRF error propagation
    mockBehavior = 'pass';
    stdout = createBufferStream();
    code = await runCli(['127.0.0.1', '--only', 'headers', '--ci', '--endpoint', endpoint], {
      stdout,
      stderr: createBufferStream(),
      isTTY: false,
      env: {},
    });
    assert.equal(code, 1);
    assert.match(stdout.toString(), /PRIVATE_OR_RESERVED_IP/);
  });

  it('respects NO_COLOR and --no-color on TTY output', async () => {
    mockBehavior = 'pass';
    const withColor = createBufferStream();
    await runCli(['example.com', '--only', 'headers', '--endpoint', endpoint], {
      stdout: withColor,
      stderr: createBufferStream(),
      isTTY: true,
      env: {},
    });
    assert.match(withColor.toString(), ANSI_RE);

    const noColorEnv = createBufferStream();
    await runCli(['example.com', '--only', 'headers', '--endpoint', endpoint], {
      stdout: noColorEnv,
      stderr: createBufferStream(),
      isTTY: true,
      env: { NO_COLOR: '1' },
    });
    assert.doesNotMatch(noColorEnv.toString(), ANSI_RE);

    const noColorFlag = createBufferStream();
    await runCli(['example.com', '--only', 'headers', '--no-color', '--endpoint', endpoint], {
      stdout: noColorFlag,
      stderr: createBufferStream(),
      isTTY: true,
      env: {},
    });
    assert.doesNotMatch(noColorFlag.toString(), ANSI_RE);
  });

  it('handles timeouts, SSE responses, and HTTP 502 errors cleanly', async () => {
    // Timeout
    mockBehavior = 'timeout';
    const timeoutOut = createBufferStream();
    const timeoutCode = await runCli(['example.com', '--only', 'headers', '--ci', '--endpoint', endpoint], {
      stdout: timeoutOut,
      stderr: createBufferStream(),
      isTTY: false,
      env: {},
      timeoutMs: 80,
    });
    assert.equal(timeoutCode, 1);
    assert.match(timeoutOut.toString(), /TIMEOUT/);
    assert.match(timeoutOut.toString(), /timed out after 80ms/);

    // SSE response
    mockBehavior = 'sse';
    const sseOut = createBufferStream();
    const sseCode = await runCli(['example.com', '--only', 'headers', '--json', '--endpoint', endpoint], {
      stdout: sseOut,
      stderr: createBufferStream(),
      isTTY: false,
      env: {},
    });
    assert.equal(sseCode, 0);
    assert.equal(JSON.parse(sseOut.toString()).checks[0].grade, 'A+');

    // HTTP 502
    mockBehavior = 'http-502';
    const errOut = createBufferStream();
    const errCode = await runCli(['example.com', '--only', 'headers', '--endpoint', endpoint], {
      stdout: errOut,
      stderr: createBufferStream(),
      isTTY: false,
      env: {},
    });
    assert.equal(errCode, 1);
    assert.match(errOut.toString(), /HTTP_502/);
  });

  it('handles --help, --version, and CLI usage errors', async () => {
    const helpOut = createBufferStream();
    assert.equal(await runCli(['--help'], { stdout: helpOut, stderr: createBufferStream() }), 0);
    assert.match(helpOut.toString(), /Usage:/);

    const verOut = createBufferStream();
    assert.equal(await runCli(['-v'], { stdout: verOut, stderr: createBufferStream() }), 0);
    assert.match(verOut.toString(), /^secu-check 1\.0\.0\n$/);

    const missingErr = createBufferStream();
    assert.equal(await runCli([], { stdout: createBufferStream(), stderr: missingErr }), 2);
    assert.match(missingErr.toString(), /missing <domain>/i);

    const badFlagErr = createBufferStream();
    assert.equal(await runCli(['example.com', '--bogus'], { stdout: createBufferStream(), stderr: badFlagErr }), 2);
    assert.match(badFlagErr.toString(), /Unknown option/);

    const badDomainErr = createBufferStream();
    assert.equal(
      await runCli(['notadomain', '--endpoint', endpoint], {
        stdout: createBufferStream(),
        stderr: badDomainErr,
      }),
      2,
    );
    assert.match(badDomainErr.toString(), /Invalid domain/);
  });

  it('executes the real bin/secu-check.mjs entrypoint with SECU_MCP_ENDPOINT', async () => {
    mockBehavior = 'pass';
    const { stdout, stderr } = await execFileAsync(
      process.execPath,
      [BIN_PATH, 'example.com', '--only', 'headers', '--json'],
      {
        env: { ...process.env, SECU_MCP_ENDPOINT: endpoint },
      },
    );
    assert.equal(stderr, '');
    const data = JSON.parse(stdout);
    assert.equal(data.domain, 'example.com');
    assert.equal(data.checks[0].grade, 'A+');
  });
});
