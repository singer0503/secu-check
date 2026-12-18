import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildBadgeSnippets,
  evaluateCi,
  formatJsonReport,
  formatTerminalReport,
  shouldUseColor,
  summarizeCheck,
} from '../src/format.mjs';

const ANSI_RE = /\x1b\[[0-9;]*m/;

function makeResult(overrides = {}) {
  return {
    id: 'headers',
    tool: 'check_security_headers',
    label: 'Security Headers',
    domain: 'example.com',
    isError: false,
    error: null,
    errorCode: null,
    durationMs: 120,
    text: '',
    structuredContent: null,
    webReportUrl: 'https://secu.tools/tools/security-headers-checker?domain=example.com',
    ...overrides,
  };
}

describe('summarizeCheck & evaluateCi', () => {
  it('parses A+ grade and score from markdown without losing the plus sign', () => {
    const summary = summarizeCheck(
      makeResult({
        text: [
          '## Security Headers Audit — example.com',
          '- **Grade**: A+ (100/100)',
          '- **Final URL**: https://example.com/ (HTTP 200)',
          '- **/robots.txt**: Present · **/llms.txt**: Present',
        ].join('\n'),
      }),
    );

    assert.equal(summary.grade, 'A+');
    assert.equal(summary.score, 100);
    assert.equal(summary.status, 'pass');
    assert.equal(summary.metrics[2].value, 'Present · /llms.txt: Present');
    assert.equal(evaluateCi([summary]).exitCode, 0);
  });

  it('fails CI on Grade D and Grade F', () => {
    const gradeD = summarizeCheck(
      makeResult({
        text: '- **Grade**: D (62/100)',
      }),
    );
    const gradeF = summarizeCheck(
      makeResult({
        id: 'mail',
        tool: 'check_mail_auth',
        label: 'Mail Auth',
        text: '- **SPF**: Missing',
        structuredContent: { grade: 'F', score: 20 },
      }),
    );

    const ciD = evaluateCi([gradeD]);
    assert.equal(ciD.passed, false);
    assert.equal(ciD.exitCode, 1);
    assert.match(ciD.failures[0].reason, /Grade D/);

    const ciF = evaluateCi([gradeF]);
    assert.equal(ciF.passed, false);
    assert.equal(ciF.exitCode, 1);
    assert.match(ciF.failures[0].reason, /Grade F/);
  });

  it('fails CI on leaked secrets detected in markdown or structuredContent', () => {
    const vibeLeaked = summarizeCheck(
      makeResult({
        id: 'vibe',
        tool: 'check_vibe_security',
        label: 'Vibe Security',
        text: [
          '## Vibe-Code Frontend Security Audit — example.com',
          '- **Score**: 40/100 · Verdict: WARN',
          '- **Exposed Frontend Key Patterns**: 2',
        ].join('\n'),
      }),
    );

    assert.equal(vibeLeaked.leakedSecrets, 2);
    assert.equal(vibeLeaked.status, 'fail');
    const ci = evaluateCi([vibeLeaked]);
    assert.equal(ci.exitCode, 1);
    assert.match(ci.failures[0].reason, /Leaked secrets detected \(2\)/);
  });

  it('fails CI on FAIL verdict or critical severity finding', () => {
    const fail14kb = summarizeCheck(
      makeResult({
        id: '14kb',
        tool: 'check_first_14kb',
        label: 'First 14 KiB',
        text: '- **Verdict**: FAIL (IW10 budget: 14,336 B)',
      }),
    );
    assert.equal(fail14kb.criticalFail, true);
    assert.equal(evaluateCi([fail14kb]).exitCode, 1);

    const criticalStructured = summarizeCheck(
      makeResult({
        id: 'vibe',
        text: '- **Score**: 80/100',
        structuredContent: {
          score: 80,
          findings: [{ code: 'OPEN_ADMIN', severity: 'critical', title: 'Exposed admin token' }],
        },
      }),
    );
    assert.equal(criticalStructured.criticalFail, true);
    assert.equal(evaluateCi([criticalStructured]).exitCode, 1);
  });

  it('fails CI when isError is true', () => {
    const errItem = summarizeCheck(
      makeResult({
        isError: true,
        error: 'Blocked by SSRF validation',
        errorCode: 'PRIVATE_OR_RESERVED_IP',
      }),
    );
    const ci = evaluateCi([errItem]);
    assert.equal(ci.exitCode, 1);
    assert.equal(ci.failures[0].reason, 'Blocked by SSRF validation');
  });
});

describe('ANSI color handling & badge formatting', () => {
  it('auto-disables ANSI when !isTTY, NO_COLOR is set, or --no-color is passed', () => {
    assert.equal(shouldUseColor({ isTTY: true, env: {}, noColor: false }), true);
    assert.equal(shouldUseColor({ isTTY: false, env: {}, noColor: false }), false);
    assert.equal(shouldUseColor({ isTTY: true, env: { NO_COLOR: '1' }, noColor: false }), false);
    assert.equal(shouldUseColor({ isTTY: true, env: {}, noColor: true }), false);
    assert.equal(shouldUseColor({ isTTY: true, env: { TERM: 'dumb' }, noColor: false }), false);
  });

  it('renders ANSI colors on TTY and strips them with NO_COLOR', () => {
    const run = {
      domain: 'example.com',
      endpoint: 'https://secu.tools/mcp',
      timestamp: '2026-01-01T00:00:00.000Z',
      durationMs: 120,
      results: [makeResult({ text: '- **Grade**: A+ (100/100)' })],
    };

    const colored = formatTerminalReport(run, { isTTY: true, env: {}, noColor: false });
    assert.match(colored.output, ANSI_RE);

    const plain = formatTerminalReport(run, {
      isTTY: true,
      env: { NO_COLOR: '1' },
      noColor: false,
    });
    assert.doesNotMatch(plain.output, ANSI_RE);
    assert.match(plain.output, /https:\/\/secu\.tools\/pro\?domain=example\.com/);
  });

  it('generates all 4 live SVG badge markdown snippets in terminal and JSON outputs', () => {
    const badges = buildBadgeSnippets('example.com');
    assert.deepEqual(
      badges.map((b) => b.id),
      ['headers', 'first-14kb', 'ai-visibility', 'game-audit'],
    );
    assert.match(badges[0].markdown, /https:\/\/secu\.tools\/badge\/headers\/example\.com\.svg/);
    assert.match(badges[1].markdown, /https:\/\/secu\.tools\/badge\/first-14kb\/example\.com\.svg/);
    assert.match(badges[2].markdown, /https:\/\/secu\.tools\/badge\/ai-visibility\/example\.com\.svg/);
    assert.match(badges[3].markdown, /https:\/\/secu\.tools\/badge\/game-audit\/example\.com\.svg/);

    const run = {
      domain: 'example.com',
      endpoint: 'https://secu.tools/mcp',
      timestamp: '2026-01-01T00:00:00.000Z',
      durationMs: 120,
      results: [makeResult({ text: '- **Grade**: A (95/100)' })],
    };

    const json = JSON.parse(formatJsonReport(run, { badge: true }).output);
    assert.equal(json.badges.headers.imageUrl, 'https://secu.tools/badge/headers/example.com.svg');
    assert.equal(json.badges['game-audit'].imageUrl, 'https://secu.tools/badge/game-audit/example.com.svg');
  });
});
