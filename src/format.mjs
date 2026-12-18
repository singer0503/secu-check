import { PKG_VERSION } from './client.mjs';

const ANSI = Object.freeze({
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  white: '\x1b[37m',
  gray: '\x1b[90m',
});

export function shouldUseColor({ isTTY = Boolean(process.stdout.isTTY), env = process.env, noColor = false } = {}) {
  if (noColor) return false;
  if (!isTTY) return false;
  if (env && env.NO_COLOR !== undefined && env.NO_COLOR !== '') return false;
  if (env && env.TERM === 'dumb') return false;
  return true;
}

function createStyler(useColor) {
  const wrap = (code) => (text) => (useColor ? `${code}${text}${ANSI.reset}` : String(text));
  return {
    bold: wrap(ANSI.bold),
    dim: wrap(ANSI.dim),
    red: wrap(ANSI.red),
    green: wrap(ANSI.green),
    yellow: wrap(ANSI.yellow),
    cyan: wrap(ANSI.cyan),
    gray: wrap(ANSI.gray),
    boldGreen: wrap(`${ANSI.bold}${ANSI.green}`),
    boldYellow: wrap(`${ANSI.bold}${ANSI.yellow}`),
    boldRed: wrap(`${ANSI.bold}${ANSI.red}`),
    boldWhite: wrap(`${ANSI.bold}${ANSI.white}`),
  };
}

function stripInlineMarkdown(text) {
  return text.replace(/\*\*([^*]+)\*\*/g, '$1').trim();
}

/**
 * Parse bullet lines (`- **Key**: Value`) out of tool markdown text, ignoring code blocks.
 */
export function parseMarkdownBullets(markdown) {
  if (!markdown || typeof markdown !== 'string') return [];
  const metrics = [];
  let inFence = false;

  for (const rawLine of markdown.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith('```')) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;

    const boldMatch = /^[-*]\s+\*\*([^*]+)\*\*:\s*(.+)$/.exec(line);
    if (boldMatch) {
      metrics.push({
        key: boldMatch[1].trim(),
        value: stripInlineMarkdown(boldMatch[2]),
      });
      continue;
    }

    const plainMatch = /^[-*]\s+([^:]{2,48}):\s*(.+)$/.exec(line);
    if (plainMatch) {
      metrics.push({
        key: plainMatch[1].trim(),
        value: stripInlineMarkdown(plainMatch[2]),
      });
    }
  }

  return metrics;
}

function parseGradeFromText(metrics, markdown) {
  for (const { key, value } of metrics) {
    if (/^grade$/i.test(key)) {
      const m = /^([A-F][+-]?)(?=$|[\s(,·/])/i.exec(value);
      if (m) return m[1].toUpperCase();
    }
  }
  const inline = /\bGrade:\s*([A-F][+-]?)(?=$|[\s(,·/])/i.exec(markdown || '');
  return inline ? inline[1].toUpperCase() : null;
}

function parseScoreFromText(metrics, markdown) {
  for (const { key, value } of metrics) {
    if (/^(score|grade)$/i.test(key)) {
      const m = /\b(\d{1,3})\s*\/\s*100\b/.exec(value);
      if (m) return Number(m[1]);
    }
  }
  const inline = /\b(\d{1,3})\s*\/\s*100\b/.exec(markdown || '');
  return inline ? Number(inline[1]) : null;
}

function parseVerdictFromText(metrics, markdown) {
  for (const { key, value } of metrics) {
    if (/^verdict$/i.test(key)) {
      const m = /^([A-Z_-]+)/i.exec(value);
      if (m) return m[1].toUpperCase();
    }
    if (/^score$/i.test(key)) {
      const paren = /\((PASS|WARN|WARNING|FAIL|CRITICAL|CHECKED|OK)\)/i.exec(value);
      if (paren) return paren[1].toUpperCase();
      const trailing = /\bVerdict:\s*([A-Z_-]+)/i.exec(value);
      if (trailing) return trailing[1].toUpperCase();
    }
  }
  const inline = /\bVerdict:\s*([A-Z_-]+)/i.exec(markdown || '');
  return inline ? inline[1].toUpperCase() : null;
}

function detectLeakedSecrets(metrics, structuredContent, markdown) {
  let count = 0;

  for (const { key, value } of metrics) {
    if (/(exposed.*key|leaked.*secret|secret.*leak|api.*key.*pattern)/i.test(key)) {
      const m = /(\d+)/.exec(value);
      if (m) count = Math.max(count, Number(m[1]));
    }
  }

  if (structuredContent && typeof structuredContent === 'object') {
    for (const field of [
      'exposed_keys_count',
      'leaked_secrets_count',
      'secrets_found',
      'exposed_frontend_keys_count',
    ]) {
      const n = Number(structuredContent[field]);
      if (Number.isFinite(n) && n > 0) count = Math.max(count, n);
    }

    if (Array.isArray(structuredContent.findings)) {
      const secretFindings = structuredContent.findings.filter((f) => {
        if (!f || typeof f !== 'object') return false;
        const hay = `${f.code || ''} ${f.category || ''} ${f.type || ''} ${f.title || ''} ${f.message || ''}`;
        return /(secret|api[_ -]?key|credential|token|private[_ -]?key|exposed[_ -]?key|leaked)/i.test(
          hay,
        );
      });
      if (secretFindings.length > 0) {
        count = Math.max(count, secretFindings.length);
      }
    }
  }

  if (count === 0 && markdown) {
    const inline = /leaked secrets?:\s*(\d+)/i.exec(markdown);
    if (inline) count = Number(inline[1]);
  }

  return count;
}

function detectCriticalFail(result, parsed) {
  const verdict = parsed.verdict;
  if (verdict === 'FAIL' || verdict === 'CRITICAL' || verdict === 'ERROR') {
    return { criticalFail: true, reason: `Verdict ${verdict}` };
  }

  const sc = result.structuredContent;
  if (sc && typeof sc === 'object') {
    if (typeof sc.verdict === 'string' && /^(fail|critical)$/i.test(sc.verdict)) {
      return { criticalFail: true, reason: `Verdict ${sc.verdict.toUpperCase()}` };
    }
    if (Array.isArray(sc.findings)) {
      const critical = sc.findings.find(
        (f) => f && typeof f === 'object' && /^critical$/i.test(String(f.severity || '')),
      );
      if (critical) {
        return {
          criticalFail: true,
          reason: `Critical finding: ${critical.title || critical.code || 'critical issue'}`,
        };
      }
    }
  }

  if (result.text && /\bCRITICAL\s+FAIL\b/i.test(result.text)) {
    return { criticalFail: true, reason: 'Critical failure reported' };
  }

  return { criticalFail: false, reason: null };
}

/**
 * Extract structured summary fields (grade, score, verdict, metrics, CI signals) from a check result.
 */
export function summarizeCheck(result) {
  if (result.isError) {
    return {
      ...result,
      status: 'error',
      grade: null,
      score: null,
      verdict: null,
      leakedSecrets: 0,
      criticalFail: false,
      criticalReason: null,
      metrics: [],
    };
  }

  const metrics = parseMarkdownBullets(result.text);
  const sc = result.structuredContent;

  const mdGrade = parseGradeFromText(metrics, result.text);
  const scGrade =
    sc && typeof sc.grade === 'string' && /^[A-F][+-]?$/i.test(sc.grade.trim())
      ? sc.grade.trim().toUpperCase()
      : null;
  const grade = mdGrade || scGrade;

  const mdScore = parseScoreFromText(metrics, result.text);
  const scScore = sc && typeof sc.score === 'number' && Number.isFinite(sc.score) ? sc.score : null;
  const score = mdScore !== null ? mdScore : scScore;

  const mdVerdict = parseVerdictFromText(metrics, result.text);
  const scVerdict =
    sc && typeof sc.verdict === 'string' && sc.verdict.trim()
      ? sc.verdict.trim().toUpperCase()
      : null;
  const verdict = mdVerdict && mdVerdict !== 'CHECKED' ? mdVerdict : scVerdict || mdVerdict;

  const leakedSecrets = detectLeakedSecrets(metrics, sc, result.text);
  const { criticalFail, reason: criticalReason } = detectCriticalFail(result, {
    grade,
    score,
    verdict,
  });

  let status = 'pass';
  if (criticalFail || leakedSecrets > 0 || (grade && /^[DF]/i.test(grade))) {
    status = 'fail';
  } else if (
    (grade && /^C/i.test(grade)) ||
    verdict === 'WARN' ||
    verdict === 'WARNING' ||
    (score !== null && score < 70)
  ) {
    status = 'warn';
  }

  return {
    ...result,
    status,
    grade,
    score,
    verdict,
    leakedSecrets,
    criticalFail,
    criticalReason,
    metrics,
  };
}

/**
 * Evaluate --ci gate rules across all summarized checks.
 * Fails (exit code 1) if any check has:
 *  - isError === true
 *  - Grade D or F
 *  - leaked secrets detected
 *  - critical fail / FAIL verdict
 */
export function evaluateCi(summaries) {
  const failures = [];

  for (const item of summaries) {
    if (item.isError) {
      failures.push({
        check: item.id,
        reason: item.error || 'Tool error',
      });
      continue;
    }

    const reasons = [];
    if (item.grade && /^[DF][+-]?$/i.test(item.grade)) {
      reasons.push(`Grade ${item.grade}`);
    }
    if (item.leakedSecrets > 0) {
      reasons.push(`Leaked secrets detected (${item.leakedSecrets})`);
    }
    if (item.criticalFail) {
      reasons.push(item.criticalReason || 'Critical fail');
    }

    if (reasons.length > 0) {
      failures.push({
        check: item.id,
        reason: reasons.join('; '),
      });
    }
  }

  return {
    passed: failures.length === 0,
    exitCode: failures.length === 0 ? 0 : 1,
    failures,
  };
}

export function buildBadgeSnippets(domain) {
  const encodedPath = encodeURIComponent(domain);
  const encodedQuery = encodeURIComponent(domain);

  return [
    {
      id: 'headers',
      label: 'Security Headers',
      imageUrl: `https://secu.tools/badge/headers/${encodedPath}.svg`,
      linkUrl: `https://secu.tools/tools/security-headers-checker?domain=${encodedQuery}`,
      markdown: `[![Security Headers](https://secu.tools/badge/headers/${encodedPath}.svg)](https://secu.tools/tools/security-headers-checker?domain=${encodedQuery})`,
    },
    {
      id: 'first-14kb',
      label: 'First 14 KiB',
      imageUrl: `https://secu.tools/badge/first-14kb/${encodedPath}.svg`,
      linkUrl: `https://secu.tools/tools/first-14kb?domain=${encodedQuery}`,
      markdown: `[![First 14 KiB](https://secu.tools/badge/first-14kb/${encodedPath}.svg)](https://secu.tools/tools/first-14kb?domain=${encodedQuery})`,
    },
    {
      id: 'ai-visibility',
      label: 'AI Visibility',
      imageUrl: `https://secu.tools/badge/ai-visibility/${encodedPath}.svg`,
      linkUrl: `https://secu.tools/ai-visibility?domain=${encodedQuery}`,
      markdown: `[![AI Visibility](https://secu.tools/badge/ai-visibility/${encodedPath}.svg)](https://secu.tools/ai-visibility?domain=${encodedQuery})`,
    },
    {
      id: 'game-audit',
      label: 'Game Audit',
      imageUrl: `https://secu.tools/badge/game-audit/${encodedPath}.svg`,
      linkUrl: `https://secu.tools/tools/security-headers-checker?domain=${encodedQuery}`,
      markdown: `[![Game Audit](https://secu.tools/badge/game-audit/${encodedPath}.svg)](https://secu.tools/tools/security-headers-checker?domain=${encodedQuery})`,
    },
  ];
}

export function buildProUrl(domain) {
  return `https://secu.tools/pro?domain=${encodeURIComponent(domain)}`;
}

function formatHeadlineMetric(item) {
  const parts = [];
  if (item.grade) parts.push(`Grade ${item.grade}`);
  if (item.score !== null) parts.push(`${item.score}/100`);
  if (item.verdict && !item.grade) parts.push(item.verdict);
  if (parts.length === 0 && item.verdict) parts.push(item.verdict);
  return parts.join('  ·  ') || 'OK';
}

function formatStatusTag(status, s) {
  switch (status) {
    case 'pass':
      return s.boldGreen('PASS');
    case 'warn':
      return s.boldYellow('WARN');
    case 'fail':
      return s.boldRed('FAIL');
    case 'error':
      return s.boldRed('ERR ');
    default:
      return s.dim('INFO');
  }
}

/**
 * Format Swiss-technical terminal scorecard.
 */
export function formatTerminalReport(runResult, options = {}) {
  const useColor = shouldUseColor({
    isTTY: options.isTTY,
    env: options.env,
    noColor: options.noColor,
  });
  const s = createStyler(useColor);

  const summaries = runResult.results.map(summarizeCheck);
  const ci = evaluateCi(summaries);
  const rule = s.gray('─'.repeat(72));
  const lines = [];

  lines.push('');
  lines.push(
    `${s.boldWhite('SECU-CHECK')}  ${s.cyan(runResult.domain)}  ${s.dim(
      `(${summaries.length} ${summaries.length === 1 ? 'check' : 'checks'} · ${runResult.durationMs}ms)`,
    )}`,
  );
  lines.push(rule);

  for (const item of summaries) {
    const tag = formatStatusTag(item.status, s);
    const label = s.bold(item.label.padEnd(18));
    const timing = s.dim(`${item.durationMs}ms`);

    if (item.isError) {
      lines.push(`${tag}  ${label}  ${s.red(item.errorCode || 'ERROR')}  ${timing}`);
      lines.push(`      ${s.red(item.error || 'Unknown error')}`);
      lines.push('');
      continue;
    }

    const headline = formatHeadlineMetric(item);
    const coloredHeadline =
      item.status === 'fail'
        ? s.red(headline)
        : item.status === 'warn'
          ? s.yellow(headline)
          : s.green(headline);

    lines.push(`${tag}  ${label}  ${coloredHeadline}  ${timing}`);

    const detailMetrics = item.metrics
      .filter(({ key }) => !/^(grade|score|verdict)$/i.test(key))
      .slice(0, 4);

    for (const { key, value } of detailMetrics) {
      lines.push(`      ${s.dim(`${key}:`)} ${value}`);
    }

    if (item.leakedSecrets > 0) {
      lines.push(`      ${s.boldRed('Alert:')} ${item.leakedSecrets} exposed key pattern(s) detected`);
    }

    lines.push(`      ${s.dim('Report:')} ${s.cyan(item.webReportUrl)}`);
    lines.push('');
  }

  lines.push(rule);

  const passCount = summaries.filter((c) => c.status === 'pass').length;
  const warnCount = summaries.filter((c) => c.status === 'warn').length;
  const failCount = summaries.filter((c) => c.status === 'fail').length;
  const errCount = summaries.filter((c) => c.status === 'error').length;

  const counts = [
    s.green(`${passCount} pass`),
    warnCount ? s.yellow(`${warnCount} warn`) : s.dim('0 warn'),
    failCount ? s.red(`${failCount} fail`) : s.dim('0 fail'),
    errCount ? s.red(`${errCount} error`) : s.dim('0 error'),
  ].join(s.dim(' · '));

  lines.push(`${s.bold('Summary')}  ${counts}`);

  if (options.ci) {
    if (ci.passed) {
      lines.push(`${s.bold('CI Gate')}  ${s.boldGreen('PASS')} ${s.dim('(exit 0)')}`);
    } else {
      const reasons = ci.failures.map((f) => `${f.check}: ${f.reason}`).join(' | ');
      lines.push(`${s.bold('CI Gate')}  ${s.boldRed('FAIL')} ${s.dim('(exit 1)')} — ${reasons}`);
    }
  }

  if (options.badge) {
    const badges = buildBadgeSnippets(runResult.domain);
    lines.push('');
    lines.push(s.bold('GitHub README Badges'));
    for (const badge of badges) {
      lines.push(`  ${s.dim(`${badge.id.padEnd(14)}`)} ${badge.markdown}`);
    }
  }

  lines.push('');
  lines.push(
    `${s.dim('Pro 24/7 alerts & PDF reports:')} ${s.cyan(buildProUrl(runResult.domain))}`,
  );
  lines.push('');

  return {
    output: lines.join('\n'),
    summaries,
    ci,
  };
}

/**
 * Format structured JSON output for --json.
 */
export function formatJsonReport(runResult, options = {}) {
  const summaries = runResult.results.map(summarizeCheck);
  const ci = evaluateCi(summaries);

  const payload = {
    tool: 'secu-check',
    version: PKG_VERSION,
    domain: runResult.domain,
    endpoint: runResult.endpoint,
    timestamp: runResult.timestamp,
    durationMs: runResult.durationMs,
    summary: {
      total: summaries.length,
      passed: summaries.filter((c) => c.status === 'pass').length,
      warned: summaries.filter((c) => c.status === 'warn').length,
      failed: summaries.filter((c) => c.status === 'fail').length,
      errors: summaries.filter((c) => c.status === 'error').length,
      ciPassed: ci.passed,
      ciFailures: ci.failures,
    },
    checks: summaries.map((c) => ({
      id: c.id,
      tool: c.tool,
      label: c.label,
      status: c.status,
      isError: c.isError,
      error: c.error,
      errorCode: c.errorCode,
      grade: c.grade,
      score: c.score,
      verdict: c.verdict,
      leakedSecrets: c.leakedSecrets,
      criticalFail: c.criticalFail,
      metrics: c.metrics,
      webReportUrl: c.webReportUrl,
      durationMs: c.durationMs,
      markdown: c.text,
      structuredContent: c.structuredContent,
    })),
    proUrl: buildProUrl(runResult.domain),
  };

  if (options.badge) {
    payload.badges = Object.fromEntries(
      buildBadgeSnippets(runResult.domain).map((b) => [
        b.id,
        { imageUrl: b.imageUrl, linkUrl: b.linkUrl, markdown: b.markdown },
      ]),
    );
  }

  return {
    output: `${JSON.stringify(payload, null, 2)}\n`,
    summaries,
    ci,
  };
}
