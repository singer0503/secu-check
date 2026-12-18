import { readFileSync } from 'node:fs';

export const PKG_VERSION = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
).version;

export const DEFAULT_ENDPOINT = 'https://secu.tools/mcp';
export const DEFAULT_TIMEOUT_MS = 25_000;
export const DEFAULT_CONCURRENCY = 3;

export const CHECK_ORDER = Object.freeze(['headers', '14kb', 'mail', 'ai', 'vibe']);

export const CHECKS = Object.freeze({
  headers: Object.freeze({
    id: 'headers',
    tool: 'check_security_headers',
    label: 'Security Headers',
    reportPath: '/tools/security-headers-checker',
  }),
  '14kb': Object.freeze({
    id: '14kb',
    tool: 'check_first_14kb',
    label: 'First 14 KiB',
    reportPath: '/tools/first-14kb',
  }),
  mail: Object.freeze({
    id: 'mail',
    tool: 'check_mail_auth',
    label: 'Mail Auth',
    reportPath: '/mail',
  }),
  ai: Object.freeze({
    id: 'ai',
    tool: 'check_ai_visibility',
    label: 'AI Visibility',
    reportPath: '/ai-visibility',
  }),
  vibe: Object.freeze({
    id: 'vibe',
    tool: 'check_vibe_security',
    label: 'Vibe Security',
    reportPath: '/vibe',
  }),
});

export class ValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ValidationError';
  }
}

const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV6_RE = /^[0-9a-f:.]+$/i;
const SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;

function isValidIpv4(host) {
  const match = IPV4_RE.exec(host);
  if (!match) return false;
  for (let i = 1; i <= 4; i += 1) {
    const octet = Number(match[i]);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return false;
  }
  return true;
}

function isValidIpv6(host) {
  if (!host.includes(':')) return false;
  return IPV6_RE.test(host);
}

/**
 * Normalize a user-supplied domain or URL into a bare lowercase hostname.
 * Strips protocol, credentials, path, query, fragment, port, and trailing dot.
 * Preserves IP literals and localhost so the MCP server can enforce SSRF checks.
 */
export function normalizeDomain(input) {
  if (typeof input !== 'string') {
    throw new ValidationError('Invalid domain: target must be a non-empty string.');
  }

  const trimmed = input.trim();
  if (!trimmed) {
    throw new ValidationError('Invalid domain: target cannot be empty.');
  }

  if (/\s/.test(trimmed)) {
    throw new ValidationError(`Invalid domain "${trimmed}": whitespace is not allowed.`);
  }

  const hasScheme = SCHEME_RE.test(trimmed);
  if (hasScheme && !/^https?:\/\//i.test(trimmed)) {
    throw new ValidationError(`Invalid domain "${trimmed}": only http:// and https:// URLs are supported.`);
  }

  let parsed;
  try {
    parsed = new URL(hasScheme ? trimmed : `https://${trimmed}`);
  } catch {
    throw new ValidationError(`Invalid domain "${trimmed}": could not parse hostname.`);
  }

  let hostname = parsed.hostname.toLowerCase();
  if (hostname.startsWith('[') && hostname.endsWith(']')) {
    hostname = hostname.slice(1, -1);
  }
  hostname = hostname.replace(/\.+$/, '');

  if (!hostname) {
    throw new ValidationError(`Invalid domain "${trimmed}": missing hostname.`);
  }

  if (hostname === 'localhost' || isValidIpv4(hostname) || isValidIpv6(hostname)) {
    return hostname;
  }

  if (hostname.length > 253) {
    throw new ValidationError(`Invalid domain "${trimmed}": hostname exceeds 253 characters.`);
  }

  const labels = hostname.split('.');
  if (labels.length < 2) {
    throw new ValidationError(`Invalid domain "${trimmed}": expected a valid domain name (e.g. example.com).`);
  }

  for (const label of labels) {
    if (!label || !DOMAIN_LABEL_RE.test(label)) {
      throw new ValidationError(`Invalid domain "${trimmed}": malformed hostname label "${label}".`);
    }
  }

  const tld = labels[labels.length - 1];
  if (/^\d+$/.test(tld) || tld.length < 2) {
    throw new ValidationError(`Invalid domain "${trimmed}": invalid top-level domain ".${tld}".`);
  }

  return hostname;
}

/**
 * Parse --only comma-separated check list into canonical check IDs.
 */
export function parseOnlyChecks(only) {
  if (only === undefined || only === null || only === '') {
    return [...CHECK_ORDER];
  }

  const items = String(only)
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  if (items.length === 0) {
    throw new ValidationError(
      `Invalid --only value: choose one or more of ${CHECK_ORDER.join(', ')}.`,
    );
  }

  const seen = new Set();
  const resolved = [];
  for (const item of items) {
    if (!Object.prototype.hasOwnProperty.call(CHECKS, item)) {
      throw new ValidationError(
        `Unknown check "${item}". Valid checks: ${CHECK_ORDER.join(', ')}.`,
      );
    }
    if (!seen.has(item)) {
      seen.add(item);
      resolved.push(item);
    }
  }

  return resolved;
}

/**
 * Validate and resolve the MCP endpoint URL.
 */
export function resolveEndpoint(endpoint, env = process.env) {
  const raw = (endpoint || env?.SECU_MCP_ENDPOINT || DEFAULT_ENDPOINT).trim();
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new ValidationError(`Invalid MCP endpoint URL: "${raw}".`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new ValidationError(`Invalid MCP endpoint URL "${raw}": protocol must be http or https.`);
  }
  return parsed.toString();
}

/**
 * Parse a Streamable-HTTP MCP response body (application/json or text/event-stream).
 */
export function parseMcpResponseBody(bodyText, contentType = '') {
  const ct = String(contentType).toLowerCase();
  if (ct.includes('text/event-stream')) {
    const events = [];
    let currentData = [];
    for (const rawLine of bodyText.split(/\r?\n/)) {
      const line = rawLine.trimEnd();
      if (line === '') {
        if (currentData.length > 0) {
          events.push(currentData.join('\n'));
          currentData = [];
        }
        continue;
      }
      if (line.startsWith('data:')) {
        currentData.push(line.slice(5).trimStart());
      }
    }
    if (currentData.length > 0) {
      events.push(currentData.join('\n'));
    }

    for (let i = events.length - 1; i >= 0; i -= 1) {
      const payload = events[i].trim();
      if (!payload || payload === '[DONE]') continue;
      try {
        const parsed = JSON.parse(payload);
        if (parsed && (parsed.result !== undefined || parsed.error !== undefined)) {
          return parsed;
        }
      } catch {
        // Ignore non-JSON SSE frames
      }
    }
    throw new Error('SSE stream ended without a JSON-RPC response payload.');
  }

  return JSON.parse(bodyText);
}

function extractTextContent(content) {
  if (!Array.isArray(content)) return '';
  return content
    .filter((block) => block && block.type === 'text' && typeof block.text === 'string')
    .map((block) => block.text)
    .join('\n')
    .trim();
}

function extractWebReportUrl(text, checkMeta, domain) {
  if (text) {
    const match = /Web report:\s*(https?:\/\/[^\s·|]+)/i.exec(text);
    if (match) return match[1].replace(/[),.;]+$/, '');
  }
  return `https://secu.tools${checkMeta.reportPath}?domain=${encodeURIComponent(domain)}`;
}

/**
 * Invoke a single secu.tools MCP tool over Streamable HTTP JSON-RPC 2.0.
 */
export async function callMcpTool({
  checkId,
  domain,
  endpoint = DEFAULT_ENDPOINT,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  fetchImpl = globalThis.fetch,
  requestId = 1,
}) {
  const checkMeta = CHECKS[checkId];
  if (!checkMeta) {
    throw new ValidationError(`Unknown check "${checkId}".`);
  }

  const startedAt = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(new Error(`Request timed out after ${timeoutMs}ms`));
  }, timeoutMs);
  if (typeof timer.unref === 'function') timer.unref();

  const payload = {
    jsonrpc: '2.0',
    id: requestId,
    method: 'tools/call',
    params: {
      name: checkMeta.tool,
      arguments: { domain },
    },
  };

  try {
    const response = await fetchImpl(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        'User-Agent': `secu-check/${PKG_VERSION}`,
      },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });

    const contentType = response.headers?.get?.('content-type') || '';
    const bodyText = await response.text();
    const durationMs = Date.now() - startedAt;

    if (!response.ok) {
      let detail = `HTTP ${response.status}`;
      try {
        const errJson = parseMcpResponseBody(bodyText, contentType);
        const msg =
          errJson?.error?.message ||
          errJson?.result?.structuredContent?.error ||
          extractTextContent(errJson?.result?.content);
        if (msg) detail = `HTTP ${response.status}: ${msg}`;
      } catch {
        const snippet = bodyText.trim().replace(/\s+/g, ' ').slice(0, 160);
        if (snippet) detail = `HTTP ${response.status}: ${snippet}`;
      }

      return {
        id: checkMeta.id,
        tool: checkMeta.tool,
        label: checkMeta.label,
        domain,
        isError: true,
        error: detail,
        errorCode: `HTTP_${response.status}`,
        durationMs,
        text: '',
        structuredContent: null,
        webReportUrl: extractWebReportUrl('', checkMeta, domain),
      };
    }

    let rpc;
    try {
      rpc = parseMcpResponseBody(bodyText, contentType);
    } catch (err) {
      return {
        id: checkMeta.id,
        tool: checkMeta.tool,
        label: checkMeta.label,
        domain,
        isError: true,
        error: `Invalid JSON-RPC response from ${endpoint}: ${err.message}`,
        errorCode: 'INVALID_RESPONSE',
        durationMs,
        text: '',
        structuredContent: null,
        webReportUrl: extractWebReportUrl('', checkMeta, domain),
      };
    }

    if (rpc?.error) {
      return {
        id: checkMeta.id,
        tool: checkMeta.tool,
        label: checkMeta.label,
        domain,
        isError: true,
        error: rpc.error.message || `JSON-RPC error ${rpc.error.code ?? ''}`.trim(),
        errorCode: rpc.error.code !== undefined ? String(rpc.error.code) : 'RPC_ERROR',
        durationMs,
        text: '',
        structuredContent: null,
        webReportUrl: extractWebReportUrl('', checkMeta, domain),
      };
    }

    const result = rpc?.result ?? {};
    const text = extractTextContent(result.content);
    const structuredContent =
      result.structuredContent && typeof result.structuredContent === 'object'
        ? result.structuredContent
        : null;
    const isError = Boolean(result.isError);
    const errorMessage = isError
      ? text || structuredContent?.error || `Tool ${checkMeta.tool} returned an error.`
      : null;
    const errorCode = isError ? structuredContent?.code || 'TOOL_ERROR' : null;

    return {
      id: checkMeta.id,
      tool: checkMeta.tool,
      label: checkMeta.label,
      domain,
      isError,
      error: errorMessage,
      errorCode,
      durationMs,
      text,
      structuredContent,
      webReportUrl: extractWebReportUrl(text, checkMeta, domain),
    };
  } catch (err) {
    const durationMs = Date.now() - startedAt;
    const timedOut =
      controller.signal.aborted ||
      err?.name === 'AbortError' ||
      err?.name === 'TimeoutError';

    const message = timedOut
      ? `Request timed out after ${timeoutMs}ms`
      : `Network error calling ${endpoint}: ${err?.cause?.message || err?.message || String(err)}`;

    return {
      id: checkMeta.id,
      tool: checkMeta.tool,
      label: checkMeta.label,
      domain,
      isError: true,
      error: message,
      errorCode: timedOut ? 'TIMEOUT' : 'NETWORK_ERROR',
      durationMs,
      text: '',
      structuredContent: null,
      webReportUrl: extractWebReportUrl('', checkMeta, domain),
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Run async tasks with bounded concurrency while preserving output order.
 */
export async function runWithConcurrency(items, concurrency, worker) {
  const limit = Math.max(1, Math.min(concurrency, items.length || 1));
  const results = new Array(items.length);
  let nextIndex = 0;

  async function runWorker() {
    while (nextIndex < items.length) {
      const current = nextIndex;
      nextIndex += 1;
      results[current] = await worker(items[current], current);
    }
  }

  await Promise.all(Array.from({ length: limit }, () => runWorker()));
  return results;
}

/**
 * Normalize target domain and execute requested MCP checks in parallel with bounded concurrency.
 */
export async function runChecks(rawDomain, options = {}) {
  const domain = normalizeDomain(rawDomain);
  const checkIds = Array.isArray(options.checks)
    ? parseOnlyChecks(options.checks.join(','))
    : parseOnlyChecks(options.only);
  const endpoint = resolveEndpoint(options.endpoint, options.env);

  const envTimeout = Number(options.env?.SECU_MCP_TIMEOUT_MS);
  const timeoutMs =
    Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? options.timeoutMs
      : Number.isFinite(envTimeout) && envTimeout > 0
        ? envTimeout
        : DEFAULT_TIMEOUT_MS;

  const concurrency =
    Number.isFinite(options.concurrency) && options.concurrency > 0
      ? Math.floor(options.concurrency)
      : DEFAULT_CONCURRENCY;

  const startedAt = Date.now();
  const results = await runWithConcurrency(checkIds, concurrency, (checkId, index) =>
    callMcpTool({
      checkId,
      domain,
      endpoint,
      timeoutMs,
      fetchImpl: options.fetchImpl || globalThis.fetch,
      requestId: index + 1,
    }),
  );

  return {
    domain,
    endpoint,
    timestamp: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    results,
  };
}
