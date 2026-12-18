import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  CHECK_ORDER,
  DEFAULT_ENDPOINT,
  ValidationError,
  normalizeDomain,
  parseMcpResponseBody,
  parseOnlyChecks,
  resolveEndpoint,
  runWithConcurrency,
} from '../src/client.mjs';

describe('normalizeDomain', () => {
  it('strips protocol, path, query, fragment, port, trailing dot, and upper-case', () => {
    assert.equal(normalizeDomain('example.com'), 'example.com');
    assert.equal(normalizeDomain('EXAMPLE.COM.'), 'example.com');
    assert.equal(normalizeDomain('https://Sub.Example.Co.UK:8443/a/b?x=1#top'), 'sub.example.co.uk');
    assert.equal(normalizeDomain('http://secu.tools/tools/first-14kb'), 'secu.tools');
    assert.equal(normalizeDomain('  secu.tools:443/mcp  '), 'secu.tools');
  });

  it('allows IPv4, IPv6, and localhost so remote SSRF protection can enforce rules', () => {
    assert.equal(normalizeDomain('127.0.0.1'), '127.0.0.1');
    assert.equal(normalizeDomain('http://127.0.0.1:8080/admin'), '127.0.0.1');
    assert.equal(normalizeDomain('[::1]:8080'), '::1');
    assert.equal(normalizeDomain('localhost'), 'localhost');
  });

  it('normalizes IDN domains to punycode', () => {
    assert.equal(normalizeDomain('bücher.example'), 'xn--bcher-kva.example');
  });

  it('rejects empty, malformed, whitespace, and non-http targets', () => {
    for (const bad of [
      '',
      '   ',
      'not a domain',
      'notadomain',
      'ftp://example.com',
      'javascript:alert(1)',
      '-leading.example.com',
      'trailing-.example.com',
      'bad..example.com',
      'example.123',
      'http://',
      `${'a'.repeat(64)}.com`,
    ]) {
      assert.throws(() => normalizeDomain(bad), ValidationError, `Expected failure for "${bad}"`);
    }
  });
});

describe('parseOnlyChecks', () => {
  it('returns all 5 checks in canonical order by default', () => {
    assert.deepEqual(parseOnlyChecks(undefined), CHECK_ORDER);
    assert.deepEqual(parseOnlyChecks(''), CHECK_ORDER);
  });

  it('parses, normalizes, and deduplicates comma-separated lists', () => {
    assert.deepEqual(parseOnlyChecks('headers, 14KB, headers, ai'), ['headers', '14kb', 'ai']);
  });

  it('throws ValidationError for unknown check names or empty commas', () => {
    assert.throws(() => parseOnlyChecks('headers,unknown'), ValidationError);
    assert.throws(() => parseOnlyChecks(',,,'), ValidationError);
  });
});

describe('resolveEndpoint', () => {
  it('uses explicit endpoint, then SECU_MCP_ENDPOINT, then default', () => {
    assert.equal(resolveEndpoint(undefined, {}), DEFAULT_ENDPOINT);
    assert.equal(
      resolveEndpoint(undefined, { SECU_MCP_ENDPOINT: 'http://127.0.0.1:9999/mcp' }),
      'http://127.0.0.1:9999/mcp',
    );
    assert.equal(
      resolveEndpoint('https://custom.example/mcp', {
        SECU_MCP_ENDPOINT: 'http://127.0.0.1:9999/mcp',
      }),
      'https://custom.example/mcp',
    );
  });

  it('rejects invalid or non-http endpoints', () => {
    assert.throws(() => resolveEndpoint('not-a-url', {}), ValidationError);
    assert.throws(() => resolveEndpoint('file:///etc/passwd', {}), ValidationError);
  });
});

describe('parseMcpResponseBody', () => {
  it('parses standard application/json responses', () => {
    const parsed = parseMcpResponseBody(
      JSON.stringify({ jsonrpc: '2.0', id: 1, result: { isError: false, content: [] } }),
      'application/json; charset=utf-8',
    );
    assert.equal(parsed.result.isError, false);
  });

  it('parses text/event-stream responses and extracts the final JSON-RPC frame', () => {
    const sse = [
      'event: message',
      'data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}',
      '',
      'event: message',
      'data: {"jsonrpc":"2.0","id":1,"result":{"isError":false,"content":[{"type":"text","text":"OK"}]}}',
      '',
    ].join('\n');
    const parsed = parseMcpResponseBody(sse, 'text/event-stream');
    assert.equal(parsed.result.content[0].text, 'OK');
  });

  it('throws when SSE stream contains no JSON-RPC response', () => {
    assert.throws(() => parseMcpResponseBody('event: ping\ndata: keepalive\n\n', 'text/event-stream'));
  });
});

describe('runWithConcurrency', () => {
  it('enforces bounded concurrency and preserves original result order', async () => {
    let active = 0;
    let peak = 0;
    const delays = [60, 10, 50, 5, 20];

    const out = await runWithConcurrency(delays, 2, async (ms, index) => {
      active += 1;
      peak = Math.max(peak, active);
      await new Promise((r) => setTimeout(r, ms));
      active -= 1;
      return `item-${index}`;
    });

    assert.equal(peak, 2);
    assert.deepEqual(out, ['item-0', 'item-1', 'item-2', 'item-3', 'item-4']);
  });
});
