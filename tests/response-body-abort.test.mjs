import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import nodeTest from 'node:test';
import { BotaClient, callMcpTool } from '../src/client.ts';
import { cancelReadOnAbort, fetchWithAbortableBody } from '../src/response-body-abort.ts';
import { readSecureProfileIdentity } from '../src/secure-profile-identity.ts';
import { collectGarbage } from './helpers.mjs';

const test = (name, work) => nodeTest(name, { timeout: 10_000 }, work);
const key = 'sk_test_fixture';

/** Sends headers and one byte, then never finishes the body. */
async function stalled(t) {
  collectGarbage(t);
  const closed = Promise.withResolvers(), requests = [];
  const server = createServer((req, res) => {
    requests.push(req.url); res.once('close', closed.resolve);
    res.writeHead(200, { 'Content-Type': 'application/json' }); res.write('{');
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(async () => { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); });
  return { url: `http://127.0.0.1:${server.address().port}`, closed: closed.promise, requests };
}
function abortLater() {
  const controller = new AbortController(); setTimeout(() => controller.abort(), 500); return controller.signal;
}

test('an aborted stalled read ends and closes its socket after garbage collection', async t => {
  const f = await stalled(t), signal = abortLater();
  const work = (async () => {
    const reader = (await fetch(f.url, { signal, redirect: 'error' })).body.getReader(), cancelRead = cancelReadOnAbort(signal, () => reader.cancel());
    try { while (!(await reader.read()).done) signal.throwIfAborted(); signal.throwIfAborted(); } finally { await cancelRead().catch(() => undefined); }
  })();
  await assert.rejects(work, { name: 'AbortError' }); await f.closed;
});

test('a wrapped response fails json() with the signal reason and closes its socket', async t => {
  const f = await stalled(t), signal = abortLater();
  await assert.rejects(async () => (await fetchWithAbortableBody(f.url, { signal, redirect: 'error' })).json(), { name: 'AbortError' });
  await f.closed;
});

test('a wrapped response keeps status, headers and body, including an empty one', async t => {
  const server = createServer((req, res) => { res.writeHead(req.url === '/empty' ? 204 : 422, { 'X-Fixture': 'kept' }); res.end(req.url === '/empty' ? undefined : 'text'); });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(async () => { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); });
  const url = `http://127.0.0.1:${server.address().port}`, { signal } = new AbortController();
  const full = await fetchWithAbortableBody(url, { signal }), empty = await fetchWithAbortableBody(url + '/empty', { signal });
  assert.deepEqual([full.status, full.ok, full.headers.get('x-fixture'), await full.text()], [422, false, 'kept', 'text']);
  assert.deepEqual([empty.status, empty.headers.get('x-fixture'), empty.body], [204, 'kept', null]);
});

test('the reader is cancelled once and its cancellation failure reaches the owner', async () => {
  let cancels = 0;
  const reader = new ReadableStream({ cancel() { cancels++; throw new Error('fixture'); } }).getReader(), controller = new AbortController();
  const cancelRead = cancelReadOnAbort(controller.signal, () => reader.cancel()); controller.abort();
  await assert.rejects(cancelRead(), /fixture/); await assert.rejects(cancelRead(), /fixture/); assert.equal(cancels, 1);
});

test('REST and MCP requests keep their time limit while a response body stalls', async t => {
  const nativeTimeout = AbortSignal.timeout, nativeTimer = globalThis.setTimeout, limits = [];
  const shorten = ms => { if (ms !== 30_000) return ms; limits.push(ms); return 500; };
  t.mock.method(AbortSignal, 'timeout', ms => nativeTimeout.call(AbortSignal, shorten(ms)));
  t.mock.method(globalThis, 'setTimeout', (work, ms, ...rest) => nativeTimer(work, shorten(ms), ...rest));
  const rest = await stalled(t), mcp = await stalled(t);
  await Promise.all([
    assert.rejects(new BotaClient({ apiKey: key, apiUrl: rest.url }).get('/v1/devices')).then(() => rest.closed),
    assert.rejects(callMcpTool(mcp.url, key, 'list_devices', {})).then(() => mcp.closed),
  ]);
  assert.ok(limits.length >= 2); assert.deepEqual([rest.requests, mcp.requests], [['/v1/devices'], ['/mcp']]);
});

test('secure profile identity stops on parent cancellation while a response body stalls', async t => {
  const f = await stalled(t);
  await assert.rejects(readSecureProfileIdentity(f.url, key, { signal: abortLater(), budget: { assertActive() {} } }), { code: 'profile_identity_failed' });
  await f.closed; assert.equal(f.requests.length, 1);
});
