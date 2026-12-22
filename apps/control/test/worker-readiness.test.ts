import assert from 'node:assert/strict';
import test from 'node:test';
import type { AddressInfo } from 'node:net';
import { openWorkerReadiness } from '../src/worker-readiness.ts';

const url = (service: Awaited<ReturnType<typeof openWorkerReadiness>>) => `http://127.0.0.1:${(service.address as AddressInfo).port}/readyz`;
function deferred() { let resolve!: () => void; const promise = new Promise<void>(r => { resolve = r; }); return { promise, resolve }; }

test('worker health is loopback-only and requires startup, live consumer and readable storage', async () => {
  let ready = false, storage = true, reads = 0;
  const service = await openWorkerReadiness({ port: 0, isReady: () => ready, checkStorage: async () => { reads++; if (!storage) throw new Error('private database details'); } });
  try {
    assert.equal((service.address as AddressInfo).address, '127.0.0.1');
    assert.equal((await fetch(url(service))).status, 503); assert.equal(reads, 0);
    ready = true; const healthy = await fetch(url(service)); assert.equal(healthy.status, 200); assert.deepEqual(await healthy.json(), { status: 'ready' });
    storage = false; const failed = await fetch(url(service)); assert.equal(failed.status, 503); assert.equal(await failed.text(), '{"status":"unavailable"}\n');
    storage = true; assert.equal((await fetch(url(service))).status, 200);
    ready = false; const before = reads; assert.equal((await fetch(url(service))).status, 503); assert.equal(reads, before);
  } finally { await service.close(); }
});

test('worker health refuses other paths and methods without accessing storage', async () => {
  let reads = 0;
  const service = await openWorkerReadiness({ port: 0, isReady: () => true, checkStorage: async () => { reads++; } });
  try {
    for (const [path, method] of [['/readyz?secret=ignored', 'GET'], ['/readyz', 'POST'], ['/healthz', 'GET']]) {
      const response = await fetch(new URL(path!, url(service)), { method }); assert.equal(response.status, 404); assert.equal(response.headers.get('cache-control'), 'no-store');
    }
    assert.equal(reads, 0);
  } finally { await service.close(); }
});

test('timed-out health reads stay single-flight and recover after storage responds', async () => {
  const gate = deferred(); let reads = 0;
  const service = await openWorkerReadiness({ port: 0, timeoutMs: 30, isReady: () => true, checkStorage: async () => { reads++; await gate.promise; } });
  try {
    assert.equal((await fetch(url(service))).status, 503);
    assert.equal((await fetch(url(service))).status, 503); assert.equal(reads, 1);
    gate.resolve(); await new Promise(resolve => setImmediate(resolve));
    assert.equal((await fetch(url(service))).status, 200); assert.equal(reads, 2);
  } finally { gate.resolve(); await service.close(); }
});

test('consumer loss during a storage probe cannot produce stale success', async () => {
  const gate = deferred(), entered = deferred(); let ready = true;
  const service = await openWorkerReadiness({ port: 0, isReady: () => ready, checkStorage: async () => { entered.resolve(); await gate.promise; } });
  try {
    const response = fetch(url(service)); await entered.promise; ready = false; gate.resolve();
    assert.equal((await response).status, 503);
  } finally { gate.resolve(); await service.close(); }
});

test('health shutdown closes the listener once and waits for the admitted storage read', async () => {
  const gate = deferred(), entered = deferred();
  const service = await openWorkerReadiness({ port: 0, timeoutMs: 30, isReady: () => true, checkStorage: async () => { entered.resolve(); await gate.promise; } });
  const request = fetch(url(service)).catch(() => undefined); await entered.promise;
  const closing = service.close(); assert.equal(service.close(), closing); let finished = false; void closing.then(() => { finished = true; });
  await new Promise(resolve => setImmediate(resolve)); assert.equal(finished, false);
  await assert.rejects(fetch(url(service))); gate.resolve(); await closing; await request; assert.equal(finished, true);
});
