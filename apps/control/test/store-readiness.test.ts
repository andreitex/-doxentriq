import assert from 'node:assert/strict';
import test from 'node:test';
import type { Pool } from 'mysql2/promise';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkStoreReadiness, JsonStore, MysqlStore, replaceDevelopmentSnapshot } from '../src/store.ts';
import { ObservableStore, type ProgressBus } from '../src/progress-bus.ts';
import { createServer } from '../src/server.ts';
import type { Config } from '../src/config.ts';

function deferred<T>() { let resolve!: (value: T) => void; const promise = new Promise<T>(r => { resolve = r; }); return { promise, resolve }; }

test('Windows development snapshots retry only the same file replacement after a short sharing conflict', async () => {
  const calls: string[][] = [];
  await replaceDevelopmentSnapshot('new', 'saved', async (from, to) => {
    calls.push([from, to]);
    if (calls.length < 3) throw Object.assign(new Error('busy'), { code: calls.length === 1 ? 'EPERM' : 'EBUSY' });
  }, 'win32');
  assert.deepEqual(calls, [['new', 'saved'], ['new', 'saved'], ['new', 'saved']]);
});

test('file replacement bounds Windows retries and surfaces other failures immediately', async () => {
  for (const [platform, code, limit] of [['win32', 'EACCES', 5], ['win32', 'ENOENT', 1], ['linux', 'EPERM', 1]] as const) {
    const failure = Object.assign(new Error('blocked'), { code });
    let attempts = 0;
    await assert.rejects(replaceDevelopmentSnapshot('new', 'saved', async () => {
      attempts++;
      throw failure;
    }, platform), error => error === failure);
    assert.equal(attempts, limit);
  }
});

test('a missing revision lock prevents work and a missing revision update rolls back the transaction', async () => {
  for (const phase of ['lock', 'update']) {
    const calls: string[] = [];
    const connection = {
      async beginTransaction() { calls.push('begin'); },
      async query(sql: string) {
        if (sql === 'SELECT revision FROM platform_revision WHERE id=1 FOR UPDATE') {
          calls.push('lock');
          return [phase === 'lock' ? [] : [{ revision: 1 }], []];
        }
        if (sql.startsWith('SELECT ')) return [[], []];
        if (sql.startsWith('UPDATE platform_revision ')) calls.push('update');
        return [{ affectedRows: 0 }, []];
      },
      async rollback() { calls.push('rollback'); },
      async commit() { calls.push('commit'); },
      release() { calls.push('release'); }
    };
    const store = new MysqlStore({ getConnection: async () => connection } as unknown as Pool);
    await assert.rejects(store.transaction(() => { calls.push('mutation'); }), new RegExp('revision ' + phase));
    assert.deepEqual(calls, phase === 'lock' ? ['begin', 'lock', 'rollback', 'release']
      : ['begin', 'lock', 'mutation', 'update', 'rollback', 'release']);
  }
});

test('concurrent MySQL probes share one small read, without loading records or history', async () => {
  const pending = deferred<unknown[]>(); let calls = 0;
  const store = new MysqlStore({ query: (sql: string) => {
    calls++;
    assert.match(sql, /FROM platform_revision WHERE id=1$/);
    assert.match(sql, /EXISTS\(SELECT 1 FROM platform_records\)/);
    assert.match(sql, /EXISTS\(SELECT 1 FROM platform_events\)/);
    assert.doesNotMatch(sql, /payload|CAST\(|ORDER BY/);
    return pending.promise;
  }, getConnection: () => { throw new Error('Full-state reads are forbidden in this probe.'); } } as unknown as Pool);
  const first = store.checkReadiness(); assert.equal(store.checkReadiness(), first);
  const throughAdapter = checkStoreReadiness(store); assert.equal(calls, 1);
  pending.resolve([[{ revision: 0, records_readable: 0, events_readable: 0 }], []]);
  await Promise.all([first, throughAdapter]);
  await store.checkReadiness(); assert.equal(calls, 2, 'Readiness must be remeasured after a completed probe.');
});

test('missing initialization or a failed database read cannot pass and do not poison later probes', async () => {
  let response: unknown[] | Error = [[], []];
  const store = new MysqlStore({ query: async () => { if (response instanceof Error) throw response; return response; } } as unknown as Pool);
  await assert.rejects(checkStoreReadiness(store), /not initialized/);
  response = new Error('private database connection detail');
  await assert.rejects(checkStoreReadiness(store), /private database/);
  response = [[{ revision: 7, records_readable: 1, events_readable: 1 }], []];
  await checkStoreReadiness(store);
});

test('the progress adapter preserves database probes and ordinary store transaction ordering', async () => {
  let checks = 0; const durable = Object.assign(new JsonStore(), { checkReadiness: async () => { checks++; } });
  durable.read = async () => { throw new Error('Do not replace the small probe with a full-state read.'); };
  const bus = { publish: async () => { throw new Error('Health probes do not publish Redis events.'); } } as unknown as ProgressBus;
  await checkStoreReadiness(new ObservableStore(durable, bus)); assert.equal(checks, 1);
  const ordinary = new JsonStore(), gate = deferred<void>();
  const writing = ordinary.transaction(async () => { await gate.promise; });
  let complete = false;
  const check = checkStoreReadiness(new ObservableStore(ordinary, bus)).then(() => { complete = true; });
  await new Promise(resolve => setImmediate(resolve)); assert.equal(complete, false);
  gate.resolve(); await writing; await check; assert.equal(complete, true);
});

test('the control readiness endpoint uses the small probe and hides database failures', async () => {
  let healthy = true, checks = 0;
  const store = Object.assign(new JsonStore(), { checkReadiness: async () => { checks++; if (!healthy) throw new Error('private database detail'); } });
  store.read = async () => { throw new Error('Unexpected full-state health read.'); };
  const config: Config = { authMode: 'development', host: '127.0.0.1', port: 3000, publicOrigin: 'http://127.0.0.1:3000',
    dataDir: tmpdir(), workspaceDir: tmpdir(), adminDist: join(tmpdir(), 'doxentriq-readiness-no-assets'),
    oidcClientId: 'test', secretKey: Buffer.alloc(32, 42), requestLimitUsd: 1, monthlyLimitUsd: 5 };
  const server = await createServer(config, store);
  try {
    const ready = await server.inject({ method: 'GET', url: '/readyz' });
    assert.equal(ready.statusCode, 200); assert.deepEqual(ready.json(), { status: 'ready', storage: 'development', auth: 'development' });
    healthy = false;
    const unavailable = await server.inject({ method: 'GET', url: '/readyz' });
    assert.equal(unavailable.statusCode, 503); assert.deepEqual(unavailable.json(), { status: 'unavailable', storage: 'development' });
    assert.equal(checks, 2);
  } finally { await server.close(); await store.close(); }
});
