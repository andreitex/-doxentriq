import assert from 'node:assert/strict';
import test from 'node:test';
import type { Pool } from 'mysql2/promise';
import { initializeMysqlStore } from '../src/runtime.ts';
import { MysqlStore } from '../src/store.ts';

const flags = [
  'require_secure_transport', 'default_table_encryption', 'table_encryption_privilege_check',
  'innodb_redo_log_encrypt', 'innodb_undo_log_encrypt', 'binlog_encryption', 'log_bin'
];
const policy = { schema_encryption: 'YES', ...Object.fromEntries(flags.map(flag => [flag, 1])) };
const tables = ['platform_revision', 'platform_records', 'platform_events'].map(table_name => ({
  table_name, table_type: 'BASE TABLE', storage_engine: 'InnoDB', create_options: 'ENCRYPTION="Y"'
}));

function fixture(options: { before?: unknown; after?: unknown; existing?: unknown; created?: unknown; failure?: string } = {}) {
  const calls: string[] = [];
  let created = false;
  const connection = {
    async query(sql: string, values?: unknown[]) {
      calls.push(sql);
      if (options.failure && sql.includes(options.failure)) throw new Error('Access denied.');
      if (sql.includes('information_schema.SCHEMATA')) {
        assert.ok(sql.includes('SCHEMA_NAME = DATABASE()'));
        assert.ok(sql.includes('DEFAULT_ENCRYPTION'));
        for (const flag of flags) assert.ok(sql.includes('@@GLOBAL.' + flag + ' AS ' + flag), flag);
        return [created ? options.after ?? [policy] : options.before ?? [policy]];
      }
      if (sql.includes('information_schema.TABLES')) {
        assert.ok(sql.includes('TABLE_SCHEMA = DATABASE()'));
        assert.ok(sql.includes('TABLE_NAME IN (?)'));
        assert.deepEqual(values, [tables.map(row => row.table_name)]);
        return [created ? options.created ?? tables : options.existing ?? []];
      }
      if (sql.startsWith('CREATE TABLE IF NOT EXISTS')) created = true;
      else assert.equal(sql, 'INSERT IGNORE INTO platform_revision VALUES (1, 0)');
      return [{ affectedRows: 1 }];
    },
    release() { calls.push('release'); }
  };
  const pool = {
    async getConnection() {
      calls.push('connect');
      if (options.failure === 'connect') throw new Error('Access denied.');
      return connection;
    },
    async end() { calls.push('end'); }
  } as unknown as Pool;
  return { calls, pool };
}

test('production uses one connection and checks encrypted InnoDB tables before DDL and before seeding', async () => {
  for (const existing of [[], tables.slice(0, 1), tables]) {
    const { pool, calls } = fixture({ existing });
    const store = await initializeMysqlStore(pool, 'oidc');
    assert.deepEqual(calls.map(sql => sql.split(' ')[0]), [
      'connect', 'SELECT', 'SELECT', 'CREATE', 'CREATE', 'CREATE', 'SELECT', 'SELECT', 'INSERT', 'release'
    ]);
    for (const sql of calls.filter(sql => sql.startsWith('CREATE'))) assert.match(sql, /ENGINE=InnoDB ENCRYPTION='Y'$/);
    assert.doesNotMatch(calls.join('\n'), /INNODB_TABLESPACES|PROCESS|ALTER |GRANT /i);
    await store.close();
    assert.equal(calls.at(-1), 'end');
  }
});

test('all seven server flags must be explicitly on before any DDL', async () => {
  for (const flag of flags) {
    for (const invalid of [0, '0', 'OFF', 'true', '01', ' 1', '1x', 'on', 2, null, undefined, true, [1]]) {
      const { pool, calls } = fixture({ before: [{ ...policy, [flag]: invalid }] });
      await assert.rejects(initializeMysqlStore(pool, 'oidc'), new RegExp(flag));
      assert.deepEqual(calls.map(sql => sql.split(' ')[0]), ['connect', 'SELECT', 'release', 'end']);
    }
  }
  for (const valid of ['1', 'ON']) {
    const { pool } = fixture({ before: [{ ...policy, ...Object.fromEntries(flags.map(flag => [flag, valid])) }] });
    const store = await initializeMysqlStore(pool, 'oidc');
    await store.close();
  }
});

test('missing, ambiguous and unencrypted schemas fail before any writes even with enabled server flags', async () => {
  for (const before of [[], [null], [policy, policy], {}, ...['NO', 'N', 'YES ', 1, true, null, undefined].map(schema_encryption => [{ ...policy, schema_encryption }])]) {
    const { pool, calls } = fixture({ before });
    await assert.rejects(new MysqlStore(pool).initialize(), /schema/i);
    assert.deepEqual(calls.map(sql => sql.split(' ')[0]), ['connect', 'SELECT', 'release']);
  }
});

test('unencrypted overrides, unsupported tables and incomplete metadata block writes', async () => {
  const invalidTables = [
    [null], {}, [tables[0], tables[0]],
    ...[{ table_name: 'other_table' }, { table_type: 'VIEW' }, { storage_engine: 'MyISAM' },
      ...[null, undefined, '', 'ENCRYPTION="N"', "encryption = 'n'", 'ENCRYPTION="YES"',
        "ENCRYPTION='Y' ENCRYPTION='N'", 'ENCRYPTION="Y" ENCRYPTION="Y"'].map(create_options => ({ create_options }))]
      .map(fields => [{ ...tables[0], ...fields }, ...tables.slice(1)])
  ];
  for (const invalid of invalidTables) {
    for (const phase of ['existing', 'created']) {
      const { pool, calls } = fixture({ [phase]: invalid });
      await assert.rejects(initializeMysqlStore(pool, 'oidc'), /table/i);
      assert.equal(calls.filter(sql => sql.startsWith('CREATE')).length, phase === 'existing' ? 0 : 3);
      assert.ok(!calls.some(sql => sql.startsWith('INSERT')));
      assert.deepEqual(calls.slice(-2), ['release', 'end']);
    }
  }
});

test('a changing server policy or hidden table after implicit DDL commits prevents the seed write', async () => {
  for (const options of [{ created: tables.slice(0, 2) }, { after: [{ ...policy, binlog_encryption: 0 }] }]) {
    const { pool, calls } = fixture(options);
    await assert.rejects(initializeMysqlStore(pool, 'oidc'), /platform tables|binlog_encryption/);
    assert.equal(calls.filter(sql => sql.startsWith('CREATE')).length, 3);
    assert.ok(!calls.some(sql => sql.startsWith('INSERT')));
    assert.deepEqual(calls.slice(-2), ['release', 'end']);
  }
});

test('startup failures release the connection and end the pool without retrying mutations', async () => {
  for (const failure of ['connect', 'SCHEMATA', 'TABLES', 'CREATE TABLE', 'INSERT IGNORE']) {
    const { pool, calls } = fixture({ failure });
    await assert.rejects(initializeMysqlStore(pool, 'oidc'), /Access denied/);
    assert.deepEqual(calls.slice(-2), failure === 'connect' ? ['connect', 'end'] : ['release', 'end']);
    assert.equal(calls.filter(sql => sql.includes(failure)).length, 1);
    if (failure === 'SCHEMATA' || failure === 'TABLES') assert.ok(!calls.some(sql => /^(CREATE|INSERT)/.test(sql)));
  }
});

test('explicit development mode still supports local MySQL without production keyring settings', async () => {
  const { pool, calls } = fixture({ before: [] });
  const store = await initializeMysqlStore(pool, 'development');
  await store.close();
  assert.deepEqual(calls.map(sql => sql.split(' ')[0]), ['connect', 'CREATE', 'CREATE', 'CREATE', 'INSERT', 'release', 'end']);
  assert.doesNotMatch(calls.join('\n'), /ENCRYPTION/);
});
