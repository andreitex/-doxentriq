// Exercise the API's actual production dependency tree without external services.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { access, lstat, mkdtemp, readFile, readdir, realpath, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';

// Limit logging inside this probe without changing the shipped service environment.
process.env.LOG_LEVEL = 'silent';
const root = await realpath(process.cwd());
const load = path => import(pathToFileURL(join(root, path)).href);
const tools = ['tsx', 'esbuild', 'typescript', 'vite', '@vitejs/plugin-react', '@typescript/typescript-linux-x64', '@esbuild/linux-x64'];
for (const name of tools) {
  await assert.rejects(access(join(root, 'node_modules', name)), { code: 'ENOENT' });
}
const installed = JSON.parse(await readFile(join(root, 'node_modules/.package-lock.json'), 'utf8'));
for (const [location, spec] of Object.entries(installed.packages)) {
  const name = location.split('node_modules/').at(-1);
  assert.ok(!spec.dev && !tools.includes(name) && !name.startsWith('@esbuild/') && !name.startsWith('@typescript/'),
    'A development tool or dependency reached the runtime.');
}
for (const directory of ['apps/control/src', 'packages/core/src']) {
  const entries = await readdir(join(root, directory), { recursive: true, withFileTypes: true });
  assert.ok(entries.length && entries.every(entry => entry.isDirectory() || (entry.isFile() && entry.name.endsWith('.js'))),
    'Only emitted JavaScript belongs in the runtime module tree.');
}
for (const path of ['apps/admin/src', 'tsconfig.json', 'apps/control/tsconfig.runtime.json']) {
  await assert.rejects(access(join(root, path)), { code: 'ENOENT' });
}
assert.equal(await realpath(join(root, 'node_modules/@autosoft/core')), join(root, 'packages/core'));
const require = createRequire(join(root, 'package.json'));
assert.equal(require.resolve('@autosoft/core'), join(root, 'packages/core/src/index.js'));
await load('packages/core/src/index.js');
const { TrustedBrokerHttp } = await load('packages/core/src/trusted-broker-http.js');
assert.equal(typeof TrustedBrokerHttp, 'function');
for (const path of ['main.js', 'worker-main.js']) await access(join(root, 'apps/control/src', path));
const { createRuntime } = await load('apps/control/src/runtime.js');
assert.equal(typeof createRuntime, 'function');
const { JsonStore } = await load('apps/control/src/store.js');
const { configureDependencies } = await load('apps/control/src/dependencies.js');
const { createServer } = await load('apps/control/src/server.js');
await load('apps/control/src/messaging.js');
assert.ok(JSON.parse(await readFile(join(root, 'models/integrations.json'), 'utf8')));
assert.ok((await readFile(join(root, 'templates/generation-guide.md'), 'utf8')).length > 100);
const manifest = JSON.parse(await readFile(join(root, 'apps/admin/dist/.vite/manifest.json'), 'utf8'));
const portalEntry = Object.entries(manifest).find(([key, value]) => key === 'portal.html' && value.isEntry);
assert.ok(portalEntry, 'Compiled portal entry must survive packaging.');

const temporaryRoot = await realpath(tmpdir());
const work = await mkdtemp(join(temporaryRoot, 'autosoft-platform-runtime-'));
let server;
const store = new JsonStore(join(work, 'state.json'));
try {
  await store.initialize();
  const config = {
    authMode: 'development', host: '127.0.0.1', port: 0,
    publicOrigin: 'https://admin.fixture.invalid', appsOrigin: 'https://apps.fixture.invalid',
    dataDir: work, workspaceDir: join(work, 'workspace'), secretKey: randomBytes(32),
    oidcClientId: 'autosoft-admin', requestLimitUsd: 1, monthlyLimitUsd: 1,
    adminDist: join(root, 'apps/admin/dist'),
  };
  const dependencies = await configureDependencies(config, store);
  assert.equal(dependencies.planAndGenerate, undefined, 'Fixture must make no model calls.');
  server = await createServer(config, store, dependencies);
  await server.listen({ host: '127.0.0.1', port: 0 });
  const address = server.server.address();
  assert.equal(typeof address, 'object');
  const response = await fetch(`http://127.0.0.1:${address.port}/healthz`, { signal: AbortSignal.timeout(5000) });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { status: 'ok' });
  const ready = await server.inject({ url: '/readyz', headers: { host: 'admin.fixture.invalid' } });
  assert.equal(ready.statusCode, 200);
  assert.equal(ready.json().storage, 'development');
  const admin = await server.inject({ url: '/', headers: { host: 'admin.fixture.invalid' } });
  assert.equal(admin.statusCode, 200);
  assert.match(admin.headers['content-type'], /text\/html/);
  const portal = await server.inject({ url: '/', headers: { host: 'apps.fixture.invalid' } });
  assert.equal(portal.statusCode, 200);
  assert.match(portal.headers['content-type'], /text\/html/);
  assert.notEqual(portal.body, admin.body);
  const asset = await server.inject({ url: '/portal-assets/' + portalEntry[1].file.slice('assets/'.length), headers: { host: 'apps.fixture.invalid' } });
  assert.equal(asset.statusCode, 200);
  const denied = await server.inject({ url: '/api/v1/apps', headers: { host: 'apps.fixture.invalid' } });
  assert.equal(denied.statusCode, 404);
  const catalog = await server.inject({ url: '/api/public/v1/apps', headers: { host: 'apps.fixture.invalid' } });
  assert.equal(catalog.statusCode, 503, 'Missing real publication evidence must keep the catalog unavailable.');
  console.log('Production JavaScript, API health/readiness and compiled admin/portal boundaries passed. External services and image security remain separate.');
} finally {
  await server?.close();
  await store.close();
  // Remove only this newly created, ordinary directory directly beneath tmpdir.
  assert.equal(dirname(await realpath(work)), temporaryRoot);
  assert.equal((await lstat(work)).isSymbolicLink(), false);
  await rm(work, { recursive: true });
}
