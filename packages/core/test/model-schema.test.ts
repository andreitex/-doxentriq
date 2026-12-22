import test from 'node:test';
import assert from 'node:assert/strict';
import { z } from 'zod';
import { claudeResponseSchema, ModelSchemaUnavailable } from '../src/model-schema.js';
import { ModelGateway, createGenerationService, type BudgetHooks, type ModelCatalog, type ModelDefinition } from '../src/models.js';
import { generationSchema, stages } from '../src/schemas.js';
import { suiteCases } from '../../../tools/qualify-models.ts';
import type { AppRecord, JobRecord } from '../src/types.js';

const now = new Date('2026-01-15T12:00:00Z');
const input = { stage: 'design' as const, jobId: 'synthetic-schema-job', system: 's', prompt: 'p', maxOutputTokens: 10 };
const model = (provider: 'openai' | 'anthropic', rate = 1, maxInputTokens = 90000): ModelDefinition => ({ id: `synthetic-${provider}`, provider, tier: 'strong', effort: 'high', qualified: true, inputUsdPerMillion: rate, outputUsdPerMillion: rate, cachedInputUsdPerMillion: rate, cacheWriteUsdPerMillion: rate, maxInputTokens, maxOutputTokens: 32768 });
const contract = () => ({ type: 'object', properties: { name: { type: 'string', minLength: 1, maxLength: 100 } }, required: ['name'], additionalProperties: false });
function receipt(provider: 'openai' | 'anthropic', text = 'synthetic result', inputTokens = 1) {
  return Response.json(provider === 'openai' ? { service_tier: 'default', usage: { input_tokens: inputTokens, output_tokens: 1 }, output: [{ type: 'message', content: [{ type: 'output_text', text }] }] } : { usage: { service_tier: 'standard', input_tokens: inputTokens, output_tokens: 1 }, content: [{ type: 'text', text }] });
}
function fixture(models = [model('anthropic')], transport?: (body: any, provider: 'openai' | 'anthropic', index: number) => Response) {
  const catalog: ModelCatalog = { schemaVersion: 1, pricesVerifiedAt: now.toISOString(), sources: ['https://pricing.example.test/synthetic'], models };
  const sent: { body: any; provider: 'openai' | 'anthropic' }[] = [], reserved: number[] = [], settled: number[] = [];
  const gateway = new ModelGateway({ catalog, now: () => now, apiKeys: { openai: 'synthetic-openai', anthropic: 'synthetic-anthropic' }, fetch: async (url, options) => {
    const provider = String(url).includes('api.openai.com') ? 'openai' : 'anthropic';
    const body = JSON.parse(String(options?.body)); sent.push({ body, provider });
    return transport?.(body, provider, sent.length - 1) ?? receipt(provider);
  } });
  const hooks: BudgetHooks = { reserve: async amount => { reserved.push(amount); return `synthetic-${reserved.length}`; }, settle: async (_id, amount) => { settled.push(amount); } };
  return { gateway, sent, reserved, settled, hooks };
}
function unsupported(schema: any, path = '$'): string[] {
  const found: string[] = [];
  for (const [key, value] of Object.entries(schema)) {
    if (['minimum', 'maximum', 'exclusiveMinimum', 'exclusiveMaximum', 'multipleOf', 'minLength', 'maxLength', 'maxItems'].includes(key) || key === 'minItems' && ![0, 1].includes(Number(value))) found.push(`${path}.${key}`);
    if (key === 'properties') for (const [name, child] of Object.entries(value as object)) found.push(...unsupported(child, `${path}.${name}`));
    if (key === 'items') found.push(...unsupported(value, `${path}[]`));
  }
  return found;
}

test('actual generation and all six qualification schemas satisfy the Claude wire subset after conversion', async () => {
  for (const [id, type] of [['generation', generationSchema], ...suiteCases.map(item => [item.id, item.schema])] as [string, z.ZodType][]) {
    const schema = z.toJSONSchema(type, { unrepresentable: 'any' }); delete schema.$schema;
    const before = JSON.stringify(schema);
    assert.ok(unsupported(schema).length > 0, `${id}: unadapted control must fail the provider contract`);
    const f = fixture(undefined, (body, provider) => unsupported(body.output_config.format.schema).length ? new Response(null, { status: 400 }) : receipt(provider));
    await f.gateway.complete({ ...input, schema }, f.hooks);
    assert.equal(f.sent.length, 1, id); assert.deepEqual(unsupported(f.sent[0]!.body.output_config.format.schema), [], id);
    assert.equal(JSON.stringify(schema), before, 'Local acceptance schema remains unchanged');
  }
});

test('projection preserves closed objects, required fields, types, enums and patterns with exact local constraint hints', () => {
  const schema = { type: 'object', properties: {
    names: { type: 'array', minItems: 8, maxItems: 8, items: { type: 'string', minLength: 1, maxLength: 100, description: 'Business name', pattern: '^[a-z][a-z0-9-]{1,47}$' } },
    size: { type: 'number', minimum: .1, maximum: 4 }, choice: { type: 'string', enum: ['allow', 'deny'] }
  }, required: ['names', 'size', 'choice'], additionalProperties: false };
  const before = structuredClone(schema), wire = claudeResponseSchema(schema) as any;
  assert.deepEqual(schema, before); assert.equal(wire.additionalProperties, false); assert.deepEqual(wire.required, schema.required);
  assert.equal(wire.properties.names.minItems, 1); assert.equal(wire.properties.names.maxItems, undefined);
  assert.match(wire.properties.names.description, /minItems=8; maxItems=8/);
  assert.equal(wire.properties.names.items.pattern, schema.properties.names.items.pattern);
  assert.match(wire.properties.names.items.description, /^Business name\nLocal validation requires: minLength=1; maxLength=100\.$/);
  assert.match(wire.properties.size.description, /minimum=0.1; maximum=4/);
  assert.deepEqual(wire.properties.choice, schema.properties.choice);
});

test('provider wire bytes govern reservations and stay fixed through caller mutation and confirmed fallback', async () => {
  const schema = contract(), before = structuredClone(schema), converted = claudeResponseSchema(schema);
  const f = fixture([model('openai'), model('anthropic', 2)], (_body, provider) => provider === 'openai' ? new Response(null, { status: 400 }) : receipt(provider));
  await f.gateway.complete({ ...input, schema }, { ...f.hooks, reserve: async amount => {
    f.reserved.push(amount); schema.properties.name.maxLength = 1; schema.required.push('changed'); return 'synthetic-reservation';
  } });
  assert.deepEqual(f.sent.map(item => item.provider), ['openai', 'anthropic']);
  assert.deepEqual(f.sent[0]!.body.text.format.schema, before);
  assert.deepEqual(f.sent[1]!.body.output_config.format.schema, JSON.parse(JSON.stringify(converted)));
  assert.deepEqual(f.reserved, [(Buffer.byteLength('sp' + JSON.stringify(before)) + 2048 + 10) / 1e6, (Buffer.byteLength('sp' + JSON.stringify(converted)) + 2048 + 10) * 2 / 1e6]);
  assert.equal(f.settled[0], 0);
});

test('wire expansion affects context eligibility, cheapest selection and observed usage limits', async () => {
  const schema = contract(), originalBound = Buffer.byteLength('sp' + JSON.stringify(schema)) + 2048;
  const bound = Buffer.byteLength('sp' + JSON.stringify(claudeResponseSchema(schema))) + 2048;
  assert.ok(bound > originalBound);
  const tooSmall = fixture([model('anthropic', 1, originalBound)]);
  await assert.rejects(tooSmall.gateway.complete({ ...input, schema }, tooSmall.hooks), /approved context limit/);
  assert.deepEqual(tooSmall.reserved, []); assert.deepEqual(tooSmall.sent, []);
  const ordered = fixture([model('anthropic'), model('openai')]);
  await ordered.gateway.complete({ ...input, schema }, ordered.hooks);
  assert.equal(ordered.sent[0]!.provider, 'openai', 'Equal rates still compare the actual provider-specific request size');
  for (const tokens of [bound, bound + 1]) {
    const f = fixture(undefined, (_body, provider) => receipt(provider, 'synthetic result', tokens));
    const call = f.gateway.complete({ ...input, schema }, f.hooks);
    if (tokens === bound) { await call; assert.equal(f.settled.length, 1); }
    else { await assert.rejects(call, /reservation remains held/); assert.deepEqual(f.settled, []); }
  }
});

test('unsupported structures, invalid bounds and oversized schemas cannot reserve or dispatch Claude', async () => {
  const nested = (depth: number): any => depth ? { type: 'array', items: nested(depth - 1) } : { type: 'string' };
  const invalid: Record<string, unknown>[] = [
    { type: 'object', additionalProperties: true }, { type: 'object', additionalProperties: false, $ref: 'https://example.test/schema' },
    { type: 'string', oneOf: [{ const: 'a' }, { const: 'b' }] }, { type: 'string', pattern: '(?=unsafe)' },
    { type: 'string', minLength: -1 }, { type: 'string', minLength: 2, maxLength: 1 },
    { type: 'number', multipleOf: 0 }, { type: 'array', items: { type: 'string' }, maxItems: 1.5 },
    { type: 'string', description: 'a'.repeat(65537) }, nested(17),
    { type: 'object', additionalProperties: false, properties: Object.fromEntries(Array.from({ length: 256 }, (_, i) => [`p${i}`, { type: 'string' }])) }
  ];
  for (const schema of invalid) {
    const f = fixture(); await assert.rejects(f.gateway.complete({ ...input, schema }, f.hooks), ModelSchemaUnavailable);
    assert.deepEqual(f.reserved, []); assert.deepEqual(f.sent, []); assert.deepEqual(f.settled, []);
  }
  const f = fixture([model('anthropic'), model('openai', 2)]), schema = invalid[0]!;
  await f.gateway.complete({ ...input, schema }, f.hooks);
  assert.deepEqual(f.sent.map(item => item.provider), ['openai'], 'Claude incompatibility cannot authorize an unvalidated Claude request');
});

test('full Claude generation accepts valid source and keeps exact local constraints after wire conversion', async () => {
  const timestamp = now.toISOString();
  const app: AppRecord = { id: 'app1', slug: 'documents-app', name: 'Documents', description: '', kind: 'api', status: 'draft', activeReleaseId: null, url: null, previewUrl: null, createdAt: timestamp, updatedAt: timestamp };
  const job: JobRecord = { id: 'job1', appId: app.id, request: 'Preserve documents', stage: 'queued', baseReleaseId: null, costUsd: 0, budgetUsd: 2, attempts: 0, createdAt: timestamp, updatedAt: timestamp };
  const specification = { title: 'Documents', summary: 'Preserve documents', acceptanceCriteria: ['Keep existing access'], questions: [] };
  const baseline = { specification, summary: 'Preserve documents', manifest: { schemaVersion: 1, id: app.id, slug: app.slug, name: app.name, kind: 'api', template: 'node-api', auth: 'local', permissions: [], connections: [], resources: { cpu: 1, memoryMb: 256, pids: 64 }, health: { path: '/healthz', port: 8080 }, storage: [] }, pipeline: { schemaVersion: 1, template: 'node-api', stages: stages.map(name => ({ name, commands: [], timeoutSeconds: 60 })) }, files: [{ path: 'server.mjs', content: 'synthetic source that must never execute' }], migrations: [] };
  for (const mutate of [
    undefined,
    (value: typeof baseline) => { value.summary = ''; },
    (value: typeof baseline) => { value.manifest.resources.cpu = 5; },
    (value: typeof baseline) => { value.pipeline.stages.pop(); },
    (value: typeof baseline) => { value.files[0]!.path = '../outside'; }
  ]) {
    const proposed = structuredClone(baseline); mutate?.(proposed);
    const f = fixture(undefined, (body, provider, index) => {
      assert.deepEqual(unsupported(body.output_config.format.schema), []);
      assert.ok(index < (mutate ? 2 : 3), 'Invalid generation must stop before independent review');
      return receipt(provider, JSON.stringify(index === 0 ? specification : index === 1 ? proposed : { approved: true, issues: [] }));
    });
    const result = createGenerationService({ gateway: f.gateway })({ app, job, context: {}, budgetRemainingUsd: 2 }, f.hooks);
    if (mutate) await assert.rejects(result, z.ZodError);
    else assert.equal((await result).files.find(file => file.path === 'server.mjs')?.content, baseline.files[0]!.content);
    assert.equal(f.sent.length, mutate ? 2 : 3); assert.equal(f.settled.length, f.sent.length);
  }
});
