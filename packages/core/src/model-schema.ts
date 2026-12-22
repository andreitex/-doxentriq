/** Claude's wire schema is a subset of the local Zod acceptance contract.
 * https://platform.claude.com/docs/en/build-with-claude/structured-outputs#json-schema-limitations
 * Only the schema forms emitted by our generation and qualification contracts
 * are supported here. Unknown forms fail before reservation, never get erased.
 */
export class ModelSchemaUnavailable extends Error {
  constructor() { super('The response schema is not supported by the Claude adapter; no spending was reserved for this provider'); }
}

const patterns = new Set([
  '^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$',
  '^[a-z][a-z0-9-]{1,47}$',
  '^[a-z][a-z0-9_.:-]{1,79}$',
  '^\\/[a-zA-Z0-9/_-]*$'
]);
const types = new Set(['object', 'array', 'string', 'number', 'integer', 'boolean', 'null']);
const numeric = new Set(['minimum', 'maximum', 'exclusiveMinimum', 'exclusiveMaximum', 'multipleOf']);
const lengths = new Set(['minLength', 'maxLength', 'minItems', 'maxItems']);
const requireSchema = (valid: unknown): void => { if (!valid) throw new ModelSchemaUnavailable(); };
const object = (value: unknown): value is Record<string, unknown> => !!value && typeof value === 'object' && !Array.isArray(value);
const scalar = (value: unknown): boolean => value === null || typeof value === 'string' || typeof value === 'boolean' || typeof value === 'number' && Number.isFinite(value);

/** Receives the gateway's private JSON snapshot, not the caller's live object. */
export function claudeResponseSchema(schema: unknown): Record<string, unknown> {
  const input = JSON.stringify(schema);
  requireSchema(typeof input === 'string' && Buffer.byteLength(input, 'utf8') <= 65536);
  let nodes = 0;
  const visit = (value: unknown, depth: number): Record<string, unknown> => {
    requireSchema(object(value) && ++nodes <= 256 && depth <= 16);
    const node = value as Record<string, unknown>, kind = node.type;
    requireSchema(typeof kind === 'string' && types.has(kind));
    if (kind === 'object') requireSchema(node.additionalProperties === false);
    if (kind === 'array') requireSchema(object(node.items));
    for (const [min, max] of [['minLength', 'maxLength'], ['minItems', 'maxItems'], ['minimum', 'maximum']]) {
      if (node[min!] !== undefined && node[max!] !== undefined) requireSchema(Number(node[min!]) <= Number(node[max!]));
    }
    const result: Record<string, unknown> = {}, hints: string[] = [];
    for (const [key, item] of Object.entries(node)) {
      if (key === 'type') result[key] = item;
      else if (key === 'title' || key === 'description') {
        requireSchema(typeof item === 'string' && item.length <= 8192); result[key] = item;
      } else if (key === 'properties') {
        requireSchema(kind === 'object' && object(item));
        const properties: Record<string, unknown> = Object.create(null);
        for (const [name, child] of Object.entries(item as Record<string, unknown>)) {
          requireSchema(name.length <= 256); properties[name] = visit(child, depth + 1);
        }
        result[key] = properties;
      } else if (key === 'required') {
        requireSchema(kind === 'object' && Array.isArray(item) && item.length <= 256 && new Set(item).size === item.length);
        requireSchema((item as unknown[]).every(name => typeof name === 'string' && object(node.properties) && Object.hasOwn(node.properties, name)));
        result[key] = [...(item as unknown[])];
      } else if (key === 'additionalProperties') {
        requireSchema(kind === 'object' && item === false); result[key] = false;
      } else if (key === 'items') {
        requireSchema(kind === 'array'); result[key] = visit(item, depth + 1);
      } else if (key === 'enum') {
        requireSchema(Array.isArray(item) && item.length > 0 && item.length <= 256 && item.every(scalar)); result[key] = [...(item as unknown[])];
      } else if (key === 'const') {
        requireSchema(scalar(item)); result[key] = item;
      } else if (key === 'pattern') {
        // These are the reviewed simple patterns emitted by the current contracts.
        requireSchema(kind === 'string' && typeof item === 'string' && patterns.has(item)); result[key] = item;
      } else if (numeric.has(key) || lengths.has(key)) {
        requireSchema(typeof item === 'number' && Number.isFinite(item));
        if (numeric.has(key)) requireSchema((kind === 'number' || kind === 'integer') && (key !== 'multipleOf' || Number(item) > 0));
        else requireSchema(Number.isSafeInteger(item) && Number(item) >= 0 && kind === (key.endsWith('Length') ? 'string' : 'array'));
        if (key === 'minItems') result[key] = Math.min(Number(item), 1);
        if (key !== 'minItems' || Number(item) > 1) hints.push(`${key}=${item}`);
      } else throw new ModelSchemaUnavailable();
    }
    if (hints.length) result.description = `${typeof node.description === 'string' && node.description ? node.description + '\n' : ''}Local validation requires: ${hints.join('; ')}.`;
    return result;
  };
  const output = visit(schema, 0);
  requireSchema(Buffer.byteLength(JSON.stringify(output), 'utf8') <= 65536);
  return output;
}
