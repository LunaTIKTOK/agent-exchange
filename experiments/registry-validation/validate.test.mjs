import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import Ajv from 'ajv';
import {
  createValidator, DEFAULT_MANIFEST, parseJson, SCHEMA_URL
} from './validate.mjs';

const schemaPath = process.env.REGISTRY_SCHEMA;
assert.ok(schemaPath, 'Set REGISTRY_SCHEMA to the local official server.schema.json path');
const schemaBytes = await readFile(schemaPath);
const validate = createValidator(schemaBytes);
const schema = parseJson(schemaBytes, 'schema');
const original = parseJson(await readFile(DEFAULT_MANIFEST), 'manifest');

function assertInvalid(manifest, keyword, instancePath) {
  assert.equal(validate(manifest), false);
  assert.ok(validate.errors.some(error =>
    error.keyword === keyword && error.instancePath === instancePath
  ), JSON.stringify(validate.errors));
}

test('original default manifest validates against the pinned schema', () => {
  assert.equal(schema.$id, SCHEMA_URL);
  assert.equal(original.$schema, SCHEMA_URL);
  assert.equal(original.name, 'io.github.LunaTIKTOK/agent-work-mcp');
  assert.equal(original.version, '0.1.0');
  assert.equal(validate(original), true, JSON.stringify(validate.errors));
  assert.equal(validate.errors, null);
});

test('corrupted schema bytes fail the digest check before parsing', () => {
  const corrupted = Buffer.from(schemaBytes);
  corrupted[0] ^= 1;
  assert.throws(() => createValidator(corrupted), /Schema SHA-256 mismatch/);
});

test('even harmless schema whitespace changes fail the byte pin', () => {
  const changed = Buffer.concat([schemaBytes, Buffer.from(' ')]);
  assert.throws(() => createValidator(changed), /Schema SHA-256 mismatch/);
});

test('malformed manifest JSON and invalid UTF-8 are rejected', () => {
  assert.throws(() => parseJson(Buffer.from('{'), 'manifest'), /Invalid manifest JSON/);
  assert.throws(() => parseJson(Buffer.from([0xff]), 'manifest'), /Invalid manifest JSON/);
});

test('required properties remain enforced with strictRequired disabled', () => {
  const manifest = structuredClone(original);
  delete manifest.name;
  assertInvalid(manifest, 'required', '');
  assert.ok(validate.errors.some(error => error.params.missingProperty === 'name'));
});

for (const [field, path] of [
  ['repository.url', '/repository/url'],
  ['websiteUrl', '/websiteUrl'],
  ['$schema', '/$schema']
]) {
  test(`${field} rejects a relative URI`, () => {
    const manifest = structuredClone(original);
    if (field === 'repository.url') manifest.repository.url = '../relative';
    else manifest[field] = '../relative';
    assertInvalid(manifest, 'format', path);
    assert.ok(validate.errors.some(error =>
      error.instancePath === path && error.params.format === 'uri'));
  });
}

test('missing document $schema is rejected by the gate', () => {
  const manifest = structuredClone(original);
  delete manifest.$schema;
  assertInvalid(manifest, 'const', '/$schema');
});

test('a syntactically valid but different schema URI is rejected', () => {
  const manifest = { ...original, $schema: 'https://example.org/server.schema.json' };
  assertInvalid(manifest, 'const', '/$schema');
});

test('vanilla strict AJV rejects the upstream example annotation', () => {
  const ajv = new Ajv({ strict: true });
  assert.throws(() => ajv.compile(schema), /unknown keyword: "example"/);
});

test('recognizing example alone exposes the upstream strictRequired failure', async () => {
  const ajv = new Ajv({ strict: true });
  ajv.addKeyword({ keyword: 'example', valid: true });
  const { default: addFormats } = await import('ajv-formats');
  addFormats(ajv, { mode: 'full' });
  assert.throws(() => ajv.compile(schema), /strictRequired/);
});

test('disabling format validation would accept an invalid repository URI', () => {
  const ajv = new Ajv({ strict: true, strictRequired: false, validateFormats: false });
  ajv.addKeyword({ keyword: 'example', valid: true });
  const legacy = ajv.compile(schema);
  const manifest = structuredClone(original);
  manifest.repository.url = '../relative';
  assert.equal(legacy(manifest), true, JSON.stringify(legacy.errors));
  assertInvalid(manifest, 'format', '/repository/url');
});


test('cross-branch required constraints remain enforced for positional package arguments', () => {
  const manifest = structuredClone(original);
  const argument = { type: 'positional', description: 'Input file' };
  manifest.packages[0].packageArguments = [argument];
  const path = '/packages/0/packageArguments/0';

  assert.equal(validate(manifest), false);
  const errors = validate.errors ?? [];
  for (const property of ['valueHint', 'value']) {
    assert.ok(
      errors.some(error =>
        error.instancePath === path &&
        error.keyword === 'required' &&
        error.params.missingProperty === property &&
        error.schemaPath.includes('/anyOf/')
      ),
      `Expected an anyOf branch requiring ${property}: ${JSON.stringify(errors)}`
    );
  }
  assert.ok(
    errors.some(error => error.instancePath === path && error.keyword === 'anyOf'),
    `Expected an anyOf failure at ${path}: ${JSON.stringify(errors)}`
  );

  argument.valueHint = 'input-file';
  assert.equal(validate(manifest), true, JSON.stringify(validate.errors));
  assert.equal(validate.errors, null);
});

test('example is annotation-only and preserves ordinary validation semantics', () => {
  const base = {
    type: 'object',
    properties: { name: { type: 'string', minLength: 1 } },
    required: ['name'],
    additionalProperties: false
  };
  const baseline = new Ajv({ strict: true }).compile(base);
  const ajv = new Ajv({ strict: true });
  ajv.addKeyword({ keyword: 'example', valid: true });
  const annotated = ajv.compile({
    ...base,
    example: { name: 'sample' },
    properties: { name: { ...base.properties.name, example: 'sample' } }
  });

  for (const [instance, expected] of [
    [{ name: 'sample' }, true],
    [{ name: 'different' }, true],
    [{ name: '' }, false],
    [{ name: 42 }, false],
    [{}, false],
    [{ name: 'sample', extra: true }, false]
  ]) {
    assert.equal(baseline(instance), expected);
    assert.equal(annotated(instance), expected);
    assert.deepEqual(annotated.errors, baseline.errors);
  }
});

test('validation accepts the original package manifest without modifying it', () => {
  const manifest = structuredClone(original);
  assert.equal(validate(manifest), true, JSON.stringify(validate.errors));
  assert.deepEqual(manifest, original);
});
