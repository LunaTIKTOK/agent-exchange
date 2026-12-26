import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import Ajv from 'ajv';
import addFormats from 'ajv-formats';

export const SCHEMA_URL = 'https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json';
export const SCHEMA_SHA256 = '3fba09590c99f61735d234822279f4223fab9e300c0a81e81c91ab62a4114de0';
export const DEFAULT_MANIFEST = new URL('../server.json', import.meta.url);

export function parseJson(bytes, label) {
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch (error) {
    throw new Error(`Invalid ${label} JSON: ${error.message}`, { cause: error });
  }
}

export function createValidator(schemaBytes) {
  const digest = createHash('sha256').update(schemaBytes).digest('hex');
  if (digest !== SCHEMA_SHA256) {
    throw new Error(`Schema SHA-256 mismatch: expected ${SCHEMA_SHA256}, got ${digest}`);
  }

  const schema = parseJson(schemaBytes, 'schema');
  if (schema.$id !== SCHEMA_URL) {
    throw new Error(`Unexpected schema $id: expected ${SCHEMA_URL}, got ${schema.$id}`);
  }

  // Upstream required lists refer to properties declared through sibling refs.
  const ajv = new Ajv({ strict: true, strictRequired: false, validateFormats: true });
  ajv.addKeyword({ keyword: 'example', valid: true });
  addFormats(ajv, { mode: 'full', formats: ['uri'] });
  const validateSchema = ajv.compile(schema);

  return function validate(manifest) {
    const valid = validateSchema(manifest);
    const errors = valid ? [] : [...validateSchema.errors];
    if (manifest?.$schema !== SCHEMA_URL) {
      errors.push({
        instancePath: '/$schema',
        schemaPath: '#/properties/$schema/const',
        keyword: 'const',
        params: { allowedValue: SCHEMA_URL },
        message: `must equal ${SCHEMA_URL}`
      });
    }
    validate.errors = errors.length ? errors : null;
    return errors.length === 0;
  };
}

export async function main(args = process.argv.slice(2)) {
  if (args.length < 1 || args.length > 2) {
    throw new Error('Usage: node validate.mjs <local-schema-path> [manifest-path]');
  }
  const [schemaPath, manifestPath = DEFAULT_MANIFEST] = args;
  const validate = createValidator(await readFile(schemaPath));
  const manifest = parseJson(await readFile(manifestPath), 'manifest');
  if (!validate(manifest)) {
    const details = validate.errors.map(({ instancePath, message }) =>
      `  ${instancePath || '/'} ${message}`).join('\n');
    throw new Error(`Manifest validation failed:\n${details}`);
  }
  console.log(`Manifest valid against ${SCHEMA_URL}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
