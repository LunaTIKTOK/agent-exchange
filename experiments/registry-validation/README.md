# Standalone MCP registry manifest validation

Validates the local server manifest against the pinned official MCP Registry schema using Ajv and ajv-formats.

## Schema pin

- URL `https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json`
- SHA-256 `3fba09590c99f61735d234822279f4223fab9e300c0a81e81c91ab62a4114de0`

For offline validation, set `REGISTRY_SCHEMA` to an external local copy of the exact pinned schema. Preserve its original bytes so the digest matches.

## Ajv compatibility

Vanilla strict Ajv rejects the upstream `example` keyword. Recognizing it without registering formats can expose an unknown `uri` format error before the upstream `strictRequired` failure. With `example` recognized and standard formats registered, strict compilation encounters required properties declared across schema branches.

The validator keeps strict mode enabled with one explicit exception, `strictRequired: false`. This disables a compile-time lint check only. Runtime `required` and `anyOf` constraints remain enforced.

The `example` keyword is deliberately annotation-only. It neither constrains instance values nor supplies defaults. Standard `ajv-formats` full mode checks URI syntax without testing network availability or endpoint reachability.

## Install and run

Use `npm ci` when a lockfile is available. Otherwise use `npm install --ignore-scripts`.

```sh
REGISTRY_SCHEMA=/path/to/server.schema.json npm test
npm run validate -- /path/to/server.schema.json
```

For offline tests in PowerShell, set the schema path first.

```powershell
$env:REGISTRY_SCHEMA = 'C:\schemas\server.schema.json'
npm test
```

## Packaging and scope

The existing archive was reproduced with `npm run pack:verified` and contains exactly 14 entries. Validator files are intentionally outside the archive.

Recorded archive integrity

```text
sha512-mA1un1ddnn3C80J7xm5X2V1SC1jG+5Z9Dr/Kj96/uMiUP+RUjLhQKe/pDCj/iWh5hehTBs7NT1W/uRP3RMW/MA==
```

A fresh offline consumer installation of the verified archive and pinned official MCP client passed the synthetic fixture through the installed CLI (1 passed, 0 skipped). The installed CLI also rejected a missing anchor. Schema validation does not establish registry publication eligibility or acceptance.
