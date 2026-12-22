import { copyFile, lstat, mkdir, mkdtemp, readFile } from 'node:fs/promises';
import { constants } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { deepStrictEqual } from 'node:assert/strict';

const root = dirname(fileURLToPath(import.meta.url));
const npm = process.env.npm_execpath;

if (!npm) {
  throw new Error('Run this script with npm run pack:verified');
}

async function checkedSource(relative) {
  const parts = relative.split('/');
  let current = root;

  for (const [index, part] of parts.entries()) {
    current = join(current, part);
    const stat = await lstat(current);
    const last = index === parts.length - 1;

    if (stat.isSymbolicLink() || (last ? !stat.isFile() : !stat.isDirectory())) {
      throw new Error(`Unsafe or invalid source: ${relative}`);
    }
  }

  return current;
}

const manifestPath = await checkedSource('package.json');
const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));

// Independent review boundary. Changes to package contents require review here too.
const reviewed = [
  'package.json',
  'agent-work-mcp/cli.mjs',
  'agent-work-mcp/server.mjs',
  'agent-work-mcp/verifier.mjs',
  'agent-work-mcp/smoke.test.mjs',
  'exact-evidence-log/evidence-log.mjs',
  'portable-work-audit/relay.mjs',
  'durable-epoch-checkpoint/epoch.mjs',
  'verified-recipient-shares/recipient.mjs',
  'generation-authorization/generation.mjs',
  'server.json',
  'npm-shrinkwrap.json',
  'README.md',
  'LICENSE'
].sort();

if (!Array.isArray(manifest.files) || !manifest.files.every(file => typeof file === 'string')) {
  throw new Error('Expected an explicit package.json files allowlist');
}

const expected = ['package.json', ...manifest.files].sort();
deepStrictEqual(expected, reviewed, 'Manifest differs from the 14 reviewed artifacts');

const work = await mkdtemp(join(tmpdir(), 'agent-work-mcp-pack-'));
const stage = join(work, 'stage');
const output = join(work, 'output');
await mkdir(stage);
await mkdir(output);

console.error(`Temporary build directory: ${work}`);

for (const relative of expected) {
  const source = await checkedSource(relative);
  const destination = join(stage, ...relative.split('/'));
  await mkdir(dirname(destination), { recursive: true });
  await copyFile(source, destination, constants.COPYFILE_EXCL);
}

const stdout = execFileSync(process.execPath, [
  npm,
  'pack',
  '.',
  '--ignore-scripts',
  '--json',
  '--workspaces=false',
  '--pack-destination', output
], {
  cwd: stage,
  encoding: 'utf8',
  stdio: ['ignore', 'pipe', 'inherit'],
  shell: false
});

const result = JSON.parse(stdout);
if (!Array.isArray(result) || result.length !== 1 || !Array.isArray(result[0].files)) {
  throw new Error('Unexpected npm pack JSON output');
}

const pack = result[0];
const actual = pack.files.map(file => file.path).sort();
deepStrictEqual(actual, expected, 'Archive members differ from the reviewed allowlist');

if (pack.entryCount !== expected.length) {
  throw new Error(`Unexpected archive entry count: ${pack.entryCount}`);
}

if (pack.name !== manifest.name || pack.version !== manifest.version) {
  throw new Error('Packed package identity differs from the manifest');
}

if (typeof pack.filename !== 'string' || !/^[A-Za-z0-9._+-]+\.tgz$/.test(pack.filename)) {
  throw new Error('Unexpected archive filename');
}

const archive = join(output, pack.filename);
const archiveStat = await lstat(archive);
if (!archiveStat.isFile() || archiveStat.size === 0) {
  throw new Error('Expected a nonempty regular archive file');
}

console.log(JSON.stringify({
  verified: true,
  archive,
  entryCount: actual.length,
  integrity: pack.integrity,
  files: actual
}, null, 2));
