# Agent Work MCP

Local MCP stdio server for verifying agent-work evidence against an independent buyer anchor. Requires Node.js 24 or later. Packaging targets agent-exchange commit `dae555b0b5fd50fbb566aa400afc34476026e071` and preserves the existing server, verifier, supporting modules and synthetic smoke test.

This is a local tarball packaging candidate. No npm publication, npm scope ownership or MCP Registry listing is claimed.

## Validation status

Two separate Windows runs using Node.js 24.24.0 established the following results.

- **Full public checkout:** Direct `npm pack` unexpectedly included six sibling README files, producing 20 entries. The staged `npm run pack:verified` builder succeeded with exactly the 14 reviewed entries.
- **Earlier staged archive:** All 14 entries, including `npm-shrinkwrap.json`, matched the reviewed files byte for byte. A clean installation matched the locked runtime dependency versions. The installed CLI rejected startup without an anchor with the exact error `ANCHOR_ARGUMENTS`. Direct execution with `node` passed 1/1 synthetic integration test using the official client in 32.3 seconds. `node --test` could not discover the installed test file under `node_modules`.

The final archive produced by the full-checkout builder has not yet undergone independent byte comparison, clean installation or smoke testing. Repeat those checks against the exact archive intended for distribution.

The proposed `server.json` previously passed structural validation against the official schema using AJV with `strict: false` and format checking disabled. npm ownership and actual registry interoperability remain unverified.

## Build the reviewed archive

Use an operator-selected, trusted checkout with Node.js 24 or later and npm. Use a trusted, writable system temporary directory configured with an absolute path. Record the Node.js and npm versions used.

From the repository's `experiments/` directory, run the same command on POSIX and Windows.

```sh
npm run pack:verified
```

On POSIX, ensure `agent-work-mcp/cli.mjs` has executable permission before packing. If necessary, run `chmod +x agent-work-mcp/cli.mjs`.

**Do not use raw `npm pack` from the checkout.** It produced 20 entries in the observed full-checkout run. The manifest's `files` list alone did not exclude the six additional README files.

The builder creates a fresh temporary directory containing separate `stage` and `output` directories. It copies the reviewed files into `stage` and packs that directory with lifecycle scripts and workspaces disabled. It does not publish anything or recursively delete files.

A successful run prints a JSON object containing `verified`, `archive`, `entryCount`, `integrity` and `files`. npm may also print its script banner. Require a successful exit, `verified: true`, `entryCount: 14` and the exact inventory below.

**Use the absolute path in the JSON `archive` field for installation and testing.** The archive is in the fresh temporary `output` directory. It is not written to `experiments/`. On Windows, JSON represents each backslash as `\\`. Use ordinary single backslashes when entering the decoded path in PowerShell.

The temporary build directory is reported on stderr and retained for inspection. Preserve the reviewed archive before temporary storage is cleared. If cleanup is needed, inspect the specific build directory first.

The builder is a checkout-only tool. It is intentionally excluded from the distributed archive.

## Reviewed archive inventory

Exactly 14 files are expected. Paths are relative to the archive's `package/` directory.

```text
LICENSE
README.md
agent-work-mcp/cli.mjs
agent-work-mcp/server.mjs
agent-work-mcp/smoke.test.mjs
agent-work-mcp/verifier.mjs
durable-epoch-checkpoint/epoch.mjs
exact-evidence-log/evidence-log.mjs
generation-authorization/generation.mjs
npm-shrinkwrap.json
package.json
portable-work-audit/relay.mjs
server.json
verified-recipient-shares/recipient.mjs
```

The builder compares the manifest's explicit file list plus `package.json` with an independent allowlist. It checks each source component below the trusted checkout root, rejecting symbolic links, unexpected directory types and nonregular source files. It uses exclusive copies into fresh staging and checks npm's reported file list, entry count, package name and version. It also checks that the reported archive filename is permitted and identifies a nonempty regular file in the output directory.

These checks assume trusted local tooling, environment, checkout and temporary storage. They do not defend against concurrent filesystem replacement or establish the provenance of hard-linked files. Keep the checkout unchanged during the build.

The builder relies on npm's pack metadata. Its `verified` result does not independently establish archive byte equality, dependency integrity, installation success or server behavior. Independently inspect the actual archive and compare its members byte for byte with the reviewed inputs, including the shrinkwrap. Reject missing or unexpected files, credentials, anchors, private evidence and unrelated experiments.

## Install from a tarball

From a consumer project directory, replace the example path with the absolute `archive` path returned by the successful builder run.

### POSIX

```sh
npm install --ignore-scripts '/absolute/path/to/output/lunatiktok-agent-work-mcp-0.1.0.tgz'
```

### Windows PowerShell

```powershell
npm.cmd install --ignore-scripts 'C:\absolute\path\to\output\lunatiktok-agent-work-mcp-0.1.0.tgz'
```

Installation may require network access to download dependencies. The server runs locally over stdio without network access.

## Test the installed package

Use a fresh temporary consumer for each archive. Replace the example archive path in the appropriate block with the actual path from the builder. Stop if any command fails or the dependency tree differs from the reviewed lock.

### POSIX

```sh
set -eu
archive='/absolute/path/to/output/lunatiktok-agent-work-mcp-0.1.0.tgz'
consumer="$(mktemp -d)"
cd "$consumer"
npm init -y --ignore-scripts
npm install --ignore-scripts "$archive"
npm ls --all
```

### Windows PowerShell

```powershell
$archive = 'C:\absolute\path\to\output\lunatiktok-agent-work-mcp-0.1.0.tgz'
$consumer = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $consumer -ErrorAction Stop | Out-Null
Set-Location -LiteralPath $consumer -ErrorAction Stop
npm.cmd init -y --ignore-scripts
if ($LASTEXITCODE -ne 0) { throw 'Consumer initialization failed' }
npm.cmd install --ignore-scripts $archive
if ($LASTEXITCODE -ne 0) { throw 'Archive installation failed' }
npm.cmd ls --all
if ($LASTEXITCODE -ne 0) { throw 'Dependency tree check failed' }
```

Compare the installed runtime dependency versions with the reviewed `npm-shrinkwrap.json` before adding the test client. A successful `npm ls --all` alone does not establish an exact lock match.

The official client is installed separately because consumer installations omit the package's development dependencies. Continue in the same temporary consumer.

### POSIX smoke test

```sh
npm install --ignore-scripts --save-dev --save-exact @modelcontextprotocol/client@2.6.0
node node_modules/@lunatiktok/agent-work-mcp/agent-work-mcp/smoke.test.mjs
```

### Windows PowerShell smoke test

```powershell
npm.cmd install --ignore-scripts --save-dev --save-exact '@modelcontextprotocol/client@2.6.0'
if ($LASTEXITCODE -ne 0) { throw 'Test client installation failed' }
node node_modules/@lunatiktok/agent-work-mcp/agent-work-mcp/smoke.test.mjs
if ($LASTEXITCODE -ne 0) { throw 'Smoke test failed' }
```

Run the installed test file directly with `node`. Confirm one passing test, zero failures and successful completion of the existing synthetic positive and negative cases. The smoke test starts the installed `server.mjs` directly and imports its sibling modules. It does not exercise the CLI wrapper.

### Check the installed CLI separately

In the same temporary consumer, deliberately omit the anchor argument.

On POSIX, run

```sh
cli=./node_modules/.bin/agent-work-mcp
test -x "$cli" || exit 1
if "$cli" </dev/null; then
  echo 'Unexpected startup success without --anchor' >&2
  exit 1
fi
```

On Windows PowerShell, run

```powershell
& '.\node_modules\.bin\agent-work-mcp.cmd'
if ($LASTEXITCODE -eq 0) { throw 'Unexpected startup success without --anchor' }
```

Require a nonzero exit and the exact diagnostic `ANCHOR_ARGUMENTS`. A missing executable, module-loading error or unrelated startup failure does not count as successful validation.

Record the archive integrity value, environment versions and observed results together. These checks require no real evidence, accounts or publication.

## MCP configuration

Replace both example paths with absolute local paths. The anchor must be an independently obtained, buyer-controlled canonical JSON file. Never accept its path from untrusted input or from the evidence being verified.

```json
{
  "mcpServers": {
    "agent-work-mcp": {
      "command": "node",
      "args": [
        "/absolute/path/to/project/node_modules/@lunatiktok/agent-work-mcp/agent-work-mcp/cli.mjs",
        "--anchor",
        "/absolute/path/to/buyer/anchor.json"
      ]
    }
  }
}
```

Pass `--anchor` and its absolute path as two separate arguments. The server requires exactly those arguments.

Verification does not authorize payment, establish work quality or determine the truth of underlying claims. The packaging adds no model calls or network behavior.

## Dependency reproducibility

Direct dependencies use exact versions. The reviewed `npm-shrinkwrap.json` is the pinned release lock for this distribution. npm includes it in the tarball and uses it when resolving the installed package's dependency tree. An ordinary `package-lock.json` is excluded from npm packages.

The verified builder copies the existing shrinkwrap. It does not generate, update or audit it. No dependency installation is required merely to run the builder.

For initial release preparation only, run these commands from a clean `experiments/` staging directory containing the packaging files and original modules.

```sh
npm install --package-lock-only --ignore-scripts
npm shrinkwrap --ignore-scripts
```

Review `npm-shrinkwrap.json` before packing. Check resolved versions, integrity hashes and download locations. Reject unintended local paths, private registry URLs, embedded credentials and unreviewed dependency sources. Retain the reviewed shrinkwrap with the release inputs. Record the Node.js and npm versions used.

For subsequent source installations from the reviewed lock, use `npm ci --ignore-scripts`. Regenerate the lock only for an intentional dependency update. Review any resulting changes before building another archive.

## Registry status

`server.json` is a proposed MCP Registry manifest. The npm identifier `@lunatiktok/agent-work-mcp` is provisional. No ownership of the npm scope or package name is asserted.

Before publication, confirm npm scope ownership, package-name availability and publishing rights. Verify control of the GitHub namespace for `io.github.LunaTIKTOK/agent-work-mcp`. Keep `mcpName` identical to the registry server name and the npm identifier and version identical to the package manifest.

Validate the complete manifest against its declared schema and confirm that the intended registry client passes `--anchor` and the path as separate arguments. A client that generates `--anchor=value` is incompatible with the current server parser.

Keep `private` set to `true` to prevent accidental npm publication. Remove it only with explicit release authorization after completing ownership, metadata and interoperability checks.

## License

MIT for the project's own code and documentation. Separately installed third-party dependencies retain their respective licenses.
