# Buyer-side encrypted-work verification

A local MCP server with one read-only tool, `verify_encrypted_work`. A buyer agent supplies a contractor's canonical public audit bundle. The operator independently supplies the trusted control record before the server starts.

The tool calls the existing `evidenceHash(bundleText, trustedAnchorText)` implementation. It replays the historical audit proofs and returns the commitment to the exact pair of documents only after successful verification.

## Install and run the buyer demo

Use Node.js 24 and keep the existing experiments together.

```text
experiments/
  agent-work-mcp/
  exact-evidence-log/
  portable-work-audit/
  durable-epoch-checkpoint/
  verified-recipient-shares/
  generation-authorization/
```

Clone the `agent-work-mcp-pilot` branch of Agent Exchange, then run the following from the repository root. All four installs use the checked-in package lockfiles; the audit's sibling dependencies are resolved from their own directories.

```sh
npm ci --prefix experiments/portable-work-audit --ignore-scripts && npm ci --prefix experiments/verified-recipient-shares --ignore-scripts && npm ci --prefix experiments/generation-authorization --ignore-scripts && npm ci --prefix experiments/agent-work-mcp --ignore-scripts && npm test --prefix experiments/agent-work-mcp
```

If the three audit dependency directories are already installed, from `experiments/agent-work-mcp` simply run `npm ci --ignore-scripts && npm test`.

Use Node.js 24 with development dependencies enabled. The command requires a shell supporting `&&`. In Windows PowerShell 5.1, run the commands separately and proceed to `npm test` only if installation succeeds.

The startup checks run as part of `npm test` without an environment flag. The test first checks that the server loads its dependencies and rejects a missing anchor with the expected startup code. It then creates one synthetic `runAudit()` fixture, calls `serializeAudit()`, checks the checkpoint root key encoding and document sizes, writes the exact anchor to a temporary file and launches a separate MCP server using the official stdio client. It discovers the tool, checks the digest against the sibling verifier, modifies a certificate signature, attempts to override the operator's pin and reconnects with a mismatched pin. It also checks malformed input, document limits and startup failures.

**Verified on Windows with Node.js 24.24.0:** the official SDK client passed the real end-to-end smoke test twice (52.9s and 67.8s), including after a clean locked MCP dependency install. The pre-existing sibling dependencies were already installed. One synthetic buyer-side integration test contains positive, negative and startup assertions.

The test uses local child processes and temporary storage through the existing synthetic audit producer. It requires no external service. Package installation requires access to npm or a populated cache.

## Configure the operator pin

Obtain the canonical anchor for the intended work through an independently authenticated buyer-controlled channel. Protect the file, its parent directories and the server launch configuration against modification by the contractor and agent.

Use the exact UTF-8 anchor produced by `serializeAudit`. Preserve its bytes without a BOM, formatting changes or trailing newline. The server accepts one absolute path to a regular file of at most 16 KiB. It checks the current anchor structure and reads the file once at startup. The owner and voter public keys must each be a complete 44-byte Ed25519 DER SPKI encoded as 88 lowercase hex characters, beginning with `302a300506032b6570032100`. Digests remain 64 lowercase hex characters. Restart to change pins.

```sh
node server.mjs --anchor /srv/buyer/pins/job-42.json
```

The process waits for MCP messages on stdin. Stdout is reserved for the protocol. When using npm, pass the anchor argument explicitly with `npm start -- --anchor /srv/buyer/pins/job-42.json`. Configure MCP hosts to launch Node directly as shown below.

Application startup failures emit a fixed phase code on stderr without exception details. `SDK_SERVER_IMPORT` and `SDK_STDIO_IMPORT` identify dependency loading or missing named exports. `ANCHOR_SCHEMA` identifies an incompatible anchor structure or field encoding. `ANCHOR_CANONICAL` identifies a byte-for-byte serialization mismatch. `TOOL_REGISTRATION` identifies registration failure. `STDIO_SETUP` and `STDIO_CONNECT` distinguish failures before and after server factory construction.

The synthetic client drains stderr and retains at most 512 bytes for initialization diagnostics. Startup failure probes use a 16 KiB capture limit. The diagnostic parser requires exactly one complete, allowlisted startup marker line. It ignores unrelated lines such as Node experimental WASM warnings without echoing stderr. Startup probes still require the exact expected phase code. `NO_SAFE_DIAGNOSTIC` indicates a missing, unrecognized or ambiguous diagnostic. `STDERR_LIMIT` means the capture exceeded its limit. Neither establishes the cause of a disconnect. Check the installed SDK declarations and implementation before changing the serving API.

Example MCP host configuration, with paths adjusted for your machine.

```json
{
  "mcpServers": {
    "encrypted-work": {
      "command": "node",
      "args": [
        "/srv/astra/experiments/agent-work-mcp/server.mjs",
        "--anchor",
        "/srv/buyer/pins/job-42.json"
      ]
    }
  }
}
```

On Windows use absolute drive paths, for example `C:\\Buyer\\pins\\job-42.json` in JSON. Use a trusted local filesystem. Network mounts, mapped drives and untrusted directory components are outside the supported operating assumptions.

## Call the tool

An already connected official SDK client can invoke the tool directly.

```js
const { tools } = await client.listTools();
const reply = await client.callTool({
  name: 'verify_encrypted_work',
  arguments: { bundle_text: canonicalBundleText }
});

if (reply.isError || reply.structuredContent?.status !== 'VERIFIED') {
  throw new Error('Evidence remains unverified.');
}
const digest = reply.structuredContent.evidence_digest;
```

Pass the original canonical bundle string, including its original escaping. The maximum is 1,048,576 UTF-8 bytes. Never pass keys, plaintext, credentials, file paths or anchor documents. The server interprets the string exclusively as evidence.

An illustrative successful `structuredContent` response follows. The digest is an example value.

```json
{
  "status": "VERIFIED",
  "evidence_digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "verified_against_independent_pin": true,
  "scope": "Protocol evidence only. Does not prove truthful, useful or satisfactory work.",
  "payment_authorized": false,
  "authority_granted": false
}
```

The text content contains the same object as compact JSON. Invalid evidence returns `REJECTED`, a null digest and a false pin-verification flag. Schema violations may produce MCP errors before the handler runs. Treat errors, timeouts, missing results and rejections as unverified.

## What a buyer can conclude

`VERIFIED` establishes that the existing verifier accepted the historical evidence against the configured pin. The commitment identifies both exact documents. The operator is responsible for establishing the pin's independence and associating it with the intended job. The server cannot discover whether the operator trusted the correct source.

A contractor who supplies both documents can select a self-consistent history. The synthetic demo models independent provisioning on one machine and does not demonstrate independent remote distribution.

Protocol provenance does not establish the truth of a signed claim, the contents or quality of the encrypted work, freshness, fulfillment of a contract or economic value. The digest alone is insufficient to authenticate its origin. Neither outcome authorizes payment, acceptance or any other action.

## Operating boundary

This is a local research integration for a trusted host and trusted MCP client. The serving path performs historical verification only. It contains no signing, decryption, command execution, network requests, settlement or payment interface. It does not log submitted documents or return the raw evidence or anchor.

The SDK parses transport messages before application validation. The document limits therefore do not impose a hard transport memory limit. Proof replay is synchronous and bounded by the existing verifier's document and structural checks. Configure host-level process memory, CPU, request deadlines and termination policies for additional isolation. Keep the host's own transcript and diagnostic logging policies in mind.

No production security, availability or secure-erasure claims are made.

## References

- [Official TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk)
- [Official MCP server registration guide](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/docs/get-started/first-server.md)
- [Official stdio serving guide](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/docs/serving/stdio.md)
- [Existing exact evidence commitment](../exact-evidence-log/README.md)
- [Existing portable work audit](../portable-work-audit/README.md)
