# Offline MCP 2025-03-26 pilot

SPDX-License-Identifier: MIT

This experiment targets the version documented for the [ServiceNow Brazil MCP Client](https://www.servicenow.com/docs/r/intelligent-experiences/install-mcp-client.html). [Structured tool output arrived in 2025-06-18](https://modelcontextprotocol.io/specification/2025-06-18/changelog), so each verifier verdict uses one text item containing JSON.

## Run

These three files live in `experiments/agent-work-mcp` on the `servicenow-legacy-mcp-pilot` branch, based on `agent-work-mcp-pilot`. Keep the sibling experiments and committed lockfiles. From the repository root with dependencies cached, run

```sh
npm ci --prefix experiments/portable-work-audit --ignore-scripts --offline
npm ci --prefix experiments/verified-recipient-shares --ignore-scripts --offline
npm ci --prefix experiments/generation-authorization --ignore-scripts --offline
npm ci --prefix experiments/agent-work-mcp --ignore-scripts --offline
cd experiments/agent-work-mcp
node --version
npm ls @modelcontextprotocol/server @modelcontextprotocol/client zod --depth=0
node --test legacy-http.test.mjs
```

Skip installation for a provisioned checkout. Verified on Windows Node 24.24.0, official SDK server/client 2.6.0 and Zod 4.6.7. The original run passed two node:test cases in 25.8 seconds; the independently reviewed revision passed all five cases (four named subtests and parent, including valid/tampered/incorrect-pin evidence assertions) in 20.174 seconds. No packages are added. The parent timeout is 240000 ms.

## Review and coverage

- The original two passing tests establish the earlier local result only. The revised probe checks exact negotiation, initialization notification, tool discovery and calls against the SDK's stateless legacy handler. The same initialization request must fail to negotiate that version in `reject` mode. An HTTP rejection alone does not identify its cause.
- The wrapper checks the exact URL, Host, Origin, POST, JSON media type, bounded UTF-8 body, single JSON-RPC envelope and tool arguments before SDK dispatch. It rejects conflicting protocol headers and requires the exact initialization version. An absent version header is allowed for older clients. This stateless probe does not enforce session ordering.
- The wrapper deliberately supports only initialization, its notification, tool listing and tool calls. It excludes batches and other methods. Its negative tests exercise local policy where validation precedes the SDK. They do not establish native SDK rejection behavior.
- The response reader bounds JSON and SSE and expects one reply per request. Tests check the advertised strict schema, missing and oversized arguments, unknown tools, anchor overrides, malformed requests and transport restrictions.
- `runAudit` supplies real local evidence. The expected digest comes from `evidenceHash`. Tests alter a certificate signature and separately change the pinned generation-tip digest. The latter does not generate a second key.
- The operator supplies the anchor when creating the pilot. Only `bundle_text` is accepted as a tool argument. The pilot adds no logging. Invalid tool parameters receive a fixed error. Verdict tests compare complete objects without printing evidence on mismatch. The existing verifier remains responsible for the public verdict shape. This review does not certify dependency logging or arbitrary SDK diagnostics.
- Neither verdict grants authority or authorizes payment. Verification cannot establish truthful, useful or satisfactory work.

## Boundary

Web `Request` and `Response` objects stay in process. The loopback URL is an identifier. There is no public or private listener, outbound HTTP client, deployment, production authentication, real credential or funds operation. Host and Origin checks provide no caller identity. The existing stdio server remains unchanged.

The passing revised run demonstrates the exercised local protocol exchange only. Live ServiceNow interoperability, network discovery, authentication and independent agent adoption remain unverified.

