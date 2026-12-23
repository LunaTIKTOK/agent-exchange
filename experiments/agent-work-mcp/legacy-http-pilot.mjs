// SPDX-License-Identifier: MIT
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { createVerifier, MAX_BUNDLE, REJECTED } from './verifier.mjs';

export const PROTOCOL = '2025-03-26';
export const LOCAL_URL = 'http://127.0.0.1/mcp';
export const TOOL = 'verify_encrypted_work';

const url = new URL(LOCAL_URL);
// JSON escaping can expand a bundle beyond its original UTF-8 size.
export const MAX_REQUEST = 6 * MAX_BUNDLE + 4096;
const inputSchema = z.strictObject({
  bundle_text: z.string().min(1).max(MAX_BUNDLE)
});
const rpcId = z.union([z.string().max(128), z.number().int()]);
const envelope = z.strictObject({
  jsonrpc: z.literal('2.0'),
  id: rpcId.optional(),
  method: z.string().min(1),
  params: z.record(z.string(), z.unknown()).optional()
});
const callSchema = z.strictObject({
  name: z.literal(TOOL),
  arguments: inputSchema,
  _meta: z.record(z.string(), z.unknown()).optional()
});

function failure(status, code, message, id = null) {
  return Response.json({ jsonrpc: '2.0', id, error: { code, message } }, { status });
}

async function readRequest(request) {
  if (!request.body) return '';
  const reader = request.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let bytes = 0;
  let text = '';
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return text + decoder.decode();
      bytes += value.byteLength;
      if (bytes > MAX_REQUEST) {
        void reader.cancel().catch(() => {});
        return null;
      }
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    reader.releaseLock();
  }
}

export function createPilot(trustedAnchorText, { legacy = 'stateless' } = {}) {
  if (legacy !== 'stateless' && legacy !== 'reject') {
    throw new TypeError('Unsupported legacy mode');
  }
  const verify = createVerifier(trustedAnchorText);

  function factory() {
    const server = new McpServer({
      name: 'agent-work-mcp-legacy-pilot',
      version: '0.1.0'
    });
    server.registerTool(TOOL, {
      description: 'Verify protocol evidence against an operator-pinned anchor. Grants no authority or payment.',
      inputSchema
    }, async ({ bundle_text }) => {
      let verdict;
      try {
        verdict = verify(bundle_text);
      } catch {
        verdict = REJECTED;
      }
      return { content: [{ type: 'text', text: JSON.stringify(verdict) }] };
    });
    return server;
  }

  const handler = createMcpHandler(factory, {
    legacy, maxRequestBodySize: MAX_REQUEST
  });

  // This narrow, single-message probe never opens a socket.
  return Object.freeze({
    async fetch(request) {
      const headers = request.headers;
      if (request.url !== LOCAL_URL || request.method !== 'POST' ||
          headers.get('host') !== url.host || headers.get('origin') !== url.origin) {
        return new Response(null, { status: 403 });
      }
      if (headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json') {
        return new Response(null, { status: 415 });
      }
      let body;
      let message;
      try {
        body = await readRequest(request);
        if (body === null) return new Response(null, { status: 413 });
        message = JSON.parse(body);
      } catch {
        return failure(400, -32700, 'Parse error');
      }
      if (!envelope.safeParse(message).success) {
        return failure(400, -32600, 'Invalid request');
      }
      const { method, params, id } = message;
      const notification = method === 'notifications/initialized';
      if (notification !== (id === undefined)) {
        return failure(400, -32600, 'Invalid request');
      }
      const version = headers.get('mcp-protocol-version');
      if ((version !== null && version !== PROTOCOL) ||
          (method === 'initialize' && params?.protocolVersion !== PROTOCOL)) {
        return failure(400, -32602, 'Unsupported protocol version', id);
      }
      if (!['initialize', 'notifications/initialized', 'tools/list', 'tools/call'].includes(method)) {
        return failure(200, -32601, 'Method not found', id);
      }
      if (method === 'tools/call' && (!callSchema.safeParse(params).success ||
          Buffer.byteLength(params.arguments.bundle_text, 'utf8') > MAX_BUNDLE)) {
        return failure(200, -32602, 'Invalid tool parameters', id);
      }
      // Preserve the original JSON bytes after bounded validation. Never log input.
      const forwarded = new Headers(headers);
      forwarded.delete('content-length');
      try {
        return await handler.fetch(new Request(LOCAL_URL, {
          method: 'POST', headers: forwarded, body, signal: request.signal
        }));
      } catch {
        return failure(500, -32603, 'Internal error', id);
      }
    },
    close: () => handler.close()
  });
}

