// SPDX-License-Identifier: MIT
// CF-KYA research pilot. Node.js 24 ESM. Loopback only.
import https from 'node:https';
import { constants } from 'node:crypto';
import { createPilot } from './legacy-http-pilot.mjs';

export const GROUPS = Object.freeze(['X25519', 'X25519MLKEM768']);
export const ASSUMPTIONS = Object.freeze([
  'X25519', 'ML-KEM', 'CLASSICAL_CERT_AUTH', 'AEAD', 'PLATFORM'
]);
const COST = Object.freeze({ X25519: 1, X25519MLKEM768: 2 });
const LIMIT = 1024 * 1024;
const vetoes = new WeakMap();
const listeners = new WeakMap();
const authorities = new WeakMap();

function check(ok, message) {
  if (!ok) throw new Error(message);
}
function dense(values, maximum) {
  check(Array.isArray(values) && Object.getPrototypeOf(values) === Array.prototype, 'Invalid array');
  const length = values.length;
  check(Number.isSafeInteger(length) && length >= 0 && length <= maximum, 'Invalid array length');
  const copy = [];
  for (let i = 0; i < length; i++) {
    const d = Object.getOwnPropertyDescriptor(values, String(i));
    check(d && Object.hasOwn(d, 'value'), 'Sparse array or accessor');
    copy.push(d.value);
  }
  return copy;
}
function subset(values, universe) {
  const copy = dense(values, 32);
  check(copy.every(x => universe.includes(x)), 'Invalid algorithm or assumption');
  return [...new Set(copy)];
}
function normalize(worlds) {
  const copy = dense(worlds, 32);
  check(copy.length > 0, 'Owner worlds required');
  return Object.freeze([...new Set(copy.map(w => subset(w, ASSUMPTIONS).sort().join('|')))].sort());
}
function decode(key) { return key ? key.split('|') : []; }

// Construction and replacement belong exclusively to the trusted operator.
// A new instance is an explicit new deployment epoch, never an HTTP input.
function advisory(owner) {
  const veto = vetoes.get(owner);
  if (veto === undefined) return;
  const result = veto();
  check(result !== null && typeof result === 'object' &&
    (Object.getPrototypeOf(result) === Object.prototype || Object.getPrototypeOf(result) === null), 'Malformed advisory');
  const keys = ['verdict', 'authorized', 'basis', 'findings', 'require_critical_claim'];
  check(Reflect.ownKeys(result).length === keys.length, 'Malformed advisory');
  const fields = keys.map(key => {
    const d = Object.getOwnPropertyDescriptor(result, key);
    check(d && Object.hasOwn(d, 'value'), 'Malformed advisory');
    return d.value;
  });
  const [verdict, authorized, basis, findings, requiresCriticalClaim] = fields;
  check(authorized === false && basis === 'caller_declarations_only' && Array.isArray(findings) && typeof requiresCriticalClaim === 'boolean', 'Malformed advisory');
  check(verdict === 'HOLD' || verdict === 'NO_DECLARED_CRITICAL_GAP', 'Malformed advisory');
  check(verdict === 'NO_DECLARED_CRITICAL_GAP' && requiresCriticalClaim === false, 'Advisory HOLD');
}
export function createOwner(epoch, worlds, allowed = GROUPS, veto = undefined) {
  check(veto === undefined || typeof veto === 'function', 'Invalid advisory callable');
  check(typeof epoch === 'string' && /^[a-zA-Z0-9_-]{1,64}$/.test(epoch), 'Invalid epoch');
  const owner = Object.freeze({ epoch });
  authorities.set(owner, Object.freeze({
    generation: 0, worlds: normalize(worlds),
    allowed: Object.freeze(subset(allowed, GROUPS))
  }));
  if (veto !== undefined) vetoes.set(owner, veto);
  listeners.set(owner, new Set());
  return owner;
}
function state(owner) {
  const value = authorities.get(owner);
  check(value, 'Untrusted owner');
  return value;
}
export function extendWorlds(owner, generation, worlds) {
  const old = state(owner);
  check(Number.isSafeInteger(generation) && generation > old.generation, 'Stale generation');
  const next = normalize(worlds);
  check(old.worlds.every(w => next.includes(w)), 'World rollback requires new epoch');
  check(state(owner) === old, 'Concurrent policy change');
  authorities.set(owner, Object.freeze({ ...old, generation, worlds: next }));
  for (const invalidate of [...listeners.get(owner)]) invalidate();
}
export function predicates(group, world) {
  check(GROUPS.includes(group), 'Unknown group');
  const failed = new Set(subset(world, ASSUMPTIONS));
  const platform = !failed.has('PLATFORM');
  const exchange = !failed.has('X25519') ||
    (group === 'X25519MLKEM768' && !failed.has('ML-KEM'));
  return Object.freeze({
    confidentiality: platform && !failed.has('AEAD') && exchange,
    authentication: platform && !failed.has('CLASSICAL_CERT_AUTH')
  });
}
export function resolve(owner, peer, supported) {
  const s = state(owner);
  const p = subset(peer, GROUPS), local = subset(supported, GROUPS);
  const admissible = s.allowed.filter(g => p.includes(g) && local.includes(g) &&
    s.worlds.every(w => {
      const r = predicates(g, decode(w));
      return r.confidentiality && r.authentication;
    })).sort((a, b) => COST[a] - COST[b] || GROUPS.indexOf(a) - GROUPS.indexOf(b));
  check(admissible.length, 'No admissible TLS group');
  advisory(owner);
  check(state(owner) === s, 'Concurrent policy change');
  return Object.freeze({ epoch: owner.epoch, generation: s.generation,
    group: admissible[0], admissible: Object.freeze(admissible) });
}
export function tlsOptions(group) {
  check(GROUPS.includes(group), 'Unknown TLS group');
  return {
    minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: group,
    ciphers: 'TLS_AES_256_GCM_SHA384',
    secureOptions: constants.SSL_OP_NO_TICKET
  };
}

// peer and supported are independently provisioned operator inputs.
// Never populate them from a request or retry with weaker capabilities.
export async function createGate({ owner, peer, supported, key, cert, trustedAnchorText }) {
  const selection = resolve(owner, peer, supported);
  const current = () => state(owner).generation === selection.generation;
  const pilot = createPilot(trustedAnchorText);
  let authority;
  let dispatches = 0;
  const sockets = new Set();
  const invalidate = () => {
    for (const socket of sockets) socket.destroy();
  };
  const permitted = () => {
    if (!current()) return false;
    try { advisory(owner); } catch { return false; }
    return current();
  };
  listeners.get(owner).add(invalidate);
  let server;
  try {
    server = https.createServer({ ...tlsOptions(selection.group), key, cert,
      maxHeaderSize: 8192, handshakeTimeout: 4000 }, async (req, res) => {
      res.setHeader('Connection', 'close');
      const reject = status => { res.writeHead(status); res.end(); };
      try {
        if (!current() || req.socket.isSessionReused() || req.socket.getProtocol() !== 'TLSv1.3') return reject(403);
        if (req.method !== 'POST') return reject(405);
        if (req.url !== '/mcp') return reject(404);
        const h = req.headersDistinct;
        if (h.host?.length !== 1 || h.host[0] !== authority ||
            (h.origin && (h.origin.length !== 1 || h.origin[0] !== `https://${authority}`))) return reject(403);
        if (h['content-encoding'] || h['content-type']?.length !== 1 ||
            !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(h['content-type'][0])) return reject(415);
        if (Number(req.headers['content-length']) > LIMIT) return reject(413);
        const chunks = [];
        let length = 0;
        for await (const chunk of req) {
          length += chunk.length;
          if (length > LIMIT) return reject(413);
          chunks.push(chunk);
        }
        if (!permitted()) return reject(403);
        const headers = new Headers({ host: '127.0.0.1', origin: 'http://127.0.0.1',
          'content-type': 'application/json', accept: 'application/json, text/event-stream' });
        for (const name of ['mcp-session-id', 'mcp-protocol-version']) {
          if (h[name]?.length > 1) return reject(400);
          if (h[name]) headers.set(name, h[name][0]);
        }
        const request = new Request('http://127.0.0.1/mcp', {
          method: 'POST', headers, body: Buffer.concat(chunks)
        });
        if (!current() || res.destroyed) return res.destroy();
        dispatches++;
        const result = await pilot.fetch(request);
        if (!permitted() || res.destroyed) {
          if (result.body) void result.body.cancel().catch(() => {});
          return res.destroy();
        }
        for (const name of ['content-type', 'mcp-session-id']) {
          const value = result.headers.get(name);
          if (value) res.setHeader(name, value);
        }
        if (!current() || res.destroyed) return res.destroy();
        res.writeHead(result.status);
        if (result.body) for await (const chunk of result.body) {
          if (!permitted() || res.destroyed) return res.destroy();
          res.write(chunk);
        }
        if (!current() || res.destroyed) return res.destroy();
        res.end();
      } catch {
        if (!res.headersSent && !res.destroyed) reject(400);
        else res.destroy();
      }
    });
    server.on('connection', socket => {
      sockets.add(socket);
      socket.once('close', () => sockets.delete(socket));
    });
    server.on('secureConnection', socket => {
      if (!current() || socket.isSessionReused()) socket.destroy();
    });
    server.on('resumeSession', (_id, cb) => cb(null, null));
    server.requestTimeout = 8000;
    server.headersTimeout = 5000;
    server.setTimeout(8000, socket => socket.destroy());
    await new Promise((ok, fail) => {
      server.once('error', fail);
      server.listen(0, '127.0.0.1', ok);
    });
    check(current(), 'Policy changed during startup');
    const port = server.address().port;
    authority = `127.0.0.1:${port}`;
    return Object.freeze({ port, selection, dispatches: () => dispatches,
      async close() {
        listeners.get(owner).delete(invalidate);
        const stopped = new Promise(ok => server.close(ok));
        invalidate();
        await stopped;
        await pilot.close();
      }
    });
  } catch (error) {
    listeners.get(owner).delete(invalidate);
    invalidate();
    if (server?.listening) server.close();
    await pilot.close();
    throw error;
  }
}
