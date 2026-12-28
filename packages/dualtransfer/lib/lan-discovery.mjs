import dgram from 'node:dgram';
import { isIP } from 'node:net';
import { networkInterfaces } from 'node:os';
import { createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomUUID } from 'node:crypto';
import { createLanPairingCode, LAN_CODE_PROTOCOL } from './lan-pairing-code.mjs';

export const LAN_DISCOVERY_GROUP = '239.255.77.77';
export const LAN_DISCOVERY_PORT = 47691;
export const LAN_DISCOVERY_PROTOCOL = 'dtagent-lan-candidate-v1';
const MAX_BYTES = 1024, MAX_CANDIDATES = 32, TTL_MS = 30000, PROBE_WINDOW_MS = 1500;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$(?![\s\S])/;
const PLATFORM = new Set(['darwin', 'win32', 'linux', 'unknown']);
const code = suffix => Object.assign(new Error(`AGENT_LAN_DISCOVERY_${suffix}`), { code: `AGENT_LAN_DISCOVERY_${suffix}` });
const exact = (value, keys) => value && Object.getPrototypeOf(value) === Object.prototype
  && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const validPort = value => Number.isSafeInteger(value) && value >= 1 && value <= 65535;
function advertisement(value) {
  if (!value || typeof value !== 'object') return null;
  // Explicit projection: even a caller's full identity/status cannot leak extra fields.
  const { deviceId, name, platform, version, port } = value;
  if (typeof deviceId !== 'string' || !UUID.test(deviceId) || typeof name !== 'string' || !name.trim()
    || name.length > 64 || /[\u0000-\u001f\u007f]/u.test(name) || !PLATFORM.has(platform)
    || typeof version !== 'string' || !/^[A-Za-z0-9.+_-]{1,80}$(?![\s\S])/.test(version) || !validPort(port)) return null;
  return { deviceId, name: name.trim(), platform, version, port };
}

function privateIPv4(address) {
  if (typeof address !== 'string' || isIP(address) !== 4) return null;
  const [a, b, c, d] = address.split('.').map(Number);
  if (a !== 10 && !(a === 172 && b >= 16 && b <= 31) && !(a === 192 && b === 168)) return null;
  return (a * 0x1000000 + b * 0x10000 + c * 0x100 + d) >>> 0;
}

function privateScopes(interfaces) {
  try {
    const table = interfaces();
    const scopes = [];
    for (const entries of Object.values(table).slice(0, 64)) {
      if (!Array.isArray(entries)) continue;
      for (const item of entries.slice(0, 32)) {
        if (!item || item.internal !== false || (item.family !== 'IPv4' && item.family !== 4)) continue;
        const address = privateIPv4(item.address);
        if (address === null || typeof item.netmask !== 'string' || isIP(item.netmask) !== 4) continue;
        const mask = item.netmask.split('.').reduce((bits, octet) => ((bits << 8) | Number(octet)) >>> 0, 0);
        const hostBits = (~mask) >>> 0;
        // Require a real contiguous LAN mask, with usable addresses between network and broadcast.
        if (!mask || hostBits < 3 || (hostBits & (hostBits + 1)) !== 0) continue;
        const network = (address & mask) >>> 0, broadcast = network + hostBits;
        if (address === network || address === broadcast) continue;
        scopes.push({ address, host: item.address, mask, network, broadcast, id: `${item.address}/${item.netmask}` });
      }
    }
    return scopes;
  } catch { return []; }
}

function matchingScopes(host, scopes) {
  const address = privateIPv4(host);
  if (address === null || scopes.some(scope => scope.address === address)) return [];
  return scopes.filter(scope => address > scope.network && address < scope.broadcast
    && ((address & scope.mask) >>> 0) === scope.network).map(scope => scope.id);
}

function socketIPv4(address) {
  if (typeof address !== 'string') return null;
  const family = isIP(address);
  if (family === 4) return address;
  if (family !== 6 || address.includes('%')) return null;
  // Canonicalize only IPv4-mapped IPv6 as the corresponding native IPv4 TLS address.
  try {
    const mapped = /^\[::ffff:([\da-f]{1,4}):([\da-f]{1,4})\]$/.exec(new URL(`http://[${address}]/`).hostname);
    if (!mapped) return null;
    const a = Number.parseInt(mapped[1], 16), b = Number.parseInt(mapped[2], 16);
    return `${a >>> 8}.${a & 255}.${b >>> 8}.${b & 255}`;
  } catch { return null; }
}

function pairingMaterial() {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  return { publicKey: publicKey.export({ format: 'jwk' }).x, privateKey };
}

function readPublicKey(value) {
  if (typeof value !== 'string' || value.length !== 43 || !/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.length !== 32 || bytes.toString('base64url') !== value) return null;
  try { return createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: value }, format: 'jwk' }); }
  catch { return null; }
}

function pairingKey(privateKey, publicKey, nonce, initiatorId, initiatorPublic, ad, responderPublic) {
  let shared;
  try {
    shared = diffieHellman({ privateKey, publicKey });
    if (shared.length !== 32 || shared.every(byte => byte === 0)) return null;
    // Ordered roles and original wire keys are part of the transcript, as is the
    // responder's normalized advertisement (including the actual advertised TLS port).
    const info = JSON.stringify(['dsh-dualtransfer:lan-tls-psk:v1', 'initiator', initiatorId, initiatorPublic,
      'responder', ad.deviceId, responderPublic, ad.port, ad.name, ad.platform, ad.version]);
    return Buffer.from(hkdfSync('sha256', shared, nonce, info, 32));
  } catch { return null; }
  finally { shared?.fill(0); }
}

const pairQueryKeys = ['protocol', 'type', 'nonce', 'deviceId', 'publicKey'];
const candidateKeys = ['protocol', 'type', 'nonce', 'deviceId', 'name', 'platform', 'version', 'port'];
const pairCandidateKeys = [...candidateKeys, 'publicKey'];
const endpointKey = (deviceId, host, port) => `${deviceId}:${host}:${port}`;
const incomingKey = (id, host) => `${id}:${host}`;
function erase(credential) { credential.key?.fill(0); credential.key = null; }

// No socket, timer, advertisement read, file or network activity occurs at construction.
export function createLanDiscovery({ getAdvertisement, canOfferCode = () => true, createSocket = options => dgram.createSocket(options),
  now = Date.now, interfaces = networkInterfaces } = {}) {
  if (typeof getAdvertisement !== 'function' || typeof canOfferCode !== 'function' || typeof createSocket !== 'function'
    || typeof now !== 'function' || typeof interfaces !== 'function') throw code('OPTIONS_INVALID');
  let socket = null, opening = null, closing = null, pending = null;
  let legacyRequested = false, optIn = false, multicastSend = null, lifecycle = 0;
  let expiryTimer = null, nextExpiry = Infinity;
  const joined = new Set(), candidates = new Map(), answered = new Map(), incoming = new Map(), probes = new Map();
  function local() { try { return advertisement(getAdvertisement()); } catch { return null; } }
  const codes = createLanPairingCode({ open: openCodeSocket, local, normalizeAdvertisement: advertisement,
    available: canOfferCode, now });
  async function openCodeSocket() {
    await start();
    const owned = socket;
    if (!owned) throw code('STOPPED');
    const paths = reconcileMemberships(owned, privateScopes(interfaces)).filter(Boolean);
    if (!paths.length) throw code('FAILED');
    return {
      port: LAN_DISCOVERY_PORT,
      scope(host) {
        if (socket !== owned || opening) return null;
        const scopes = privateScopes(interfaces), ids = matchingScopes(host, scopes);
        if (ids.length !== 1) return null;
        const match = scopes.find(item => item.id === ids[0]);
        return paths.includes(match.host) && joined.has(match.host) ? match : null;
      },
      send: (value, port, host) => send(owned, value, port, host),
      async multicast(value, sent, current) {
        let success = false;
        for (const host of paths) {
          if (socket !== owned || !current() || multicastSend) break;
          try { owned.setMulticastInterface(host); } catch { continue; }
          const ids = privateScopes(interfaces).filter(item => item.host === host).map(item => item.id);
          if (!ids.length) continue;
          for (const id of ids) sent.add(id);
          const ok = await new Promise(resolve => {
            function complete(delivered) {
              if (multicastSend === complete) multicastSend = null;
              resolve(delivered);
            }
            multicastSend = complete;
            send(owned, value, LAN_DISCOVERY_PORT, LAN_DISCOVERY_GROUP, complete);
          });
          if (ok) success = true;
          else for (const id of ids) sent.delete(id);
        }
        return success;
      },
    };
  }
  function prune(time) {
    for (const [key, item] of candidates) {
      if (item.legacy?.expiresAt <= time) item.legacy = null;
      if (item.pair?.expiresAt <= time) { erase(item.pair); item.pair = null; }
      if (!item.legacy && !item.pair) candidates.delete(key);
    }
    for (const [key, item] of incoming) {
      if (item.expiresAt <= time) { erase(item); incoming.delete(key); }
    }
    for (const [host, probe] of probes) {
      if (probe.until <= time) probe.pair = null;
      if (probe.expiresAt <= time) probes.delete(host);
    }
  }
  // Also retire paired credentials when idle; the synchronous paths still check
  // the deadline so a delayed timer never lends expired authority.
  function armExpiry(until) {
    if (until >= nextExpiry) return;
    clearTimeout(expiryTimer);
    nextExpiry = until;
    expiryTimer = setTimeout(() => {
      expiryTimer = null; nextExpiry = Infinity;
      prune(now());
      let earliest = Infinity;
      for (const { pair } of candidates.values()) if (pair) earliest = Math.min(earliest, pair.expiresAt);
      for (const item of incoming.values()) earliest = Math.min(earliest, item.expiresAt);
      for (const probe of probes.values()) earliest = Math.min(earliest, probe.pair ? probe.until : probe.expiresAt);
      armExpiry(earliest);
    }, Math.max(1, Math.min(TTL_MS, until - now())));
    expiryTimer.unref();
  }
  function discardScan(id) {
    for (const [key, item] of candidates) {
      if (item.pair?.id !== id) continue;
      erase(item.pair); item.pair = null;
      if (!item.legacy) candidates.delete(key);
    }
  }
  function clear() {
    clearTimeout(expiryTimer);
    expiryTimer = null; nextExpiry = Infinity;
    for (const item of candidates.values()) if (item.pair) erase(item.pair);
    for (const item of incoming.values()) erase(item);
    codes.stop();
    joined.clear(); legacyRequested = false; optIn = false; multicastSend = null;
    candidates.clear(); answered.clear(); incoming.clear(); probes.clear();
  }
  function stillLocal(item, ad, scopes) {
    return ad?.deviceId === item.localDeviceId && ad.port === item.localPort
      && matchingScopes(item.host, scopes).some(id => item.scopes.includes(id));
  }
  function snapshot() {
    prune(now());
    const hasPair = [...candidates.values()].some(item => item.pair?.key);
    const ad = hasPair ? local() : null, scopes = hasPair ? privateScopes(interfaces) : [];
    return Object.freeze([...candidates.values()].map(({ legacy, pair }) => {
      if (pair?.key && stillLocal(pair, ad, scopes)) return Object.freeze({ ...pair.row, candidateId: pair.id });
      return Object.freeze({ ...(legacy ?? pair.row) });
    }));
  }
  function take(item) {
    if (!item?.key) return null;
    if (!stillLocal(item, local(), privateScopes(interfaces))) { erase(item); return null; }
    const { id, peerDeviceId, key, expiresAt } = item;
    item.key = null; // Keep the bounded slot as a tombstone; transfer ownership of this buffer.
    return { id, peerDeviceId, key, expiresAt };
  }
  function takeCandidate(value) {
    if (!exact(value, ['candidateId', 'deviceId', 'host', 'port'])) return null;
    const { candidateId, deviceId, host, port } = value;
    if (typeof candidateId !== 'string' || !UUID.test(candidateId) || typeof deviceId !== 'string' || !UUID.test(deviceId)
      || privateIPv4(host) === null || !validPort(port)) return null;
    prune(now());
    const item = candidates.get(endpointKey(deviceId, host, port))?.pair;
    return item?.id === candidateId ? take(item) : null;
  }
  function takeIncoming(candidateId, remoteAddress) {
    if (typeof candidateId !== 'string' || !UUID.test(candidateId)) return null;
    const host = socketIPv4(remoteAddress);
    if (privateIPv4(host) === null) return null;
    prune(now());
    return take(incoming.get(incomingKey(candidateId, host)));
  }
  function takeCodeIncoming(candidateId, remoteAddress, localAddress, localPort) {
    const host = socketIPv4(remoteAddress);
    return privateIPv4(host) === null ? null : codes.takeIncoming(candidateId, host, socketIPv4(localAddress), localPort);
  }
  function send(owned, value, port, host, complete = () => {}) {
    const bytes = Buffer.from(JSON.stringify(value));
    if (bytes.length > MAX_BYTES || socket !== owned) { complete(false); return; }
    try { owned.send(bytes, port, host, error => complete(!error)); }
    catch { complete(false); }
  }
  function reconcileMemberships(owned, scopes) {
    // A default membership preserves discovery-only v1 on non-RFC1918 LANs.
    const desired = scopes.length ? new Set(scopes.map(scope => scope.host)) : new Set([null]);
    for (const host of joined) {
      if (desired.has(host)) continue;
      try {
        if (host === null) owned.dropMembership(LAN_DISCOVERY_GROUP);
        else owned.dropMembership(LAN_DISCOVERY_GROUP, host);
      } catch { /* The interface may already have disappeared. */ }
      joined.delete(host);
    }
    for (const host of desired) {
      if (joined.has(host)) continue;
      try {
        if (host === null) owned.addMembership(LAN_DISCOVERY_GROUP);
        else owned.addMembership(LAN_DISCOVERY_GROUP, host);
        joined.add(host);
      } catch { /* Failed join on one address must not affect another address. */ }
    }
    return [...desired].filter(host => joined.has(host));
  }
  function probePeer(owned, host, remoteId, ad, scopes, time, remotePort) {
    if (socket !== owned || !optIn || probes.has(host) || probes.size >= MAX_CANDIDATES) return;
    if ([...candidates.values()].some(({ pair }) => pair?.key && pair.host === host
      && pair.peerDeviceId === remoteId && (remotePort === undefined || pair.row.port === remotePort)
      && pair.localDeviceId === ad.deviceId && pair.localPort === ad.port
      && pair.scopes.some(scope => scopes.includes(scope)))) return;
    let material;
    try { material = pairingMaterial(); } catch { return; }
    const expiresAt = time + TTL_MS, until = time + PROBE_WINDOW_MS;
    const pair = { ...material, id: randomUUID(), deviceId: ad.deviceId, port: ad.port, scopes: new Set(scopes), expiresAt };
    // A short response window, one opportunity per source address per TTL, and a
    // fresh nonce/key separate the unicast probe from the peer's multicast query.
    const probe = { remoteId, pair, until, expiresAt };
    probes.set(host, probe);
    armExpiry(until);
    send(owned, { protocol: LAN_DISCOVERY_PROTOCOL, type: 'pair.probe', nonce: pair.id,
      deviceId: ad.deviceId, publicKey: pair.publicKey }, LAN_DISCOVERY_PORT, host, ok => { if (!ok) probe.pair = null; });
  }
  function replyPair(owned, value, { address: host, port }) {
    if (!exact(value, pairQueryKeys) || typeof value.deviceId !== 'string' || !UUID.test(value.deviceId)
      || (value.type === 'pair.probe' && (!optIn || port !== LAN_DISCOVERY_PORT))) return;
    const scopes = matchingScopes(host, privateScopes(interfaces));
    if (!scopes.length) return;
    const ad = local(); if (!ad || ad.deviceId === value.deviceId) return;
    const time = now(), slot = incomingKey(value.nonce, host);
    prune(time);
    // One fresh responder key per nonce and real UDP source, even after consumption.
    if (incoming.has(slot) || incoming.size >= MAX_CANDIDATES) return;
    const publicKey = readPublicKey(value.publicKey); if (!publicKey) return;
    let material;
    try { material = pairingMaterial(); } catch { return; }
    const key = pairingKey(material.privateKey, publicKey, value.nonce, value.deviceId, value.publicKey, ad, material.publicKey);
    if (!key) return;
    const item = { id: value.nonce, peerDeviceId: value.deviceId, localDeviceId: ad.deviceId, localPort: ad.port,
      host, scopes, expiresAt: time + TTL_MS, key };
    incoming.set(slot, item);
    armExpiry(item.expiresAt);
    send(owned, { protocol: LAN_DISCOVERY_PROTOCOL, type: 'pair.candidate', nonce: value.nonce, ...ad,
      publicKey: material.publicKey }, port, host, ok => { if (!ok && incoming.get(slot) === item) erase(item); });
    // Never answer a reverse probe with another probe. V1 and old pair queries
    // still get exactly their original reply; old peers ignore the new packet.
    if (value.type === 'pair.query' && port === LAN_DISCOVERY_PORT) probePeer(owned, host, value.deviceId, ad, scopes, time);
  }
  function receiveCandidate(value, { address: host, port }, operation) {
    const paired = value.type === 'pair.candidate';
    const probe = paired && port === LAN_DISCOVERY_PORT ? probes.get(host) : null;
    const reverse = probe?.pair?.id === value.nonce ? probe : null;
    const pair = reverse?.pair ?? operation?.pair;
    if (paired ? !pair || value.nonce !== pair.id || !exact(value, pairCandidateKeys)
      : value.type !== 'candidate' || value.nonce !== operation?.nonce || !exact(value, candidateKeys)) return;
    const ad = advertisement(value), ours = local();
    if (!ad || ad.deviceId === ours?.deviceId) return;
    const time = now(), id = endpointKey(ad.deviceId, host, ad.port);
    prune(time);
    const item = candidates.get(id) ?? { legacy: null, pair: null };
    if (!candidates.has(id) && candidates.size >= MAX_CANDIDATES) return;
    const row = { ...ad, host, trust: 'untrusted', expiresAt: time + TTL_MS };
    if (!paired) {
      item.legacy = row;
      if (port === LAN_DISCOVERY_PORT && operation.legacyPeers.size < MAX_CANDIDATES
        && matchingScopes(host, operation.probeScopes).length) operation.legacyPeers.set(host, ad);
    } else {
      if (time >= pair.expiresAt || ours?.deviceId !== pair.deviceId || ours.port !== pair.port || item.pair?.id === pair.id) return;
      if (reverse && (time >= reverse.until || reverse.remoteId !== ad.deviceId)) return;
      const currentScopes = privateScopes(interfaces);
      const scopes = matchingScopes(host, currentScopes).filter(scope => pair.scopes.has(scope));
      if (!scopes.length) return;
      // A reciprocal response must not displace an already usable scan result.
      if (reverse && item.pair?.key && stillLocal(item.pair, ours, currentScopes)) { reverse.pair = null; return; }
      const publicKey = readPublicKey(value.publicKey); if (!publicKey) return;
      const key = pairingKey(pair.privateKey, publicKey, pair.id, pair.deviceId, pair.publicKey, ad, value.publicKey);
      if (!key) return;
      if (reverse) reverse.pair = null;
      if (item.pair) erase(item.pair);
      row.expiresAt = pair.expiresAt;
      item.pair = { id: pair.id, peerDeviceId: ad.deviceId, localDeviceId: pair.deviceId, localPort: pair.port,
        host, scopes, expiresAt: pair.expiresAt, key, row };
    }
    candidates.set(id, item);
    if (paired) armExpiry(pair.expiresAt);
  }
  function receive(owned, bytes, rinfo) {
    if (socket !== owned || opening || !Buffer.isBuffer(bytes) || bytes.length > MAX_BYTES || bytes.length === 0
      || !rinfo || isIP(rinfo.address) !== 4 || !validPort(rinfo.port)) return;
    let value;
    try {
      const text = bytes.toString('utf8'); if (!Buffer.from(text).equals(bytes)) return;
      value = JSON.parse(text);
    } catch { return; }
    if (value?.protocol === LAN_CODE_PROTOCOL) { codes.receive(value, rinfo); return; }
    if (!legacyRequested || !value || value.protocol !== LAN_DISCOVERY_PROTOCOL || typeof value.nonce !== 'string' || !UUID.test(value.nonce)) return;
    if (value.type === 'query' && exact(value, ['protocol', 'type', 'nonce'])) {
      const ad = local(); if (!ad) return;
      const key = `${rinfo.address}:${rinfo.port}:${value.nonce}`, time = now();
      for (const [id, until] of answered) if (until <= time) answered.delete(id);
      if (answered.has(key)) return;
      if (answered.size >= MAX_CANDIDATES) return;
      answered.set(key, time + 5000);
      send(owned, { protocol: LAN_DISCOVERY_PROTOCOL, type: 'candidate', nonce: value.nonce, ...ad }, rinfo.port, rinfo.address);
      return;
    }
    if (value.type === 'pair.query' || value.type === 'pair.probe') { replyPair(owned, value, rinfo); return; }
    receiveCandidate(value, rinfo, pending?.socket === owned ? pending : null);
  }
  function routeScan(owned, operation, paths, packets, scopes) {
    const scopesByHost = new Map();
    for (const { host, id } of scopes) {
      const ids = scopesByHost.get(host) ?? [];
      ids.push(id); scopesByHost.set(host, ids);
    }
    let path = 0, packet = 0, legacySucceeded = false, pairSucceeded = false;
    function advance() {
      if (multicastSend) return;
      while (socket === owned && pending === operation && path < paths.length) {
        const host = paths[path];
        if (packet === 0) {
          try { owned.setMulticastInterface(host ?? '0.0.0.0'); }
          catch { path++; continue; }
        }
        const value = packets[packet++];
        if (packet === packets.length) { path++; packet = 0; }
        const isPair = value.type === 'pair.query';
        const acceptedScopes = isPair ? operation.pair?.scopes : null;
        const pathScopes = acceptedScopes ? scopesByHost.get(host) ?? [] : [];
        for (const scope of pathScopes) acceptedScopes.add(scope);
        let issuing = true;
        function complete(ok) {
          if (multicastSend !== complete) return;
          multicastSend = null;
          if (ok) { if (isPair) pairSucceeded = true; else legacySucceeded = true; }
          else for (const scope of pathScopes) acceptedScopes.delete(scope);
          // Wait for the callback before changing the socket's multicast interface.
          // Synchronous callbacks in injected transports can continue in the loop.
          if (!issuing) pending?.advance?.();
        }
        multicastSend = complete;
        send(owned, value, LAN_DISCOVERY_PORT, LAN_DISCOVERY_GROUP, complete);
        issuing = false;
        if (multicastSend) return;
      }
      if (socket !== owned || pending !== operation) return;
      if (!pairSucceeded) operation.discardPair();
      if (!legacySucceeded && !pairSucceeded) operation.finish('FAILED');
    }
    operation.advance = advance;
    advance();
  }
  function close(owned) {
    return new Promise(resolve => {
      try { owned.close(resolve); }
      catch { resolve(); } // Closing an unbound/already closed UDP socket is idempotent.
    });
  }
  function start() {
    if (opening) return opening.promise;
    if (socket) return Promise.resolve();
    if (closing) {
      const ticket = lifecycle;
      return closing.then(() => {
        if (ticket !== lifecycle) throw code('STOPPED');
        return start();
      });
    }
    let owned;
    try { owned = createSocket({ type: 'udp4', reuseAddr: true }); }
    catch { return Promise.reject(code('FAILED')); }
    socket = owned;
    const job = {};
    job.promise = new Promise((resolve, reject) => { job.resolve = resolve; job.reject = reject; });
    opening = job;
    const fail = () => {
      if (socket !== owned) return;
      socket = null;
      if (opening === job) { opening = null; job.reject(code('FAILED')); }
      pending?.finish('FAILED'); clear();
      closing = close(owned).finally(() => { closing = null; });
    };
    owned.on('error', fail);
    owned.on('message', (bytes, rinfo) => receive(owned, bytes, rinfo));
    owned.on('close', () => {
      if (socket !== owned) return;
      socket = null;
      if (opening === job) { opening = null; job.reject(code('STOPPED')); }
      pending?.finish('STOPPED'); clear();
    });
    try {
      owned.bind(LAN_DISCOVERY_PORT, '0.0.0.0', () => {
        if (socket !== owned || opening !== job) return;
        try {
          owned.setMulticastTTL(1); owned.setMulticastLoopback(false);
          if (!reconcileMemberships(owned, privateScopes(interfaces)).length) { fail(); return; }
          opening = null; job.resolve();
        } catch { fail(); }
      });
    } catch { fail(); }
    return job.promise;
  }
  async function discover({ timeoutMs = 1500, signal } = {}) {
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 50 || timeoutMs > 5000
      || (signal !== undefined && !(signal instanceof AbortSignal))) throw code('OPTIONS_INVALID');
    if (signal?.aborted) throw code('ABORTED');
    // The last send of a cancelled short-code lookup can still own the socket.
    // Do not start a legacy scan that could time out without sending a query.
    if (pending || codes.joining() || multicastSend) throw code('PENDING');
    return new Promise((resolve, reject) => {
      let timer, done = false;
      const operation = { nonce: randomUUID(), socket: null, pair: null, advance: null,
        legacyPeers: new Map(), probeScopes: [], finish, discardPair };
      function aborted() { finish('ABORTED'); }
      function discardPair() {
        if (operation.pair) discardScan(operation.pair.id);
        operation.pair = null;
      }
      function finish(reason) {
        if (done) return;
        done = true; clearTimeout(timer); signal?.removeEventListener('abort', aborted);
        if (pending === operation) pending = null;
        if (reason) { discardPair(); reject(code(reason)); return; }
        operation.pair = null;
        // A compatible peer may have answered v1 while missing multicast pair.query.
        // Try only its observed private endpoint, without extending the scan window.
        queueMicrotask(() => {
          const owned = operation.socket;
          if (!owned || owned !== socket || !operation.legacyPeers.size) return;
          const ad = local(); if (!ad) return;
          const time = now(), currentScopes = privateScopes(interfaces);
          const previous = new Set(operation.probeScopes.map(scope => scope.id));
          prune(time);
          for (const [host, peer] of operation.legacyPeers) {
            const scopes = matchingScopes(host, currentScopes).filter(scope => previous.has(scope));
            if (scopes.length) probePeer(owned, host, peer.deviceId, ad, scopes, time, peer.port);
          }
        });
        resolve(snapshot());
      }
      pending = operation;
      signal?.addEventListener('abort', aborted, { once: true });
      if (signal?.aborted) { aborted(); return; }
      const wasReady = socket && !opening;
      start().then(() => {
        if (pending !== operation || done || !socket) return;
        legacyRequested = true;
        operation.socket = socket;
        const scopes = privateScopes(interfaces);
        const paths = wasReady ? reconcileMemberships(socket, scopes) : [...joined];
        if (!paths.length) { finish('FAILED'); return; }
        optIn = true;
        operation.probeScopes = scopes.filter(scope => joined.has(scope.host));
        timer = setTimeout(() => finish(), timeoutMs);
        const packets = [{ protocol: LAN_DISCOVERY_PROTOCOL, type: 'query', nonce: operation.nonce }];
        const ad = local();
        if (ad && operation.probeScopes.length) {
          let material;
          try { material = pairingMaterial(); } catch { /* Still support v1. */ }
          if (material) {
            const id = randomUUID();
            operation.pair = { ...material, id, deviceId: ad.deviceId, port: ad.port, scopes: new Set(), expiresAt: now() + TTL_MS };
            packets.push({ protocol: LAN_DISCOVERY_PROTOCOL, type: 'pair.query', nonce: id,
              deviceId: ad.deviceId, publicKey: material.publicKey });
          }
        }
        routeScan(socket, operation, paths, packets, operation.probeScopes);
      }).catch(() => finish('FAILED'));
    });
  }
  function stop() {
    lifecycle++;
    pending?.finish('STOPPED'); clear();
    if (opening) { opening.reject(code('STOPPED')); opening = null; }
    const owned = socket; socket = null;
    if (!owned) return closing ?? Promise.resolve();
    closing = close(owned).finally(() => { closing = null; });
    return closing;
  }
  return Object.freeze({ start: async () => { await start(); legacyRequested = true; }, discover, snapshot, takeCandidate, takeIncoming, stop,
    generateCode: codes.generate, cancelCode: codes.cancel, codeStatus: codes.status, takeCodeIncoming,
    connectCode(options) {
      if (pending || multicastSend) throw code('PENDING');
      return codes.connect(options);
    } });
}
