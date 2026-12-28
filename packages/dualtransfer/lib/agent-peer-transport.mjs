import tls from 'node:tls';
import path from 'node:path';
import { isIPv4 } from 'node:net';
import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { failure } from './private-fs.mjs';
import { assertRuntimeCapability, beginRuntimeBarrierAsync, failRuntimeBarrierAsync, createFailureLatch, brandAgentFailure } from './agent-failure.mjs';
import { validateAgentMessageScope } from './agent-message-store.mjs';
import { createAgentPeerIdentity, MAX_PAIRED_DEVICES, validateAgentPeerEndpoint, verifyAgentPeerSignature } from './agent-peer-identity.mjs';

const CIPHER = 'ECDHE-PSK-CHACHA20-POLY1305';
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$(?![\s\S])/;
const HEX = /^[a-f0-9]{64}$(?![\s\S])/;
const LAN_APPROVAL_MS = 120000;
const CHECK_NONCE = /^[A-Za-z0-9_-]{16,128}$(?![\s\S])/;
const COMMUNICATION_ALPN = 'dtagent-communication-check/1';
export const SESSION_ALPN = 'dtagent-session-multiplex/1';
export const TARGET_DISPLAY_ALPN = 'dtagent-session-display/1';
const SESSION_REFUSAL_ALPN = 'dtagent-session-refusal/1';
const SESSION_REFUSAL_CODE = 'AGENT_SESSION_TARGET_UNAVAILABLE';
const SESSION_REFUSALS = new WeakSet(), SESSION_UNCONFIRMED = new WeakSet();
const SESSION_REFUSED = Symbol('session target refused before commit');
const SESSION_NO_ACK = Symbol('session delivery unconfirmed');
// Only a trusted handler can certify a destination-local, pre-commit refusal.
export function createAgentPeerSessionRefusal() {
  const error = Object.freeze(failure(SESSION_REFUSAL_CODE)); SESSION_REFUSALS.add(error); return error;
}
export function isAgentPeerSessionRefusal(error) { return SESSION_REFUSALS.has(error); }
export function createAgentPeerSessionUnconfirmed() {
  const error = Object.freeze(failure('AGENT_SESSION_DELIVERY_UNCONFIRMED')); SESSION_UNCONFIRMED.add(error); return error;
}
export function isAgentPeerSessionUnconfirmed(error) { return SESSION_UNCONFIRMED.has(error); }
const EXISTING_SCOPE_FAILURES = new WeakSet();
export function isAgentPeerExistingScopeUnavailable(error) { return EXISTING_SCOPE_FAILURES.has(error); }
function existingScopeAssert(value, code) {
  if (value) return;
  const error = failure(code); EXISTING_SCOPE_FAILURES.add(error); throw error;
}
const SESSION_KEYS = ['protocol', 'sourceDeviceId', 'sourceSessionId', 'sourceToken', 'targetDeviceId', 'targetSessionId', 'targetToken', 'messageId', 'text', 'createdAt'];
const SESSION_ROUTE_KEYS = ['sourceDeviceId', 'sourceSessionId', 'sourceToken', 'targetDeviceId', 'targetSessionId', 'targetToken', 'messageId'];
const SESSION_DELIVERIES = new Set(['accepted', 'queued', 'uncertain']);
const sessionId = value => typeof value === 'string' && value.length >= 1 && value.length <= 128 && !/[\u0000-\u001f\u007f]/.test(value);
function sessionRoutes(value) {
  assert(Array.isArray(value) && value.length <= 32, 'AGENT_SESSION_ROUTES_INVALID');
  const ids = new Set(), routes = [];
  for (let index = 0; index < value.length; index++) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    assert(descriptor && Object.hasOwn(descriptor, 'value'), 'AGENT_SESSION_ROUTES_INVALID');
    const route = descriptor.value;
    assert(exact(route, ['sessionId', 'token', 'label']), 'AGENT_SESSION_ROUTES_INVALID');
    const copy = Object.fromEntries(['sessionId', 'token', 'label'].map(key => [key, Object.getOwnPropertyDescriptor(route, key).value]));
    assert(sessionId(copy.sessionId) && typeof copy.token === 'string' && UUID.test(copy.token)
      && typeof copy.label === 'string' && copy.label.length <= 80 && !ids.has(copy.sessionId), 'AGENT_SESSION_ROUTES_INVALID');
    ids.add(copy.sessionId); routes.push(Object.freeze(copy));
  }
  return Object.freeze(routes);
}
const TARGET_SESSION_ID = /^session-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$(?![\s\S])/;
function targetDisplaySession(value, canonical = false) {
  if (value === null) return null;
  assert(exact(value, ['sessionId', 'label']), 'AGENT_TARGET_DISPLAY_INVALID');
  const id = Object.getOwnPropertyDescriptor(value, 'sessionId').value;
  const raw = Object.getOwnPropertyDescriptor(value, 'label').value;
  assert(typeof id === 'string' && TARGET_SESSION_ID.test(id) && typeof raw === 'string', 'AGENT_TARGET_DISPLAY_INVALID');
  let label = raw.replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 80);
  if (/[\uD800-\uDBFF]$/u.test(label)) label = label.slice(0, -1);
  assert(!canonical || label === raw, 'AGENT_TARGET_DISPLAY_INVALID');
  return Object.freeze({ sessionId: id, label });
}
function sessionEnvelope(value) {
  assert(exact(value, SESSION_KEYS), 'AGENT_SESSION_MESSAGE_INVALID');
  const copy = Object.fromEntries(SESSION_KEYS.map(key => [key, Object.getOwnPropertyDescriptor(value, key).value]));
  assert(copy.protocol === 'dualtransfer-session-message-v1' && sessionId(copy.sourceSessionId) && sessionId(copy.targetSessionId)
    && ['sourceDeviceId', 'sourceToken', 'targetDeviceId', 'targetToken', 'messageId'].every(key => typeof copy[key] === 'string' && UUID.test(copy[key]))
    && typeof copy.text === 'string' && copy.text.trim().length > 0 && Buffer.byteLength(copy.text, 'utf8') <= 8192
    && Number.isSafeInteger(copy.createdAt) && copy.createdAt > 0, 'AGENT_SESSION_MESSAGE_INVALID');
  return Object.freeze(copy);
}
const sessionRoute = envelope => Object.fromEntries(SESSION_ROUTE_KEYS.map(key => [key, envelope[key]]));
const sessionRouteMatches = (routes, id, token) => routes.some(route => route.sessionId === id && route.token === token);
// An opaque v4 UUID carries a 24-bit sequence and a 98-bit channel-private tag.
// The peer only echoes this ID. A matched late reply never acquires delivery authority.
function sessionRequestBytes(key, sequence, route) {
  const digest = createHmac('sha256', key)
    .update(JSON.stringify(['dtagent-session-request/1', sequence, ...SESSION_ROUTE_KEYS.map(field => route[field])])).digest();
  const value = Buffer.alloc(16);
  value.writeUIntBE(sequence, 0, 3);
  digest.copy(value, 3, 0, 13);
  value[6] = (value[6] & 0x0f) | 0x40;
  value[8] = (value[8] & 0x3f) | 0x80;
  return value;
}
function issueSessionRequest(channel, route) {
  assert(channel.sessionRequestSequence < MAX_SESSION_REQUEST_SEQUENCE, 'AGENT_PEER_BACKPRESSURE');
  const hex = sessionRequestBytes(channel.sessionRequestKey, ++channel.sessionRequestSequence, route).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
function issuedSessionRequest(channel, reply) {
  // The frame already validated UUID encoding, signature and original channel scope.
  if (!SESSION_ROUTE_KEYS.every(field => typeof reply[field] === 'string')) return false;
  const actual = Buffer.from(reply.requestId.replaceAll('-', ''), 'hex');
  const sequence = actual.readUIntBE(0, 3);
  return sequence > 0 && sequence <= channel.sessionRequestSequence
    && timingSafeEqual(actual, sessionRequestBytes(channel.sessionRequestKey, sequence, reply));
}
const MAX_FRAME = 64 * 1024;
const MAX_SESSION_DELIVERIES_PER_TARGET = 4;
const MAX_SESSION_DELIVERIES_PER_CHANNEL = 16;
const MAX_SESSION_REQUEST_SEQUENCE = 0xffffff;
const KEYS = ['id', 'channel', 'text', 'conversation', 'sender', 'created', 'replyTo'];
const assert = (yes, code) => { if (!yes) throw failure(code); };
const clone = value => JSON.parse(JSON.stringify(value));
function exact(value, keys) {
  try {
    if (!value || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) return false;
    const descriptors = Object.getOwnPropertyDescriptors(value);
    return Reflect.ownKeys(descriptors).length === keys.length && keys.every(key => Object.hasOwn(descriptors, key)
      && descriptors[key].enumerable && Object.hasOwn(descriptors[key], 'value'));
  } catch { return false; }
}
const same = (a, b) => a && b && Object.keys(a).length === Object.keys(b).length && Object.keys(a).every(key => a[key] === b[key]);
const mirror = scope => ({ pairingId: scope.pairingId, generation: scope.generation, localDeviceId: scope.peerDeviceId,
  peerDeviceId: scope.localDeviceId, localTargetToken: scope.peerTargetToken, peerTargetToken: scope.localTargetToken });
function wireMessage(value) {
  assert(exact(value, KEYS), 'AGENT_PEER_MESSAGE_INVALID');
  value = Object.fromEntries(KEYS.map(key => [key, Object.getOwnPropertyDescriptor(value, key).value]));
  assert(typeof value.id === 'string' && UUID.test(value.id) && (value.replyTo === null || (typeof value.replyTo === 'string' && UUID.test(value.replyTo)))
    && value.channel === 'agent' && typeof value.text === 'string' && value.text.trim().length > 0 && Buffer.byteLength(value.text) <= 16384
    && typeof value.conversation === 'string' && value.conversation.length <= 100 && typeof value.sender === 'string' && value.sender.length <= 80
    && Number.isSafeInteger(value.created) && value.created >= 0, 'AGENT_PEER_MESSAGE_INVALID');
  return Object.freeze(Object.fromEntries(KEYS.map(key => [key, value[key]])));
}
const codeOf = error => typeof error?.code === 'string' && /^(?:AGENT|PRIVATE|PRODUCT_OWNER)_[A-Z_]+$(?![\s\S])/.test(error.code) ? error.code : 'AGENT_PEER_IO';

/** Pure listener metadata seam; never opens a socket or consults the HTTP provider. */
export function readAgentPeerListener(server, live) {
  let listening = false, port = null;
  try {
    listening = live === true && server?.listening === true;
    if (listening) {
      const address = server.address();
      if (address && typeof address === 'object' && !Array.isArray(address)
        && Number.isInteger(address.port) && address.port >= 1 && address.port <= 65535) port = address.port;
    }
  } catch { /* An unavailable address is not a usable advertised port. */ }
  return Object.freeze({ listening, port });
}

/**
 * Only the no-X509 branch of the one allowed PSK suite. Arguments must come from
 * the owned TLS socket/pskCallback, never a peer frame. TLS Finished, not this
 * shape check, proves possession of the protected 32-byte key. No PKIX bypass
 * is granted to any real, malformed or nonempty certificate.
 */
export function validateAgentPskServerIdentity({ expectedIdentity, selectedIdentity, key, protocol, cipher, certificate } = {}) {
  try {
    const id = '[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}';
    const allowedIdentity = new RegExp(`^(?:(?:invite|lan|lan-code):${id}|pair:${id}:${id})$(?![\\s\\S])`);
    if (typeof expectedIdentity !== 'string' || !allowedIdentity.test(expectedIdentity) || selectedIdentity !== expectedIdentity
      || !Buffer.isBuffer(key) || key.length !== 32 || protocol !== 'TLSv1.2' || cipher !== CIPHER
      || !exact(certificate, []) || Object.getPrototypeOf(certificate) !== Object.prototype) return failure('AGENT_PSK_IDENTITY_INVALID');
    return undefined;
  } catch { return failure('AGENT_PSK_IDENTITY_INVALID'); }
}

/** Owner-selected endpoints and new owned identity only. No App/Core/listener is loaded at construction. */
export function createAgentPeerTransport({ directory, host = '127.0.0.1', port = 0, authorizeOwner = () => false,
  now = Date.now, handshakeTimeoutMs = 5000, drainTimeoutMs = 5000, reconnectMs = 1000, runtime,
  takeLanPairing = () => null, takeLanCode = () => null, authorizePairing = () => true } = {}) {
  assert(typeof directory === 'string' && path.isAbsolute(directory) && typeof host === 'string' && host.length > 0
    && Number.isInteger(port) && port >= 0 && port <= 65535 && typeof authorizeOwner === 'function' && typeof now === 'function'
    && typeof takeLanPairing === 'function' && typeof takeLanCode === 'function' && typeof authorizePairing === 'function', 'AGENT_PEER_OPTIONS_INVALID');
  for (const value of [handshakeTimeoutMs, drainTimeoutMs, reconnectMs]) assert(Number.isSafeInteger(value) && value >= 50 && value <= 30000, 'AGENT_PEER_OPTIONS_INVALID');
  assertRuntimeCapability(runtime);
  const identity = createAgentPeerIdentity({ directory: path.join(directory, 'identity'), now, runtime });
  const failures = createFailureLatch();
  let live = false, started = false, state = 'stopped', server = null, starting = null, stopping = null;
  let quiescing = false, quiesceBarrier, quiescePromise = null, networkClosing = null;
  let onMessage, onAck, peer = null, localReady = false, localToken = null, peerReady = false, peerToken = null;
  let authorityVersion = 0, lastErrorCode = null;
  let communication = null, lanPairingChannel = null;
  let localSessionRoutes = Object.freeze([]), primarySessions = new Set(), sessionRevision = 0;
  let sessionOnRoutes, sessionOnMessage;
  let localTargetDisplay = null, localDisplayToken = null, targetDisplayRevision = 0, peerTargetDisplay = null, targetDisplayErrorCode = null;
  // `peer` remains the original business pair. Session traffic is keyed by the
  // authenticated device on the same listener and original paired channels.
  const peers = new Map(), dialing = new Set(), reconnectTimers = new Map(), sessionReceived = new Map();
  const sockets = new Set(), channels = new Set(), jobs = new Set(), connectionJobs = new Set(), displayJobs = new Set(), timers = new Set(), subscribers = new Set();
  const serverAuth = new WeakMap(), pairChannels = new Map(), existingScopes = new WeakMap();
  // A candidate checks the saved local token against the authenticated peer;
  // it does not publish readiness, change a token, or admit business traffic.
  function existingBindingFacts(expected, targetOnly = false) {
    active();
    assert(typeof runtime.assertHealthy === 'function', 'AGENT_OWNERSHIP_CAPABILITY_REQUIRED');
    const healthy = runtime.assertHealthy();
    assert(healthy === undefined || healthy === true, 'AGENT_OWNERSHIP_CAPABILITY_REQUIRED');
    const trust = identity.trust(), channel = peer;
    existingScopeAssert(channel && channel.authenticated && !channel.candidate && !channel.socket.destroyed
      && channel.mode === 'pair' && trust && channel.peerDeviceId === trust.peerDeviceId
      && channel.pairingId === trust.pairingId && channel.generation === trust.generation,
    'AGENT_EXISTING_BINDING_CANDIDATE_UNAVAILABLE');
    existingScopeAssert(targetOnly || (peerReady && typeof peerToken === 'string' && HEX.test(peerToken)),
      'AGENT_EXISTING_BINDING_CANDIDATE_UNAVAILABLE');
    const localDeviceId = identity.publicIdentity().deviceId;
    existingScopeAssert(trust.pairingId === expected.pairingId && trust.generation === expected.generation
      && localDeviceId === expected.localDeviceId && trust.peerDeviceId === expected.peerDeviceId
      && (localToken === null || localToken === expected.localTargetToken)
      && (!localReady || localToken === expected.localTargetToken), 'AGENT_EXISTING_BINDING_SCOPE_CHANGED');
    if (!peerReady) {
      existingScopeAssert(targetOnly && peerToken === null, 'AGENT_EXISTING_BINDING_CANDIDATE_UNAVAILABLE');
      return { channel, binding: channel.binding, expected, targetOnly, scope: null };
    }
    existingScopeAssert(typeof peerToken === 'string' && HEX.test(peerToken),
      'AGENT_EXISTING_BINDING_CANDIDATE_UNAVAILABLE');
    const scope = validateAgentMessageScope({ pairingId: trust.pairingId, generation: trust.generation,
      localDeviceId, peerDeviceId: trust.peerDeviceId,
      localTargetToken: expected.localTargetToken, peerTargetToken: peerToken });
    existingScopeAssert(same(scope, expected) && (!localReady || same(currentScope(), scope)),
      'AGENT_EXISTING_BINDING_SCOPE_CHANGED');
    return { channel, binding: channel.binding, expected, targetOnly, scope };
  }
  function observeExistingBindingScope(value, authorization, targetOnly = false) {
    assert(typeof targetOnly === 'boolean', 'AGENT_EXISTING_BINDING_WITNESS_INVALID');
    const expected = Object.freeze(validateAgentMessageScope(value)); owner(authorization);
    const observed = existingBindingFacts(expected, targetOnly), witness = Object.freeze({});
    existingScopes.set(witness, Object.freeze(observed)); return witness;
  }
  function assertExistingBindingScope(witness, authorization) {
    owner(authorization);
    const expected = witness && typeof witness === 'object' ? existingScopes.get(witness) : null;
    assert(expected, 'AGENT_EXISTING_BINDING_WITNESS_INVALID');
    const actual = existingBindingFacts(expected.expected, expected.targetOnly);
    existingScopeAssert(actual.channel === expected.channel && actual.binding === expected.binding,
      'AGENT_EXISTING_BINDING_SCOPE_CHANGED');
    return actual.scope;
  }
  function currentScope() {
    if (!live || stopping || quiescing || !peer || peer.socket.destroyed || !localReady || !peerReady) return null;
    const trust = identity.trust(); if (!trust || !HEX.test(localToken ?? '') || !HEX.test(peerToken ?? '')) return null;
    return validateAgentMessageScope({ pairingId: trust.pairingId, generation: trust.generation,
      localDeviceId: identity.publicIdentity().deviceId, peerDeviceId: trust.peerDeviceId, localTargetToken: localToken, peerTargetToken: peerToken });
  }
  function channelTrust(channel) {
    const trust = identity.trust(channel.peerDeviceId);
    assert(trust && channel.pairingId === trust.pairingId && channel.generation === trust.generation,
      'AGENT_PEER_AUTHENTICATION_FAILED');
    return trust;
  }
  function trustByPairingId(id) {
    const device = identity.snapshot().devices.find(item => item.pairingId === id);
    return device ? identity.trust(device.deviceId) : null;
  }
  function snapshot() {
    const info = identity.snapshot();
    let ready = false; try { ready = currentScope() !== null; } catch { lastErrorCode = identity.snapshot().errorCode ?? 'AGENT_PEER_IDENTITY_UNAVAILABLE'; }
    const connectedTo = (channel, item) => Boolean(live && !stopping && channel?.authenticated && !channel.candidate
      && !channel.socket.destroyed && channel.mode === 'pair' && channel.peerDeviceId === item.deviceId
      && channel.pairingId === item.pairingId && channel.generation === item.generation);
    const connected = info.paired && connectedTo(peer, { ...info, deviceId: info.peerDeviceId });
    const devices = Object.freeze(info.devices.map(item => {
      const channel = peers.get(item.deviceId), connected = !quiescing && connectedTo(channel, item);
      return Object.freeze({ ...item, connected, sessionMultiplex: Boolean(connected && channel.sessionMultiplex) });
    }));
    const request = lanPairingChannel;
    const nearby = live && !quiescing && !stopping && request && !request.localCommitted && !request.socket.destroyed
      && request.pending.expiresAt > now() ? request.pending : null;
    const pendingFingerprint = nearby ? createHash('sha256').update(Buffer.from(nearby.peerPublicKey, 'base64')).digest('hex') : info.pendingFingerprint;
    return Object.freeze({ state: ready ? 'ready' : state, ...readAgentPeerListener(server, live), paired: info.paired, connected,
      localReady, peerReady, ready, deviceId: info.deviceId, peerDeviceId: info.paired ? info.peerDeviceId : nearby?.peerDeviceId ?? info.peerDeviceId,
      pairingId: info.pairingId, generation: info.generation, devices, pendingPairingId: nearby?.pairingId ?? info.pendingPairingId,
      pendingExpiresAt: nearby?.expiresAt ?? info.pendingExpiresAt, pendingFingerprint,
      peerFingerprint: info.paired ? info.peerFingerprint : pendingFingerprint,
      ...(nearby ? { nearbyPairing: Object.freeze({ pairingId: nearby.pairingId, code: request.lanCode,
        role: request.role, localApproved: nearby.localApproved }) } : {}),
      pairingAvailable: Boolean(live && !stopping && !quiescing && !request && !info.pendingPairingId && devices.length < MAX_PAIRED_DEVICES),
      invitationPending: info.invitationPending, authorityVersion, lastErrorCode,
      sessionMultiplex: Boolean(connected && !quiescing && peer.sessionMultiplex), remoteSessionCount: peer?.remoteSessionRoutes.length ?? 0,
      targetDisplaySupported: Boolean(connected && !quiescing && peer.targetDisplay),
      peerTargetDisplay: connected && !quiescing && peerReady ? peerTargetDisplay : null, targetDisplayErrorCode });
  }
  function notify() {
    authorityVersion++;
    const value = snapshot();
    for (const listener of [...subscribers]) { try { listener(value); } catch { lastErrorCode = 'AGENT_PEER_OBSERVER_FAILED'; } }
  }
  // Display changes are observable, but never invalidate business ACK authority.
  function displayNotice() {
    const value = snapshot();
    for (const listener of [...subscribers]) { try { listener(value); } catch { lastErrorCode = 'AGENT_PEER_OBSERVER_FAILED'; } }
  }
  function clearTargetDisplay() { peerTargetDisplay = null; targetDisplayErrorCode = null; }
  function error(error) { lastErrorCode = codeOf(error); notify(); return failure(lastErrorCode); }
  function active() { assert(live && !stopping && !quiescing, 'AGENT_PEER_STOPPED'); }
  function pairingAuthorized() {
    if (!live || stopping || quiescing) return false;
    try { return authorizePairing() === true && live && !stopping && !quiescing; } catch { return false; }
  }
  function validLanCredential(credential, id) {
    return typeof id === 'string' && UUID.test(id) && credential?.id === id
      && typeof credential.peerDeviceId === 'string' && UUID.test(credential.peerDeviceId)
      && credential.peerDeviceId !== identity.publicIdentity().deviceId
      && Buffer.isBuffer(credential.key) && credential.key.length === 32
      && Number.isSafeInteger(credential.expiresAt) && credential.expiresAt > now();
  }
  function owner(authorization, purpose = 'operation') {
    const current = () => { if (purpose === 'retire-readiness') assert(live && !stopping, 'AGENT_PEER_STOPPED'); else active(); };
    current(); let accepted = false; try { accepted = authorizeOwner(authorization, purpose); } catch {}
    current(); assert(accepted === true, 'AGENT_PEER_OWNER_REQUIRED');
  }
  function later(fn, ms) {
    const timer = setTimeout(() => { timers.delete(timer); fn(); }, ms); timers.add(timer); return timer;
  }
  function cancel(timer) { if (timer) { clearTimeout(timer); timers.delete(timer); } }
  function tracked(promise, bucket = jobs) { bucket.add(promise); promise.then(() => bucket.delete(promise), () => bucket.delete(promise)); return promise; }
  function watch(socket) { sockets.add(socket); socket.on('error', () => {}); socket.once('close', () => sockets.delete(socket)); if (quiescing) socket.destroy(); }
  function write(channel, value, beforeWrite) {
    assert(live && !channel.socket.destroyed, 'AGENT_PEER_DISCONNECTED');
    const buffer = Buffer.from(JSON.stringify(value) + '\n'); assert(buffer.length <= MAX_FRAME, 'AGENT_PEER_FRAME_LIMIT');
    return tracked(new Promise((resolve, reject) => {
      const socket = channel.socket; let done = false, timer;
      const finish = cause => {
        if (done) return; done = true;
        socket.removeListener('close', closed); socket.removeListener('error', failed); cancel(timer);
        if (cause) reject(cause); else resolve();
      };
      const closed = () => finish(failure('AGENT_PEER_DISCONNECTED')), failed = () => finish(failure('AGENT_PEER_WRITE_FAILED'));
      socket.once('close', closed); socket.once('error', failed);
      // This write's deadline survives quiesce's reconnect/handshake timer cancellation.
      timer = setTimeout(() => { socket.destroy(); finish(failure('AGENT_PEER_DRAIN_TIMEOUT')); }, drainTimeoutMs);
      try { beforeWrite?.(); } catch (cause) { finish(cause || failure('AGENT_PEER_WRITE_FAILED')); return; }
      try { socket.write(buffer, cause => finish(cause ? failure('AGENT_PEER_WRITE_FAILED') : null)); }
      catch { failed(); }
    }));
  }
  // Optional display publication has its own deadline: it never destroys a healthy business channel.
  function writeTargetDisplay(channel, value) {
    assert(live && !channel.socket.destroyed, 'AGENT_PEER_DISCONNECTED');
    const buffer = Buffer.from(JSON.stringify(value) + '\n'); assert(buffer.length <= MAX_FRAME, 'AGENT_PEER_FRAME_LIMIT');
    return tracked(new Promise((resolve, reject) => {
      const socket = channel.socket; let done = false, timer;
      const finish = code => {
        if (done) return; done = true;
        socket.removeListener('close', closed); socket.removeListener('error', failed); clearTimeout(timer);
        if (code) reject(failure(code)); else resolve();
      };
      const closed = () => finish('AGENT_PEER_DISCONNECTED'), failed = () => finish('AGENT_TARGET_DISPLAY_WRITE_FAILED');
      socket.once('close', closed); socket.once('error', failed);
      timer = setTimeout(() => finish('AGENT_TARGET_DISPLAY_WRITE_TIMEOUT'), drainTimeoutMs);
      try { socket.write(buffer, cause => finish(cause ? 'AGENT_TARGET_DISPLAY_WRITE_FAILED' : null)); }
      catch { failed(); }
    }), displayJobs);
  }
  function signed(channel, type, data, beforeWrite) { return write(channel, { type, data, signature: identity.sign({ type, data }) }, beforeWrite); }
  function sessionDirectoryNotice(channel, forgotten = false) {
    if (!sessionOnRoutes) return;
    const failed = () => { if (peer === channel) lastErrorCode = 'AGENT_SESSION_OBSERVER_FAILED'; };
    try {
      const result = sessionOnRoutes({ deviceId: channel.peerDeviceId,
        routes: clone(channel.remoteSessionRoutes), epoch: channel.remoteSessionEpoch, ...(forgotten ? { forgotten: true } : {}) });
      if (result && typeof result.then === 'function') tracked(Promise.resolve(result).catch(failed));
    } catch { failed(); }
  }
  function retireSessionChannel(channel, reason) {
    for (const pending of [...channel.sessionPending.values()]) pending.finish(reason);
    if (peers.get(channel.peerDeviceId) === channel && channel.remoteSessionEpoch) {
      channel.remoteSessionRoutes = Object.freeze([]); channel.remoteSessionEpoch = null; sessionDirectoryNotice(channel);
    }
  }
  const deliveryChannelCurrent = channel => live && !stopping && !quiescing
    && peers.get(channel.peerDeviceId) === channel && !channel.socket.destroyed;
  function sessionContext(channel) {
    assert(deliveryChannelCurrent(channel) && channel.mode === 'pair' && channel.authenticated && !channel.candidate,
      'AGENT_PEER_DISCONNECTED');
    assert(channel.sessionMultiplex === true, 'AGENT_SESSION_MULTIPLEX_UNSUPPORTED');
    return channelTrust(channel);
  }
  function sessionData(channel, trust) {
    return { pairingId: trust.pairingId, generation: trust.generation, deviceId: identity.publicIdentity().deviceId, channelBinding: channel.binding };
  }
  function sessionRouteCurrent(channel, envelope) {
    return Boolean(channel.remoteSessionEpoch && envelope.sourceDeviceId === identity.publicIdentity().deviceId
      && envelope.targetDeviceId === channel.peerDeviceId
      && (peer === channel || !primarySessions.has(envelope.sourceSessionId))
      && sessionRouteMatches(localSessionRoutes, envelope.sourceSessionId, envelope.sourceToken)
      && sessionRouteMatches(channel.remoteSessionRoutes, envelope.targetSessionId, envelope.targetToken));
  }
  function retireStaleSessions(channel) {
    for (const pending of [...channel.sessionPending.values()]) if (!sessionRouteCurrent(channel, pending.envelope)) pending.finish('AGENT_SESSION_ROUTE_STALE');
  }
  const sessionSourceCurrent = (channel, envelope, trust) => Boolean(channel.remoteSessionEpoch
    && envelope.sourceDeviceId === trust.peerDeviceId && envelope.targetDeviceId === identity.publicIdentity().deviceId
    && sessionRouteMatches(channel.remoteSessionRoutes, envelope.sourceSessionId, envelope.sourceToken));
  const localSessionCurrent = (channel, envelope) => (peer === channel || !primarySessions.has(envelope.targetSessionId))
    && sessionRouteMatches(localSessionRoutes, envelope.targetSessionId, envelope.targetToken);
  const advertisedRouteKey = (id, token) => JSON.stringify([id, token]);
  async function advertiseSessions(channel) {
    if (!channel?.sessionMultiplex) return;
    const trust = sessionContext(channel), routes = peer === channel || !primarySessions.size ? localSessionRoutes
      : localSessionRoutes.filter(item => !primarySessions.has(item.sessionId));
    assert(Number.isSafeInteger(sessionRevision + 1), 'AGENT_SESSION_ROUTES_INVALID');
    await signed(channel, 'session.routes', { ...sessionData(channel, trust), revision: ++sessionRevision, routes }, () => {
      // The peer may send to a recently withdrawn destination before it sees the next directory.
      // Never treat an unknown token (or invalid source) as an ordinary destination refusal.
      for (const route of routes) {
        const key = advertisedRouteKey(route.sessionId, route.token);
        channel.sessionAdvertised.delete(key);
        channel.sessionAdvertised.add(key);
        if (channel.sessionAdvertised.size > 256) channel.sessionAdvertised.delete(channel.sessionAdvertised.values().next().value);
      }
    });
  }
  function receiveSessionMessage(channel, { requestId, envelope: value }, trust) {
    const envelope = sessionEnvelope(value);
    assert(sessionSourceCurrent(channel, envelope, trust), 'AGENT_SESSION_ROUTE_STALE');
    const key = JSON.stringify([trust.pairingId, trust.generation, ...SESSION_ROUTE_KEYS.map(field => envelope[field])]);
    const received = sessionReceived.get(trust.peerDeviceId)?.get(key), pending = channel.sessionInFlight.get(key);
    assert(localSessionCurrent(channel, envelope) || received
      || channel.sessionAdvertised.has(advertisedRouteKey(envelope.targetSessionId, envelope.targetToken)), 'AGENT_SESSION_ROUTE_STALE');
    assert((!received || same(received.envelope, envelope)) && (!pending || same(pending.envelope, envelope)),
      'AGENT_SESSION_MESSAGE_CONFLICT');
    assert(typeof sessionOnMessage === 'function', 'AGENT_SESSION_NOT_READY');

    // Validation belongs to the frame chain; business work has a separate bounded
    // FIFO per destination, including work still waiting to send its reply.
    // Capacity exhaustion makes no delivery claim and must not occupy a frame slot.
    const target = envelope.targetSessionId;
    let lane = channel.sessionDeliveries.get(target);
    if ((lane?.depth ?? 0) >= MAX_SESSION_DELIVERIES_PER_TARGET
      || channel.sessionDeliveryCount >= MAX_SESSION_DELIVERIES_PER_CHANNEL) return;
    if (!lane) { lane = { depth: 0, tail: Promise.resolve() }; channel.sessionDeliveries.set(target, lane); }
    const activeEnvelope = pending ?? { envelope, count: 0 };
    channel.sessionInFlight.set(key, activeEnvelope);
    activeEnvelope.count++; lane.depth++; channel.sessionDeliveryCount++;
    lane.tail = tracked(lane.tail
      .then(() => deliverSessionMessage(channel, requestId, envelope, key, trust))
      .catch(cause => { if (deliveryChannelCurrent(channel)) frameFailure(channel, cause); })
      .finally(() => {
        channel.sessionDeliveryCount--;
        if (--activeEnvelope.count === 0) channel.sessionInFlight.delete(key);
        if (--lane.depth === 0) channel.sessionDeliveries.delete(target);
      }));
  }
  async function deliverSessionMessage(channel, requestId, envelope, key, trust) {
    // A channel/route may retire while this valid message is queued. No new
    // business admission or confirmation is allowed after the source retires.
    if (!deliveryChannelCurrent(channel) || !sessionSourceCurrent(channel, envelope, trust)) return;
    sessionContext(channel);
    let receivedForDevice = sessionReceived.get(trust.peerDeviceId);
    if (!receivedForDevice) { receivedForDevice = new Map(); sessionReceived.set(trust.peerDeviceId, receivedForDevice); }
    let received = receivedForDevice.get(key);
    assert(!received || same(received.envelope, envelope), 'AGENT_SESSION_MESSAGE_CONFLICT');
    if (!received) {
      if (receivedForDevice.size >= 256) {
        let evicted = false;
        for (const [oldKey, entry] of receivedForDevice) if (entry.done) { receivedForDevice.delete(oldKey); evicted = true; break; }
        assert(evicted, 'AGENT_PEER_BACKPRESSURE');
      }
      received = { envelope, done: false, result: null };
      receivedForDevice.set(key, received);
      const handler = sessionOnMessage, epoch = channel.remoteSessionEpoch;
      received.result = Promise.resolve().then(async () => {
        if (!deliveryChannelCurrent(channel) || epoch !== channel.remoteSessionEpoch || !sessionSourceCurrent(channel, envelope, trust)) return SESSION_NO_ACK;
        // A directory withdrawal can race the send. It cannot prove that this message
        // never committed (an older result may have aged out); only the handler can.
        if (!localSessionCurrent(channel, envelope)) return SESSION_NO_ACK;
        let result;
        try { result = await handler(clone(envelope), { deviceId: trust.peerDeviceId, epoch }); }
        catch (cause) {
          if (isAgentPeerSessionRefusal(cause)) return SESSION_REFUSED;
          if (isAgentPeerSessionUnconfirmed(cause)) return SESSION_NO_ACK;
          throw cause;
        }
        assert(result?.committed === true && SESSION_DELIVERIES.has(result.delivery), 'AGENT_SESSION_NOT_COMMITTED');
        return Object.freeze({ committed: true, delivery: result.delivery });
      }).finally(() => { received.done = true; });
    }
    const result = await received.result;
    if (result === SESSION_NO_ACK || !deliveryChannelCurrent(channel) || !sessionSourceCurrent(channel, envelope, trust)) return;
    sessionContext(channel);
    const data = { ...sessionData(channel, trust), requestId, ...sessionRoute(envelope) };
    if (result === SESSION_REFUSED) {
      if (channel.sessionRefusal) await signed(channel, 'session.refusal', { ...data, code: SESSION_REFUSAL_CODE });
      return;
    }
    // A durable commit does not grant ACK authority to a withdrawn destination.
    if (localSessionCurrent(channel, envelope)) await signed(channel, 'session.ack', { ...data, ...result });
  }
  async function advertiseTargetDisplay(channel, force = false) {
    if (!live || stopping || quiescing || peer !== channel || !channel?.targetDisplay || !channel.authenticated
      || channel.candidate || channel.socket.destroyed) return;
    let publication;
    try {
      const trust = sessionContext(channel), targetToken = localReady ? localToken : null;
      const session = targetToken !== null && targetToken === localDisplayToken ? localTargetDisplay : null;
      const key = JSON.stringify([targetToken, session]);
      if (!force && channel.targetDisplayPublication?.key === key) return;
      assert(Number.isSafeInteger(targetDisplayRevision + 1), 'AGENT_TARGET_DISPLAY_INVALID');
      publication = { key, revision: ++targetDisplayRevision };
      channel.targetDisplayPublication = publication;
      const data = { ...sessionData(channel, trust), revision: publication.revision, targetToken, session };
      await writeTargetDisplay(channel, { type: 'target.display', data, signature: identity.sign({ type: 'target.display', data }) });
      if (peer === channel && channel.targetDisplayPublication === publication && targetDisplayErrorCode !== null) {
        targetDisplayErrorCode = null; displayNotice();
      }
    } catch (cause) {
      if (peer !== channel || stopping || quiescing || channel.socket.destroyed) return;
      if (publication && channel.targetDisplayPublication !== publication) return;
      channel.targetDisplayPublication = null;
      targetDisplayErrorCode = codeOf(cause); displayNotice();
    }
  }
  function clearPeer(channel) {
    retireSessionChannel(channel, 'AGENT_PEER_DISCONNECTED');
    if (communication?.channel === channel) communication.finish('AGENT_PEER_DISCONNECTED');
    const device = channel.peerDeviceId;
    if (peers.get(device) === channel) {
      peers.delete(device);
      if (peer === channel) {
        peer = null; peerReady = false; peerToken = null; clearTargetDisplay();
        if (live && !quiescing && !stopping) { state = identity.snapshot().paired ? 'paired' : 'listening'; notify(); }
      } else if (live && !quiescing && !stopping) displayNotice();
    }
    if (channel.mode === 'pair' && !channel.candidate) scheduleReconnect(device);
  }
  function closeChannel(channel, reason = 'AGENT_PEER_DISCONNECTED') {
    retireSessionChannel(channel, reason);
    if (communication?.channel === channel) communication.finish(reason);
    cancel(channel.deadline); channel.socket.destroy();
  }
  function expiry(channel, expiresAt) {
    cancel(channel.deadline);
    channel.deadline = later(() => {
      if (!pairingAuthorized()) return;
      if (!identity.snapshot().paired) { lastErrorCode = 'AGENT_PAIRING_EXPIRED'; notify(); }
      closeChannel(channel);
    }, Math.max(1, expiresAt - now()));
  }
  async function readyFrame(channel, proofOnly = false) {
    const trust = channelTrust(channel);
    const ready = !proofOnly && peer === channel && localReady;
    await signed(channel, 'ready', { pairingId: trust.pairingId, generation: trust.generation,
      deviceId: identity.publicIdentity().deviceId, ready, targetToken: ready ? localToken : null, channelBinding: channel.binding });
  }
  async function activate(channel) {
    active(); const trust = channelTrust(channel), device = trust.peerDeviceId;
    assert(channel.authenticated && !channel.candidate, 'AGENT_PEER_AUTHENTICATION_FAILED');
    const previous = peers.get(device);
    if (previous === channel) return true;
    if (previous) {
      // Both endpoints prefer the same physical connection after a repair.
      const preferredRole = identity.publicIdentity().deviceId < device ? 'joiner' : 'inviter';
      if (!previous.socket.destroyed && (channel.role !== preferredRole || previous.role === preferredRole)) { closeChannel(channel); return false; }
      closeChannel(previous);
    }
    peers.set(device, channel);
    cancel(reconnectTimers.get(device)); reconnectTimers.delete(device);
    if (identity.snapshot().pairingId === trust.pairingId) {
      peer = channel; peerReady = false; peerToken = null; clearTargetDisplay(); state = 'paired'; notify();
    } else displayNotice();
    await readyFrame(channel);
    if (deliveryChannelCurrent(channel)) {
      await advertiseSessions(channel); tracked(advertiseTargetDisplay(channel), displayJobs);
    }
    return true;
  }
  function publishPairing(channel, pending) {
    if (channel.lan) {
      assert(!lanPairingChannel && identity.canPair(pending), 'AGENT_PAIR_ALREADY_PRESENT');
      // Both dialogs show the same value only on the same TLS connection. UDP
      // discovery by itself does not authenticate either device.
      channel.lanCode = channel.socket.exportKeyingMaterial(16, 'EXPORTER-DualTransfer-Nearby-Approval-v1').toString('hex');
      lanPairingChannel = channel;
    } else {
      assert(!lanPairingChannel, 'AGENT_PAIR_ALREADY_PRESENT');
      identity.beginPairing(pending);
    }
    channel.pending = pending; channel.peerPublicKey = pending.peerPublicKey; channel.peerDeviceId = pending.peerDeviceId;
    pairChannels.set(pending.pairingId, channel); expiry(channel, pending.expiresAt);
    if (!identity.snapshot().paired) state = 'approval-required';
    displayNotice();
  }
  async function maybeCommit(channel) {
    if (!pairingAuthorized()) return;
    assert(!channel.socket.destroyed && channels.has(channel), 'AGENT_PEER_DISCONNECTED');
    const issued = channel.pending;
    assert(issued && pairChannels.get(issued.pairingId) === channel && (!channel.lan || lanPairingChannel === channel), 'AGENT_PAIRING_INVALID');
    const pending = channel.lan ? issued : identity.pending();
    if (!channel.localCommitted && pending?.localApproved && pending.remoteApproved) {
      assert(pending.pairingId === issued.pairingId && pending.generation === issued.generation
        && pending.peerDeviceId === issued.peerDeviceId && pending.expiresAt > now(), 'AGENT_PAIRING_INVALID');
      const wasPaired = identity.snapshot().paired;
      // Incoming approval has no browser RPC. Check the retained Controller
      // synchronously at the trust write, even after the local approval send.
      if (!pairingAuthorized()) return;
      identity.commitPairing(pending.pairingId, channel.lan ? pending : undefined);
      channel.localCommitted = true;
      if (wasPaired) displayNotice(); else { state = 'paired'; notify(); }
      if (!pairingAuthorized()) return;
      await signed(channel, 'pair.committed', { pairingId: pending.pairingId, generation: pending.generation, deviceId: identity.publicIdentity().deviceId });
    }
    if (channel.localCommitted && channel.peerCommitted && pairingAuthorized()) {
      cancel(channel.deadline); closeChannel(channel);
      if (channel.role === 'joiner') scheduleReconnect(channel.peerDeviceId, 0);
    }
  }
  async function frame(channel, value) {
    // Local authority withdrawal is not permission to close a socket or write
    // a diagnostic before the existing Native retirement barrier owns it.
    if (channel.mode === 'invite' && !pairingAuthorized()) return;
    active(); assert(!channel.socket.destroyed && channels.has(channel), 'AGENT_PEER_DISCONNECTED');
    assert(value && typeof value.type === 'string', 'AGENT_PEER_FRAME_INVALID');
    if (channel.mode === 'invite') {
      assert(exact(value, ['type', 'data', 'signature']), 'AGENT_PEER_FRAME_INVALID');
      const data = value.data, lan = channel.lan;
      if (value.type === 'pair.hello') {
        assert(channel.role === 'inviter' && !channel.pending && exact(data, ['invitationId', 'deviceId', 'publicKey', 'nonce'])
          && data.invitationId === channel.invitationId && UUID.test(data.deviceId) && HEX.test(data.nonce)
          && (!lan || (lan.peerDeviceId === data.deviceId && lan.expiresAt > now()))
          && data.deviceId !== identity.publicIdentity().deviceId && verifyAgentPeerSignature(data.publicKey, { type: value.type, data }, value.signature), 'AGENT_PEER_AUTHENTICATION_FAILED');
        assert(!lanPairingChannel && identity.canPair({ peerDeviceId: data.deviceId, peerPublicKey: data.publicKey }), 'AGENT_PAIR_ALREADY_PRESENT');
        if (lan?.accept) assert(lan.accept() === true, 'AGENT_OWNER_ACTION_RETIRED');
        const expiresAt = lan ? now() + LAN_APPROVAL_MS : identity.consumeInvitation(data.invitationId), local = identity.publicIdentity();
        const pending = { pairingId: randomUUID(), generation: randomUUID(), peerDeviceId: data.deviceId, peerPublicKey: data.publicKey,
          pairKey: randomBytes(32).toString('hex'), endpoint: null, expiresAt, localApproved: false, remoteApproved: false };
        publishPairing(channel, pending);
        if (!pairingAuthorized()) return;
        await signed(channel, 'pair.offer', { invitationId: data.invitationId, pairingId: pending.pairingId, generation: pending.generation,
          ...local, peerDeviceId: data.deviceId, peerNonce: data.nonce, pairKey: pending.pairKey,
          ...(lan ? { approvalTtlMs: LAN_APPROVAL_MS } : { expiresAt }) });
      } else if (value.type === 'pair.offer') {
        const invitation = channel.invitation, local = identity.publicIdentity();
        assert(channel.role === 'joiner' && !channel.pending && exact(data, ['invitationId', 'pairingId', 'generation', 'deviceId', 'publicKey', 'peerDeviceId', 'peerNonce', 'pairKey', lan ? 'approvalTtlMs' : 'expiresAt'])
          && (lan ? data.invitationId === lan.id && data.deviceId === lan.peerDeviceId && lan.expiresAt > now() && data.approvalTtlMs === LAN_APPROVAL_MS
            : data.invitationId === invitation.invitationId && data.deviceId === invitation.deviceId && data.publicKey === invitation.publicKey
              && data.expiresAt === invitation.expiresAt && data.expiresAt > now())
          && data.peerDeviceId === local.deviceId && data.peerNonce === channel.nonce
          && [data.pairingId, data.generation, data.deviceId].every(id => typeof id === 'string' && UUID.test(id) && id[14] === '4' && '89ab'.includes(id[19]))
          && typeof data.pairKey === 'string' && HEX.test(data.pairKey) && verifyAgentPeerSignature(data.publicKey, { type: value.type, data }, value.signature), 'AGENT_PEER_AUTHENTICATION_FAILED');
        const pending = { pairingId: data.pairingId, generation: data.generation, peerDeviceId: data.deviceId, peerPublicKey: data.publicKey,
          pairKey: data.pairKey, endpoint: channel.endpoint, expiresAt: lan ? now() + data.approvalTtlMs : data.expiresAt,
          localApproved: false, remoteApproved: false };
        publishPairing(channel, pending);
        channel.resolveJoin?.(snapshot()); channel.resolveJoin = null;
      } else if (value.type === 'pair.approve' || value.type === 'pair.committed') {
        const pending = channel.pending;
        assert(pending && exact(data, ['pairingId', 'generation', 'deviceId']) && data.pairingId === pending.pairingId
          && data.generation === pending.generation && data.deviceId === pending.peerDeviceId && pending.expiresAt > now()
          && verifyAgentPeerSignature(pending.peerPublicKey, { type: value.type, data }, value.signature), 'AGENT_PEER_AUTHENTICATION_FAILED');
        if (value.type === 'pair.approve') {
          if (lan) {
            assert(lanPairingChannel === channel, 'AGENT_PAIRING_INVALID');
            pending.remoteApproved = true;
          } else {
            const current = identity.pending();
            if (current?.pairingId === pending.pairingId && !current.remoteApproved) identity.approveRemote(pending.pairingId);
            else assert((current?.pairingId === pending.pairingId && current.remoteApproved)
               || identity.trust(pending.peerDeviceId)?.pairingId === pending.pairingId, 'AGENT_PAIRING_INVALID');
          }
        } else channel.peerCommitted = true;
        await maybeCommit(channel);
      } else if (value.type === 'pair.reject') { closeChannel(channel); }
      else throw failure('AGENT_PAIRING_APPROVAL_REQUIRED');
      return;
    }
    const trust = channelTrust(channel);
    if (value.type === 'ready') {
      assert(exact(value, ['type', 'data', 'signature']), 'AGENT_PEER_READINESS_INVALID');
      const data = value.data;
      assert(exact(data, ['pairingId', 'generation', 'deviceId', 'ready', 'targetToken', 'channelBinding']) && data.pairingId === trust.pairingId
        && data.generation === trust.generation && data.deviceId === trust.peerDeviceId && typeof data.ready === 'boolean'
        && (data.ready ? typeof data.targetToken === 'string' && HEX.test(data.targetToken) : data.targetToken === null), 'AGENT_PEER_READINESS_INVALID');
      assert(data.channelBinding === channel.binding && verifyAgentPeerSignature(trust.peerPublicKey,
        { type: value.type, data }, value.signature), 'AGENT_PEER_AUTHENTICATION_FAILED');
      channel.authenticated = true; cancel(channel.deadline);
      if (channel.candidate) { channel.resolveProof(); return; }
      if (!await activate(channel) || !deliveryChannelCurrent(channel) || peer !== channel) return;
      if (peerReady !== data.ready || peerToken !== data.targetToken) {
        peerReady = data.ready; peerToken = data.targetToken; clearTargetDisplay(); notify();
        tracked(advertiseTargetDisplay(channel, true), displayJobs);
      }
      return;
    }
    // Neither a probe nor a TLS-only socket may deliver business frames.
    assert(!channel.candidate && channel.authenticated && deliveryChannelCurrent(channel), 'AGENT_PEER_AUTHENTICATION_FAILED');
    if (value.type === 'communication.check' || value.type === 'communication.echo') {
      assert(channel.communicationCheck === true, 'AGENT_COMMUNICATION_CHECK_UNSUPPORTED');
      assert(exact(value, ['type', 'data', 'signature']), 'AGENT_PEER_FRAME_INVALID');
      const data = value.data;
      assert(exact(data, ['pairingId', 'generation', 'deviceId', 'nonce', 'checkId', 'channelBinding'])
        && data.pairingId === trust.pairingId && data.generation === trust.generation && data.deviceId === trust.peerDeviceId
        && typeof data.nonce === 'string' && CHECK_NONCE.test(data.nonce) && typeof data.checkId === 'string' && HEX.test(data.checkId)
        && data.channelBinding === channel.binding && verifyAgentPeerSignature(trust.peerPublicKey,
          { type: value.type, data }, value.signature), 'AGENT_PEER_AUTHENTICATION_FAILED');
      // Control-only proof: it neither asserts target readiness nor enters the business pump.
      if (value.type === 'communication.check') {
        await signed(channel, 'communication.echo', { ...data, deviceId: identity.publicIdentity().deviceId });
      } else if (communication?.channel === channel && communication.nonce === data.nonce && communication.checkId === data.checkId) {
        communication.finish();
      } // Late/unsolicited authentic echoes carry no authority and are ignored.
      return;
    }
    if (value.type === 'target.display') {
      assert(channel.targetDisplay === true, 'AGENT_TARGET_DISPLAY_UNSUPPORTED');
      sessionContext(channel);
      assert(exact(value, ['type', 'data', 'signature']), 'AGENT_PEER_FRAME_INVALID');
      const data = value.data;
      assert(exact(data, ['pairingId', 'generation', 'deviceId', 'channelBinding', 'revision', 'targetToken', 'session'])
        && data.pairingId === trust.pairingId && data.generation === trust.generation && data.deviceId === trust.peerDeviceId
        && data.channelBinding === channel.binding && verifyAgentPeerSignature(trust.peerPublicKey,
          { type: value.type, data }, value.signature), 'AGENT_PEER_AUTHENTICATION_FAILED');
      assert(Number.isSafeInteger(data.revision) && data.revision > 0
        && (data.targetToken === null || (typeof data.targetToken === 'string' && HEX.test(data.targetToken)))
        && (data.targetToken !== null || data.session === null), 'AGENT_TARGET_DISPLAY_INVALID');
      const session = targetDisplaySession(data.session, true);
      if (data.revision <= channel.targetDisplayRemoteRevision) return;
      // Advance even for an authentic delayed old token: it can never restore a withdrawn view.
      channel.targetDisplayRemoteRevision = data.revision;
      if (peer !== channel || !peerReady || data.targetToken !== peerToken) return;
      if ((session === null && peerTargetDisplay === null) || same(session, peerTargetDisplay)) return;
      peerTargetDisplay = session; displayNotice(); return;
    }
    if (value.type === 'session.routes' || value.type === 'session.message' || value.type === 'session.ack' || value.type === 'session.refusal') {
      sessionContext(channel);
      const refused = value.type === 'session.refusal';
      assert(!refused || channel.sessionRefusal, 'AGENT_PEER_FRAME_INVALID');
      assert(exact(value, ['type', 'data', 'signature']), 'AGENT_PEER_FRAME_INVALID');
      const data = value.data;
      const fields = value.type === 'session.routes' ? ['revision', 'routes']
        : value.type === 'session.message' ? ['requestId', 'envelope']
          : ['requestId', ...SESSION_ROUTE_KEYS, ...(refused ? ['code'] : ['committed', 'delivery'])];
      assert(exact(data, ['pairingId', 'generation', 'deviceId', 'channelBinding', ...fields])
        && data.pairingId === trust.pairingId && data.generation === trust.generation && data.deviceId === trust.peerDeviceId
        && data.channelBinding === channel.binding && verifyAgentPeerSignature(trust.peerPublicKey,
          { type: value.type, data }, value.signature), 'AGENT_PEER_AUTHENTICATION_FAILED');
      if (value.type === 'session.routes') {
        const routes = sessionRoutes(data.routes);
        assert(Number.isSafeInteger(data.revision) && data.revision > 0, 'AGENT_SESSION_ROUTES_INVALID');
        // Authentic delayed directories cannot restore withdrawn routes.
        if (data.revision <= channel.sessionRemoteRevision) return;
        channel.sessionRemoteRevision = data.revision;
        channel.remoteSessionRoutes = routes; channel.remoteSessionEpoch = `${trust.pairingId}:${trust.generation}:${channel.binding}`;
        retireStaleSessions(channel); sessionDirectoryNotice(channel);
        if (peer === channel) notify(); else displayNotice();
        return;
      }
      assert(typeof data.requestId === 'string' && UUID.test(data.requestId), 'AGENT_SESSION_MESSAGE_INVALID');
      if (value.type === 'session.message') { receiveSessionMessage(channel, data, trust); return; }

      assert(refused ? data.code === SESSION_REFUSAL_CODE : data.committed === true && SESSION_DELIVERIES.has(data.delivery), 'AGENT_SESSION_ACK_INVALID');
      const pending = channel.sessionPending.get(data.requestId);
      if (!pending) {
        // Prove this exact route/ID was issued on this channel, however long ago.
        // A matching late/repeated reply is inert, never a substitute for a live waiter.
        assert(issuedSessionRequest(channel, data), 'AGENT_SESSION_ACK_INVALID');
        return;
      }
      const expected = pending.envelope;
      assert(SESSION_ROUTE_KEYS.every(key => data[key] === expected[key]), 'AGENT_SESSION_ACK_INVALID');
      assert(sessionRouteCurrent(channel, expected), 'AGENT_SESSION_ROUTE_STALE');
      pending.finish(null, refused ? SESSION_REFUSED : { committed: true, delivery: data.delivery, modelProcessed: false });
      return;
    }
    assert(peer === channel, 'AGENT_PEER_NOT_READY');
    const scope = currentScope(), version = authorityVersion;
    assert(scope, 'AGENT_PEER_NOT_READY');
    if (value.type === 'message') {
      assert(exact(value, ['type', 'message', 'scope']), 'AGENT_PEER_FRAME_INVALID');
      const remote = validateAgentMessageScope(value.scope), message = wireMessage(value.message);
      assert(same(mirror(remote), scope), 'AGENT_PEER_SCOPE_MISMATCH');
      const result = await onMessage({ message: clone(message), scope: clone(scope), authenticatedPeerDeviceId: trust.peerDeviceId, device: 'authenticated-peer' });
      if (result?.acknowledge === true && live && peer === channel && authorityVersion === version && same(currentScope(), scope)) {
        await write(channel, { type: 'ack', ids: [message.id], scope: remote });
      }
    } else if (value.type === 'ack') {
      assert(exact(value, ['type', 'ids', 'scope']) && Array.isArray(value.ids) && value.ids.length >= 1 && value.ids.length <= 8
        && new Set(value.ids).size === value.ids.length && value.ids.every(id => typeof id === 'string' && UUID.test(id)
          && (channel.sent.has(id) || channel.acknowledged.has(id))), 'AGENT_PEER_ACK_INVALID');
      const local = validateAgentMessageScope(value.scope); assert(same(local, scope), 'AGENT_PEER_SCOPE_MISMATCH');
      for (const id of value.ids) assert(same((channel.sent.get(id) ?? channel.acknowledged.get(id)).scope, scope), 'AGENT_PEER_SCOPE_MISMATCH');
      const ids = value.ids.filter(id => channel.sent.has(id)); if (!ids.length) return;
      await onAck({ ids, scope: clone(scope), authenticatedPeerDeviceId: trust.peerDeviceId });
      if (live && peer === channel && authorityVersion === version && same(currentScope(), scope)) for (const id of ids) {
        channel.acknowledged.set(id, channel.sent.get(id)); channel.sent.delete(id);
        if (channel.acknowledged.size > 256) channel.acknowledged.delete(channel.acknowledged.keys().next().value);
      }
    } else throw failure('AGENT_PEER_FRAME_INVALID');
  }
  function frameFailure(channel, cause) {
    if (channel.mode === 'invite' && !pairingAuthorized()) return;
    if (channel.candidate) channel.rejectProof(cause);
    else if (peer === channel || !identity.snapshot().paired || channel.pairingId === identity.snapshot().pairingId) error(cause);
    closeChannel(channel, codeOf(cause));
  }
  function attach(socket, info) {
    assert(live && socket.getProtocol() === 'TLSv1.2' && socket.getCipher()?.name === CIPHER, 'AGENT_PEER_AUTHENTICATION_FAILED');
    socket.disableRenegotiation(); watch(socket);
    const sessionRefusal = socket.alpnProtocol === SESSION_REFUSAL_ALPN;
    const targetDisplay = sessionRefusal || socket.alpnProtocol === TARGET_DISPLAY_ALPN;
    const sessionMultiplex = targetDisplay || socket.alpnProtocol === SESSION_ALPN;
    const channel = { ...info, socket, binding: info.mode === 'pair' ? socket.exportKeyingMaterial(32, 'EXPORTER-DualTransfer-Agent-v1').toString('hex') : null,
      communicationCheck: sessionMultiplex || socket.alpnProtocol === COMMUNICATION_ALPN, sessionMultiplex, sessionRefusal,
      targetDisplay, targetDisplayRemoteRevision: 0, targetDisplayPublication: null,
      sessionRemoteRevision: 0, sessionAdvertised: new Set(), sessionPending: new Map(),
      remoteSessionRoutes: Object.freeze([]), remoteSessionEpoch: null,
      sessionRequestKey: sessionMultiplex && info.mode === 'pair' && !info.candidate ? randomBytes(32) : null, sessionRequestSequence: 0,
      sessionDeliveries: new Map(), sessionInFlight: new Map(), sessionDeliveryCount: 0,
      buffer: Buffer.alloc(0), chain: Promise.resolve(), queued: 0, sent: new Map(), acknowledged: new Map(), deadline: null };
    if (channel.candidate) {
      channel.proof = new Promise((resolve, reject) => { channel.resolveProof = resolve; channel.rejectProof = reject; });
      channel.proof.catch(() => {});
    }
    channels.add(channel);
    socket.once('close', () => {
      cancel(channel.deadline); channels.delete(channel); if (channel.pending) pairChannels.delete(channel.pending.pairingId);
      channel.rejectJoin?.(failure('AGENT_PEER_DISCONNECTED')); channel.rejectProof?.(failure('AGENT_PEER_DISCONNECTED'));
      if (lanPairingChannel === channel) {
        lanPairingChannel = null;
        if (live && !quiescing && !stopping) {
          if (!identity.snapshot().paired) state = 'listening';
          displayNotice();
        }
        if (channel.localCommitted && channel.role === 'joiner') scheduleReconnect(channel.peerDeviceId, 0);
      }
      clearPeer(channel);
    });
    socket.on('data', chunk => {
      try {
        assert(live && chunk.length + channel.buffer.length <= MAX_FRAME * 2, 'AGENT_PEER_FRAME_LIMIT');
        channel.buffer = Buffer.concat([channel.buffer, chunk]);
        let newline;
        while ((newline = channel.buffer.indexOf(10)) >= 0) {
          assert(newline > 0 && newline < MAX_FRAME && ++channel.queued <= 32, 'AGENT_PEER_FRAME_LIMIT');
          const bytes = channel.buffer.subarray(0, newline); channel.buffer = channel.buffer.subarray(newline + 1);
          assert(Buffer.from(bytes.toString('utf8')).equals(bytes), 'AGENT_PEER_FRAME_INVALID');
          let parsed; try { parsed = JSON.parse(bytes.toString('utf8')); } catch { throw failure('AGENT_PEER_FRAME_INVALID'); }
          const release = () => { channel.queued--; };
          const job = channel.chain.then(() => frame(channel, parsed));
          channel.chain = job.then(release, cause => { try { frameFailure(channel, cause); } finally { release(); } });
          tracked(channel.chain);
        }
        assert(channel.buffer.length < MAX_FRAME, 'AGENT_PEER_FRAME_LIMIT');
      } catch (cause) { frameFailure(channel, cause); }
    });
    if (channel.mode === 'pair') {
      channel.deadline = later(() => { channel.rejectProof?.(failure('AGENT_PEER_CONNECT_TIMEOUT')); closeChannel(channel); }, handshakeTimeoutMs);
      // Normal peers send their proof immediately, before admission. A probe
      // sends no signed-ready, so it cannot displace the remote healthy peer.
      if (!channel.candidate) tracked(readyFrame(channel, true).catch(cause => frameFailure(channel, cause)));
    } else channel.deadline = later(() => closeChannel(channel), handshakeTimeoutMs);
    return channel;
  }
  function tlsOptions() {
    // Optional TLS capability: peers that omit ALPN still pair/reconnect normally.
    // No new application frame is sent unless both TLS endpoints negotiated it.
    return { minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', ciphers: CIPHER, honorCipherOrder: true,
      ALPNProtocols: [SESSION_REFUSAL_ALPN, TARGET_DISPLAY_ALPN, SESSION_ALPN, COMMUNICATION_ALPN], handshakeTimeout: handshakeTimeoutMs };
  }
  function scheduleReconnect(device, delay = reconnectMs) {
    if (!live || stopping || quiescing || reconnectTimers.has(device) || dialing.has(device) || peers.has(device)) return;
    let trust;
    try { trust = identity.trust(device); } catch { return; }
    if (!trust?.endpoint) return;
    reconnectTimers.set(device, later(() => {
      reconnectTimers.delete(device);
      tracked(connectTrusted(device).catch(cause => {
        if (live && !stopping && !quiescing) {
          if (identity.snapshot().pairingId === trust.pairingId) error(cause);
          // A re-approved pair may have arrived while the previous socket held this dial lane.
          scheduleReconnect(device);
        }
      }), connectionJobs);
    }, delay));
  }
  async function dial(info, key, endpoint, onSocket) {
    const lane = info.mode === 'pair' ? info.peerDeviceId : null;
    active(); assert(!dialing.has(lane), 'AGENT_PEER_CONNECTION_PENDING'); dialing.add(lane);
    try {
      return await tracked(new Promise((resolve, reject) => {
        // PSK-only no-certificate branch, not a generic PKIX exception. TLS
        // Finished proves the selected protected key; ECDHE gives forward secrecy.
        let socket, selectedIdentity = null;
        socket = tls.connect({ ...tlsOptions(), ...endpoint, rejectUnauthorized: true,
          checkServerIdentity: (_hostname, certificate) => validateAgentPskServerIdentity({ expectedIdentity: info.pskIdentity,
            selectedIdentity, key, protocol: socket.getProtocol(), cipher: socket.getCipher()?.name, certificate }),
          pskCallback: () => { selectedIdentity = info.pskIdentity; return { identity: info.pskIdentity, psk: key }; } });
        watch(socket); onSocket?.(socket); const timeout = later(() => { socket.destroy(); reject(failure('AGENT_PEER_CONNECT_TIMEOUT')); }, handshakeTimeoutMs);
        socket.once('close', () => { cancel(timeout); reject(failure('AGENT_PEER_DISCONNECTED')); });
        socket.once('error', () => { cancel(timeout); reject(failure('AGENT_PEER_CONNECT_FAILED')); });
        socket.once('secureConnect', () => {
          cancel(timeout);
          try {
            assert(socket.authorized === true, 'AGENT_PEER_AUTHENTICATION_FAILED');
            const rejected = validateAgentPskServerIdentity({ expectedIdentity: info.pskIdentity, selectedIdentity, key,
              protocol: socket.getProtocol(), cipher: socket.getCipher()?.name, certificate: socket.getPeerCertificate(true) });
            if (rejected) throw rejected;
            resolve(attach(socket, info));
          } catch (cause) { socket.destroy(); reject(cause); }
        });
      }), connectionJobs);
    } finally { dialing.delete(lane); }
  }
  async function joinPairing(channel, invitationId) {
    const joined = tracked(new Promise((resolve, reject) => { channel.resolveJoin = resolve; channel.rejectJoin = reject; }), connectionJobs);
    joined.catch(() => {}); // The socket may close while its first encrypted write is awaited.
    channel.nonce = randomBytes(32).toString('hex');
    await signed(channel, 'pair.hello', { invitationId, ...identity.publicIdentity(), nonce: channel.nonce });
    return joined;
  }
  async function connectTrusted(device) {
    active(); const trust = identity.trust(device); if (!trust?.endpoint || peers.has(device)) return;
    const local = identity.publicIdentity();
    await dial({ mode: 'pair', role: 'joiner', peerDeviceId: device, pairingId: trust.pairingId, generation: trust.generation,
      pskIdentity: `pair:${trust.pairingId}:${local.deviceId}` }, Buffer.from(trust.pairKey, 'hex'), trust.endpoint);
  }
  async function drain(includeConnections = false) {
    // flush drains accepted frames/writes, not a possibly offline reconnect.
    // stop first cancels sockets, then also joins connections and optional display work.
    const work = (async () => {
      while (jobs.size || (includeConnections && (connectionJobs.size || displayJobs.size))) {
        await Promise.allSettled([...jobs, ...(includeConnections ? [...connectionJobs, ...displayJobs] : [])]);
      }
    })();
    let timer;
    try { await Promise.race([work, new Promise((_, reject) => { timer = later(() => reject(failure('AGENT_PEER_DRAIN_TIMEOUT')), drainTimeoutMs); })]); }
    finally { cancel(timer); }
  }
  function closeNetwork() {
    if (networkClosing) return networkClosing;
    // Capture native close BEFORE destroy; destroyed alone is not a join.
    const closes = [...sockets].map(socket => socket.closed ? Promise.resolve() : new Promise(resolve => socket.once('close', resolve)));
    for (const socket of sockets) socket.destroy();
    const listener = server ? new Promise((resolve, reject) => server.close(cause => {
      if (cause && cause.code !== 'ERR_SERVER_NOT_RUNNING') reject(cause); else resolve();
    })) : Promise.resolve();
    networkClosing = Promise.all([listener, ...closes]); return networkClosing;
  }
  // Start interruption only. Identity/leases remain held until the real final
  // stop has joined native server, sockets, accepted frames and writes.
  function quiesce() {
    if (quiescePromise) return quiescePromise;
    // Withdraw local admission synchronously, but persist the barrier before
    // callbacks, timer/socket cancellation, or any native close begins.
    quiescePromise = Promise.resolve().then(async () => {
      quiesceBarrier = await beginRuntimeBarrierAsync(runtime, 'transport-stop');
      notify();
      communication?.finish('AGENT_PEER_STOPPED');
      for (const channel of peers.values()) retireSessionChannel(channel, 'AGENT_PEER_STOPPED');
      for (const timer of [...timers]) cancel(timer); reconnectTimers.clear();
      for (const channel of channels) channel.rejectJoin?.(failure('AGENT_PEER_STOPPED'));
      for (const socket of sockets) socket.destroy();
      return snapshot();
    }).catch(async cause => {
      const rootCause = failures.capture(cause, { stage: 'transport-stop', origin: 'peer', lifecycle: 'stop' });
      state = 'failed'; await failRuntimeBarrierAsync(runtime, quiesceBarrier, cause, 'transport-stop');
      throw brandAgentFailure(cause, { rootCause });
    });
    quiescing = true; localReady = false; localToken = null; peerReady = false; peerToken = null; clearTargetDisplay(); state = 'quiescing';
    quiescePromise.catch(() => {}); return quiescePromise;
  }
  const api = {
    start(callbacks = {}) {
      assert(!stopping && !quiescing, 'AGENT_PEER_STOPPED');
      if (starting) return starting;
      assert(typeof callbacks.onMessage === 'function' && typeof callbacks.onAck === 'function', 'AGENT_PEER_CALLBACKS_REQUIRED');
      onMessage = callbacks.onMessage; onAck = callbacks.onAck; state = 'starting';
      const retirementError = failure('AGENT_PEER_STOPPED');
      const assertStarting = () => { if (stopping || quiescing) throw retirementError; };
      starting = (async () => {
        assert(tls.getCiphers().includes(CIPHER.toLowerCase()), 'AGENT_TLS_PSK_UNAVAILABLE');
        await identity.open(); assertStarting();
        const listener = identity.listener();
        assert(!listener || port === 0 || port === listener.port, 'AGENT_IDENTITY_LISTENER_CONFLICT');
        server = tls.createServer({ ...tlsOptions(), rejectUnauthorized: true, requestCert: false,
          pskCallback(socket, id) {
            try {
              if (!live || quiescing || typeof id !== 'string' || id.length > 128) return null;
              if (id.startsWith('invite:')) {
                if (!pairingAuthorized()) return null;
                const invitationId = id.slice(7), key = identity.invitationKey(invitationId);
                if (key) serverAuth.set(socket, { mode: 'invite', role: 'inviter', invitationId, pskIdentity: id, key }); return key;
              }
              const shortCode = id.startsWith('lan-code:');
              if (shortCode || id.startsWith('lan:')) {
                if (!pairingAuthorized()) return null;
                const invitationId = id.slice(shortCode ? 9 : 4);
                if (!identity.canPair() || lanPairingChannel || !UUID.test(invitationId)) return null;
                const credential = shortCode ? takeLanCode(invitationId, socket.remoteAddress, socket.localAddress, socket.localPort)
                  : takeLanPairing(invitationId, socket.remoteAddress);
                if (shortCode && Buffer.isBuffer(credential?.key)) socket.once('close', () => credential.key.fill(0));
                if (!validLanCredential(credential, invitationId) || (shortCode && typeof credential.accept !== 'function')
                  || !identity.canPair({ peerDeviceId: credential.peerDeviceId })) return null;
                const { key, expiresAt, peerDeviceId } = credential;
                serverAuth.set(socket, { mode: 'invite', role: 'inviter', invitationId, pskIdentity: id, key, shortCode,
                  lan: { id: invitationId, expiresAt, peerDeviceId, ...(shortCode ? { accept: credential.accept } : {}) } });
                return key;
              }
              const parts = id.split(':');
              if (parts.length === 3 && parts[0] === 'pair' && UUID.test(parts[2])) {
                const trust = identity.trust(parts[2]);
                if (!trust || trust.pairingId !== parts[1]) return null;
                const key = Buffer.from(trust.pairKey, 'hex');
                serverAuth.set(socket, { mode: 'pair', role: 'inviter', peerDeviceId: trust.peerDeviceId,
                  pairingId: trust.pairingId, generation: trust.generation, pskIdentity: id, key }); return key;
              }
            } catch {} return null;
          } }, socket => {
          try {
            const info = serverAuth.get(socket); assert(info, 'AGENT_PEER_AUTHENTICATION_FAILED');
            const rejected = validateAgentPskServerIdentity({ expectedIdentity: info.pskIdentity, selectedIdentity: info.pskIdentity,
              key: info.key, protocol: socket.getProtocol(), cipher: socket.getCipher()?.name, certificate: socket.getPeerCertificate(true) });
            if (rejected) throw rejected;
            const { key, shortCode, ...channelInfo } = info;
            serverAuth.delete(socket); if (shortCode) key.fill(0);
            attach(socket, channelInfo);
          } catch (cause) { if (!identity.snapshot().paired) error(cause); socket.destroy(); }
        });
        server.maxConnections = 8; server.on('connection', watch); server.on('tlsClientError', () => {});
        server.on('error', cause => { if (started && live) error(cause); });
        await new Promise((resolve, reject) => {
          const failed = cause => { server.removeListener('listening', listened); reject(cause.code === 'EADDRINUSE' ? failure('AGENT_PEER_PORT_IN_USE') : cause); };
          const listened = () => { server.removeListener('error', failed); resolve(); };
          server.once('error', failed); server.once('listening', listened); server.listen({ host, port: listener?.port ?? port });
        });
        assertStarting();
        const actual = readAgentPeerListener(server, true); assert(actual.port !== null, 'AGENT_IDENTITY_LISTENER_INVALID');
        identity.pinListener(actual.port); // Durable commit precedes admission and all publication.
        live = true; active(); started = true; state = identity.snapshot().paired ? 'paired' : 'listening'; notify();
        for (const item of identity.snapshot().devices) scheduleReconnect(item.deviceId, 0);
        return snapshot();
      })().catch(async cause => {
        // A deliberate retirement is joined by stop after its barrier ACK; this
        // exact local error is not a second startup cleanup or a native failure.
        if (cause === retirementError && (stopping || quiescing)) throw cause;
        const rootCause = failures.capture(cause, { stage: 'transport-start', origin: 'peer', lifecycle: 'start' });
        live = false; state = 'failed';
        // Do not call stop here: stop joins starting, which is this promise.
        let cleanupBarrier;
        try {
          cleanupBarrier = await beginRuntimeBarrierAsync(runtime, 'startup-cleanup');
          for (const timer of [...timers]) cancel(timer); reconnectTimers.clear();
          await closeNetwork(); await drain(true); await cleanupBarrier?.complete();
        } catch (cleanup) {
          await failRuntimeBarrierAsync(runtime, cleanupBarrier, cleanup, 'startup-cleanup');
          throw brandAgentFailure(error(cleanup), { rootCause });
        }
        throw brandAgentFailure(error(cause), { rootCause });
      });
      return starting;
    },
    async createInvitation(options = {}, authorization) {
      owner(authorization); assert(!lanPairingChannel, 'AGENT_PAIR_ALREADY_PRESENT');
      const invitation = identity.createInvitation(options);
      const encoded = 'dtagent1.' + Buffer.from(JSON.stringify(invitation)).toString('base64url'); displayNotice();
      return Object.freeze({ invitation: encoded, expiresAt: invitation.expiresAt, deviceId: invitation.deviceId,
        fingerprint: identity.snapshot().fingerprint, port: server.address().port });
    },
    async connectInvitation({ invitation, host: peerHost, port: peerPort } = {}, authorization) {
      owner(authorization); assert(!lanPairingChannel && identity.canPair(), 'AGENT_PAIR_ALREADY_PRESENT');
      assert(typeof invitation === 'string' && invitation.length <= 4096 && /^dtagent1\.[A-Za-z0-9_-]+$(?![\s\S])/.test(invitation), 'AGENT_INVITATION_INVALID');
      let decoded; try { decoded = JSON.parse(Buffer.from(invitation.slice(9), 'base64url').toString('utf8')); } catch { throw failure('AGENT_INVITATION_INVALID'); }
      assert(exact(decoded, ['version', 'invitationId', 'key', 'expiresAt', 'deviceId', 'publicKey']) && decoded.version === 1
        && UUID.test(decoded.invitationId) && HEX.test(decoded.key) && UUID.test(decoded.deviceId) && decoded.deviceId !== identity.publicIdentity().deviceId
        && Number.isSafeInteger(decoded.expiresAt) && decoded.expiresAt > now() && decoded.expiresAt - now() <= 300000, 'AGENT_INVITATION_INVALID');
      const endpoint = validateAgentPeerEndpoint({ host: peerHost, port: peerPort });
      assert(identity.canPair({ peerDeviceId: decoded.deviceId, peerPublicKey: decoded.publicKey }), 'AGENT_PAIR_ALREADY_PRESENT');
      const channel = await dial({ mode: 'invite', role: 'joiner', invitation: decoded, endpoint, pskIdentity: `invite:${decoded.invitationId}` }, Buffer.from(decoded.key, 'hex'), endpoint);
      return joinPairing(channel, decoded.invitationId);
    },
    async connectLanCandidate({ credential, host: peerHost, port: peerPort, localAddress } = {}, authorization, signal) {
      const guard = () => { owner(authorization); assert(!signal?.aborted, 'AGENT_OWNER_ACTION_RETIRED'); };
      guard(); assert(!lanPairingChannel && identity.canPair(), 'AGENT_PAIR_ALREADY_PRESENT');
      const id = credential?.id, shortCode = localAddress !== undefined;
      assert(validLanCredential(credential, id) && isIPv4(peerHost) && (!shortCode || isIPv4(localAddress)), 'AGENT_LAN_CANDIDATE_STALE');
      const endpoint = validateAgentPeerEndpoint({ host: peerHost, port: peerPort });
      const { peerDeviceId, expiresAt, key } = credential;
      assert(identity.canPair({ peerDeviceId }), 'AGENT_PAIR_ALREADY_PRESENT');
      let socket;
      const aborted = () => socket?.destroy();
      try {
        const channel = await dial({ mode: 'invite', role: 'joiner', lan: { id, peerDeviceId, expiresAt }, endpoint,
          pskIdentity: `${shortCode ? 'lan-code' : 'lan'}:${id}` }, key, shortCode ? { ...endpoint, localAddress } : endpoint, owned => {
          socket = owned;
          signal?.addEventListener('abort', aborted, { once: true }); if (signal?.aborted) aborted();
        });
        guard();
        const pending = await joinPairing(channel, id);
        guard(); return pending;
      } catch (error) { socket?.destroy(); throw error; }
      finally { signal?.removeEventListener('abort', aborted); }
    },
    updateEndpoint({ pairingId, host: peerHost, port: peerPort } = {}, authorization, signal) {
      owner(authorization); const captured = trustByPairingId(pairingId);
      assert(captured, 'AGENT_PEER_ENDPOINT_STALE');
      const endpoint = validateAgentPeerEndpoint({ host: peerHost, port: peerPort });
      const guard = () => { owner(authorization); assert(!signal?.aborted, 'AGENT_OWNER_ACTION_RETIRED'); };
      const device = captured.peerDeviceId;
      guard(); cancel(reconnectTimers.get(device)); reconnectTimers.delete(device);
      return tracked((async () => {
        let socket, channel, closed, committed = false;
        const aborted = () => socket?.destroy();
        try {
          const local = identity.publicIdentity();
          channel = await dial({ mode: 'pair', role: 'joiner', candidate: true, peerDeviceId: device,
            pairingId: captured.pairingId, generation: captured.generation, pskIdentity: `pair:${captured.pairingId}:${local.deviceId}` }, Buffer.from(captured.pairKey, 'hex'), endpoint, owned => {
            socket = owned; closed = new Promise(resolve => owned.once('close', resolve));
            signal?.addEventListener('abort', aborted, { once: true }); if (signal?.aborted) aborted();
          });
          await channel.proof; await channel.chain;
          guard(); assert(!channel.socket.destroyed && channel.authenticated, 'AGENT_PEER_DISCONNECTED');
          identity.updateEndpoint(captured, endpoint); committed = true;
          return snapshot();
        } finally {
          signal?.removeEventListener('abort', aborted);
          if (channel) closeChannel(channel); else socket?.destroy();
          if (closed) await closed;
          // Only this probe's accepted frame chain, never a set containing this job.
          if (channel) await channel.chain;
          scheduleReconnect(device, committed ? 0 : reconnectMs);
        }
      })(), connectionJobs);
    },
    async approvePairing({ pairingId } = {}, authorization) {
      owner(authorization); assert(typeof pairingId === 'string' && UUID.test(pairingId), 'AGENT_PAIRING_INVALID');
      if (trustByPairingId(pairingId)) return snapshot();
      const channel = pairChannels.get(pairingId);
      const pending = channel?.lan && lanPairingChannel === channel ? channel.pending : identity.pending();
      assert(channel && !channel.socket.destroyed && pending?.pairingId === pairingId, 'AGENT_PAIRING_INVALID');
      assert(pending.expiresAt > now(), 'AGENT_PAIRING_EXPIRED');
      assert(pairingAuthorized(), 'AGENT_OWNER_ACTION_RETIRED');
      if (pending.localApproved) return snapshot();
      if (channel.lan) pending.localApproved = true; else identity.approveLocal(pairingId);
      displayNotice();
      assert(pairingAuthorized(), 'AGENT_OWNER_ACTION_RETIRED');
      await signed(channel, 'pair.approve', { pairingId, generation: pending.generation, deviceId: identity.publicIdentity().deviceId });
      await maybeCommit(channel);
      assert(pairingAuthorized(), 'AGENT_OWNER_ACTION_RETIRED'); return snapshot();
    },
    async rejectPairing({ pairingId } = {}, authorization) {
      owner(authorization); const channel = pairChannels.get(pairingId);
      if (channel?.lan) {
        assert(lanPairingChannel === channel && !channel.localCommitted, 'AGENT_PAIRING_INVALID');
        closeChannel(channel); return snapshot();
      }
      identity.rejectPairing(pairingId);
      if (channel) closeChannel(channel);
      if (!identity.snapshot().paired) state = 'listening';
      displayNotice(); return snapshot();
    },
    async forgetPairing({ pairingId } = {}, authorization) {
      owner(authorization); const captured = trustByPairingId(pairingId);
      assert(captured, 'AGENT_PAIRING_INVALID');
      const device = captured.peerDeviceId, primary = identity.snapshot().pairingId === pairingId;
      identity.forgetPairing(pairingId);
      cancel(reconnectTimers.get(device)); reconnectTimers.delete(device); sessionReceived.delete(device);
      const channel = peers.get(device);
      // Trust is gone; retire only this active reference before native close.
      if (primary) { localReady = false; localToken = null; localTargetDisplay = null; localDisplayToken = null; }
      if (channel) { closeChannel(channel); clearPeer(channel); }
      else if (primary) { state = 'listening'; clearTargetDisplay(); notify(); }
      else displayNotice();
      sessionDirectoryNotice({ peerDeviceId: device, remoteSessionRoutes: [], remoteSessionEpoch: null }, true);
      return snapshot();
    },
    async setTargetReadiness(value, authorization) {
      const valid = exact(value, ['ready', 'localTargetToken']) && typeof value.ready === 'boolean'
        && (value.ready ? typeof value.localTargetToken === 'string' && HEX.test(value.localTargetToken) : value.localTargetToken === null);
      // The actual validated method input selects the purpose, never a caller flag.
      owner(authorization, valid && value.ready === false ? 'retire-readiness' : 'operation');
      assert(valid, 'AGENT_PEER_READINESS_INVALID');
      if (localReady !== value.ready || localToken !== value.localTargetToken) {
        localReady = value.ready; localToken = value.localTargetToken;
        localTargetDisplay = null; localDisplayToken = null; clearTargetDisplay(); notify();
      }
      if (!quiescing && peer) {
        try { const channel = peer; await readyFrame(channel); tracked(advertiseTargetDisplay(channel), displayJobs); }
        catch (cause) { if (!quiescing || value.ready !== false) throw cause; }
      }
      return snapshot();
    },
    async setTargetDisplay(sessionOrNull, authorization) {
      owner(authorization);
      localTargetDisplay = targetDisplaySession(sessionOrNull);
      localDisplayToken = localReady ? localToken : null;
      // Unsupported peers retain only this private cache: no new wire frame or route.
      await advertiseTargetDisplay(peer);
      return snapshot();
    },
    async communicationCheck({ nonce, timeoutMs = 3000, signal } = {}, authorization) {
      owner(authorization);
      assert(typeof nonce === 'string' && CHECK_NONCE.test(nonce) && Number.isSafeInteger(timeoutMs)
        && timeoutMs >= 50 && timeoutMs <= 30000 && (signal === undefined || signal instanceof AbortSignal), 'AGENT_PEER_OPTIONS_INVALID');
      assert(!signal?.aborted, 'AGENT_OWNER_ACTION_RETIRED');
      const trust = identity.trust(), channel = peer;
      assert(trust, 'AGENT_PAIRING_REQUIRED');
      assert(channel && !channel.candidate && channel.authenticated && !channel.socket.destroyed, 'AGENT_PEER_DISCONNECTED');
      assert(channel.communicationCheck === true, 'AGENT_COMMUNICATION_CHECK_UNSUPPORTED');
      assert(!communication, 'AGENT_PEER_CONNECTION_PENDING');
      const checkId = randomBytes(32).toString('hex'), startedAt = process.hrtime.bigint();
      return tracked(new Promise((resolve, reject) => {
        let done = false, timer;
        const aborted = () => finish('AGENT_OWNER_ACTION_RETIRED');
        const finish = reason => {
          if (done) return;
          done = true; cancel(timer); signal?.removeEventListener('abort', aborted);
          if (communication?.finish === finish) communication = null;
          if (reason) { reject(failure(reason)); return; }
          try {
            owner(authorization); assert(!signal?.aborted, 'AGENT_OWNER_ACTION_RETIRED');
            const current = identity.trust();
            assert(peer === channel && !channel.socket.destroyed && current?.pairingId === trust.pairingId
              && current.generation === trust.generation && current.peerDeviceId === trust.peerDeviceId, 'AGENT_PEER_DISCONNECTED');
            resolve(Object.freeze({ protocol: 'agent-communication-check-v1', nonce, passed: true,
              roundTripMs: Math.max(0, Number(process.hrtime.bigint() - startedAt) / 1e6) }));
          } catch (cause) { reject(cause); }
        };
        communication = { channel, nonce, checkId, finish };
        timer = later(() => finish('AGENT_PEER_CONNECT_TIMEOUT'), timeoutMs);
        signal?.addEventListener('abort', aborted, { once: true });
        if (signal?.aborted) { aborted(); return; }
        try {
          signed(channel, 'communication.check', { pairingId: trust.pairingId, generation: trust.generation,
            deviceId: identity.publicIdentity().deviceId, nonce, checkId, channelBinding: channel.binding }).catch(cause => finish(codeOf(cause)));
        } catch (cause) { finish(codeOf(cause)); }
      }));
    },
    setSessionHandlers(handlers, authorization) {
      owner(authorization);
      assert(exact(handlers, ['onRoutes', 'onMessage']) && typeof handlers.onRoutes === 'function'
        && typeof handlers.onMessage === 'function', 'AGENT_SESSION_CALLBACKS_REQUIRED');
      sessionOnRoutes = handlers.onRoutes; sessionOnMessage = handlers.onMessage;
      for (const channel of peers.values()) if (channel.remoteSessionEpoch) sessionDirectoryNotice(channel);
      return snapshot();
    },
    async setSessionRoutes(routes, authorization, restricted = []) {
      owner(authorization); const validated = sessionRoutes(routes);
      assert(Array.isArray(restricted) && restricted.length <= 32 && restricted.every(id => typeof id === 'string' && SESSION.test(id)),
        'AGENT_SESSION_ROUTES_INVALID');
      primarySessions = new Set(restricted); localSessionRoutes = validated;
      for (const channel of peers.values()) {
        retireStaleSessions(channel);
        if (channel === peer || !channel.sessionMultiplex || !deliveryChannelCurrent(channel) || channel.sessionPublication) continue;
        // A slow extra device must not hold the original publication or tick.
        channel.sessionPublication = true;
        tracked((async () => {
          try {
            let last;
            while (deliveryChannelCurrent(channel) && last !== localSessionRoutes) {
              try { owner(authorization); } catch { return; }
              last = localSessionRoutes;
              await advertiseSessions(channel);
            }
          } catch (cause) {
            if (deliveryChannelCurrent(channel)) frameFailure(channel, cause);
          } finally { channel.sessionPublication = false; }
        })());
      }
      if (peer?.sessionMultiplex && deliveryChannelCurrent(peer)) await advertiseSessions(peer);
      return snapshot();
    },
    async sendSessionMessage(value, authorization, { signal, timeoutMs = 10000, onAttempt } = {}) {
      owner(authorization);
      const envelope = sessionEnvelope(value), trust = identity.trust(envelope.targetDeviceId), channel = peers.get(envelope.targetDeviceId);
      assert(trust, 'AGENT_PAIRING_REQUIRED');
      assert(channel && !channel.candidate && channel.authenticated && !channel.socket.destroyed, 'AGENT_PEER_DISCONNECTED');
      // Capability failure precedes signing, randomness, waiters, and all application writes.
      assert(channel.sessionMultiplex === true, 'AGENT_SESSION_MULTIPLEX_UNSUPPORTED');
      sessionContext(channel);
      assert(Number.isSafeInteger(timeoutMs) && timeoutMs >= 50 && timeoutMs <= 30000
        && (signal === undefined || signal instanceof AbortSignal)
        && (onAttempt === undefined || typeof onAttempt === 'function'), 'AGENT_PEER_OPTIONS_INVALID');
      assert(!signal?.aborted, 'AGENT_OWNER_ACTION_RETIRED');
      assert(sessionRouteCurrent(channel, envelope), 'AGENT_SESSION_ROUTE_STALE');
      const { sessionPending } = channel;
      assert(sessionPending.size < 64, 'AGENT_PEER_BACKPRESSURE');
      const requestId = issueSessionRequest(channel, envelope);
      return tracked(new Promise((resolve, reject) => {
        let done = false, timer;
        const aborted = () => finish('AGENT_OWNER_ACTION_RETIRED');
        const finish = (reason, result) => {
          if (done) return;
          done = true; cancel(timer); signal?.removeEventListener('abort', aborted); sessionPending.delete(requestId);
          if (reason) { reject(failure(reason)); return; }
          try {
            owner(authorization); assert(!signal?.aborted, 'AGENT_OWNER_ACTION_RETIRED');
            const current = sessionContext(channel);
            assert(current.pairingId === trust.pairingId && current.generation === trust.generation
              && current.peerDeviceId === trust.peerDeviceId && sessionRouteCurrent(channel, envelope), 'AGENT_SESSION_ROUTE_STALE');
            if (result === SESSION_REFUSED) reject(createAgentPeerSessionRefusal());
            else resolve(Object.freeze(result));
          } catch (cause) { reject(cause); }
        };
        sessionPending.set(requestId, { envelope, finish });
        timer = later(() => finish('AGENT_SESSION_MESSAGE_TIMEOUT'), timeoutMs);
        signal?.addEventListener('abort', aborted, { once: true });
        if (signal?.aborted) { aborted(); return; }
        try {
          signed(channel, 'session.message', { ...sessionData(channel, trust), requestId, envelope }, () => {
            onAttempt?.(); // Signed and size-checked; the next operation is the native socket write.
            assert(!done && !signal?.aborted && deliveryChannelCurrent(channel), 'AGENT_OWNER_ACTION_RETIRED');
          }).catch(cause => finish(codeOf(cause)));
        } catch (cause) { finish(codeOf(cause)); }
      }));
    },
    async send(row, valueScope) {
      active(); const message = wireMessage(row), scope = validateAgentMessageScope(valueScope), current = currentScope(), channel = peer;
      assert(current && same(scope, current) && channel, 'AGENT_PEER_NOT_READY');
      assert(channel.sent.size < 64 || channel.sent.has(message.id), 'AGENT_PEER_BACKPRESSURE');
      const existing = channel.sent.get(message.id) ?? channel.acknowledged.get(message.id);
      assert(!existing || (same(existing.message, message) && same(existing.scope, scope)), 'AGENT_PEER_MESSAGE_CONFLICT');
      channel.sent.set(message.id, { message, scope });
      await write(channel, { type: 'message', message, scope }); return Object.freeze({ sent: true, id: message.id });
    },
    stop() {
      if (stopping) return stopping;
      let quiet;
      stopping = Promise.resolve().then(async () => {
        await quiet;
        live = false; localReady = false; localToken = null; peerReady = false; peerToken = null; state = 'stopping'; notify();
        for (const timer of [...timers]) cancel(timer); reconnectTimers.clear();
        for (const channel of channels) channel.rejectJoin?.(failure('AGENT_PEER_STOPPED'));
        for (const socket of sockets) socket.destroy();
        if (starting) { try { await starting; } catch {} }
        await closeNetwork(); await drain(true); await identity.close(); await quiesceBarrier?.complete(); state = 'stopped'; notify();
      }).catch(async cause => {
        const rootCause = failures.capture(cause, { stage: 'transport-stop', origin: 'peer', lifecycle: 'stop' });
        state = 'failed'; await failRuntimeBarrierAsync(runtime, quiesceBarrier, cause, 'transport-stop');
        throw brandAgentFailure(error(cause), { rootCause });
      });
      // The shared stop slot exists before quiesce can await or reenter it.
      quiet = quiesce(); stopping.catch(() => {}); return stopping;
    },
    async flush() { assert(live && !stopping, 'AGENT_PEER_STOPPED'); await drain(); await identity.flush(); return snapshot(); },
    quiesce,
    observeExistingBindingScope, assertExistingBindingScope, currentScope,
    subscribe(listener) { assert(typeof listener === 'function', 'AGENT_PEER_LISTENER_INVALID'); subscribers.add(listener); return () => subscribers.delete(listener); },
    snapshot,
    getSnapshot: snapshot,
  };
  return Object.freeze(api);
}
