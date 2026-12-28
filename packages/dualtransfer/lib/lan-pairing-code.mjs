import { createHash, createHmac, hkdfSync, randomInt, randomUUID, timingSafeEqual } from 'node:crypto';

// An opt-in rendezvous on the existing nearby-discovery socket. A PIN is never
// sent over UDP, used as a PSK, or traded for trust. OPAQUE registration is local.
export const LAN_CODE_PROTOCOL = 'dtagent-lan-code-v1';
const RECORD = 'DualTransfer/LAN-code/v1';
const OFFER_MS = 60000, LOOKUP_MS = 3000, HANDOFF_MS = 5000, START_MS = 1500, FINISH_MS = 3500;
const MAX_STARTS = 5, MAX_PER_SOURCE = 2, MAX_OFFERS = 32, MAX_RESPONDERS = 4;
const PIN = /^[0-9]{6}$(?![\s\S])/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$(?![\s\S])/u;
const shape = (value, keys) => value && Object.getPrototypeOf(value) === Object.prototype
  && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const wireShape = (value, ...keys) => shape(value, ['protocol', 'type', 'id', ...keys]);
const isId = value => typeof value === 'string' && UUID.test(value);
const fault = suffix => Object.assign(new Error(`AGENT_LAN_CODE_${suffix}`), { code: `AGENT_LAN_CODE_${suffix}` });
let loading;
function opaque() {
  return loading ??= import('./vendor/opaque-1.1.0.mjs').then(async library => { await library.ready; return library; });
}
function decode(value, bytes) {
  if (typeof value !== 'string' || value.length !== Math.ceil(bytes * 4 / 3) || !/^[A-Za-z0-9_-]+$(?![\s\S])/u.test(value)) return null;
  const data = Buffer.from(value, 'base64url');
  return data.length === bytes && data.toString('base64url') === value ? data : null;
}
function transcript(id, challenge, clientId, ke1, ke2, ad) {
  return createHash('sha256').update(JSON.stringify([LAN_CODE_PROTOCOL, 'initiator', id, clientId, ke1,
    'responder', challenge, ke2, ad.deviceId, ad.port, ad.name, ad.platform, ad.version])).digest();
}
function derive(sessionKey, digest) {
  const bytes = decode(sessionKey, 64);
  if (!bytes) throw fault('UNAVAILABLE');
  try {
    return { key: Buffer.from(hkdfSync('sha256', bytes, digest, `${RECORD}/tls-psk`, 32)),
      confirm: Buffer.from(hkdfSync('sha256', bytes, digest, `${RECORD}/confirmation`, 32)) };
  } finally { bytes.fill(0); }
}
function mac(key, role) { return createHmac('sha256', key).update(`${RECORD}/${role}`).digest(); }
function matches(value, expected) {
  const bytes = decode(value, 32);
  return !!bytes && timingSafeEqual(bytes, expected);
}
const authorized = check => { try { return check() === true; } catch { return false; } };
const sameLocal = (ad, previous) => ad?.deviceId === previous?.deviceId && ad?.port === previous?.port;

export function createLanPairingCode({ open, local, normalizeAdvertisement, available, now }) {
  let offering = null, lookup = null, handoff = null;
  function retireHandoff(lease) {
    if (!lease || handoff !== lease) return;
    handoff = null; clearTimeout(lease.timer);
  }
  function retireOffer(op) {
    if (offering !== op) return;
    offering = null;
    clearTimeout(op.timer);
    op.setup = null; op.record = null;
    for (const attempt of op.attempts.values()) { clearTimeout(attempt.timer); attempt.key?.fill(0); }
    op.attempts.clear(); op.offers.clear(); op.sources.clear();
  }
  function getOffer() {
    const op = offering;
    if (!op?.wire) return null;
    if (now() >= op.expiresAt) { retireOffer(op); return null; }
    return op;
  }
  function current(op) {
    return authorized(op.authority) && authorized(available) && sameLocal(local(), op.ad);
  }
  function currentOffer(op) {
    if (current(op)) return true;
    retireOffer(op); return false;
  }
  async function generate({ sessionId, id, deadline, authority, signal }) {
    if (!isId(id) || !Number.isSafeInteger(deadline)) throw fault('INVALID');
    const allowed = () => !signal?.aborted && now() < deadline && authorized(authority);
    if (!allowed()) throw fault('ABORTED');
    if (lookup || offering && offering.sessionId !== sessionId || handoff && handoff.sessionId !== sessionId) throw fault('PENDING');
    retireHandoff(handoff);
    if (offering) retireOffer(offering);
    const op = { sessionId, authority, id, offerCount: 0, offers: new Map(), attempts: new Map(), sources: new Map() };
    offering = op;
    try {
      const [wire, library] = await Promise.all([open(), opaque()]);
      const ad = local();
      if (offering !== op || !allowed()) throw fault('ABORTED');
      if (!ad || !available()) throw fault('UNAVAILABLE');
      const password = String(randomInt(1000000)).padStart(6, '0'), setup = library.server.createSetup();
      const init = library.client.startRegistration({ password });
      const { registrationResponse } = library.server.createRegistrationResponse({ serverSetup: setup,
        userIdentifier: RECORD, registrationRequest: init.registrationRequest });
      const { registrationRecord } = library.client.finishRegistration({ password, registrationResponse,
        clientRegistrationState: init.clientRegistrationState });
      if (!allowed()) throw fault('ABORTED');
      op.wire = wire; op.library = library; op.ad = ad; op.setup = setup; op.record = registrationRecord;
      op.expiresAt = now() + OFFER_MS;
      op.timer = setTimeout(() => retireOffer(op), OFFER_MS); op.timer.unref();
      return { id: op.id, code: password, expiresAt: op.expiresAt };
    } catch (error) {
      retireOffer(op);
      throw /^AGENT_LAN_CODE_/.test(error?.code ?? '') ? error : fault('UNAVAILABLE');
    }
  }
  function cancel({ sessionId, id }) {
    if (offering?.sessionId === sessionId && offering.id === id) retireOffer(offering);
    if (handoff?.sessionId === sessionId && handoff.id === id) retireHandoff(handoff);
  }
  function status({ sessionId, id }) {
    const op = offering;
    if (op?.sessionId === sessionId && op.id === id && authorized(op.authority)) {
      if (!op.wire) return 'generating';
      if (now() < op.expiresAt) return 'open';
    }
    if (handoff?.sessionId === sessionId && handoff.id === id && now() < handoff.expiresAt) return 'handing-off';
    return 'retired';
  }
  function connect({ code, authority, signal }) {
    if (typeof code !== 'string' || !PIN.test(code)) throw fault('INVALID');
    if (signal?.aborted || !authorized(authority)) throw fault('ABORTED');
    getOffer(); // Discard an expired window even if its timer has not run.
    if (lookup || offering || handoff) throw fault('PENDING');
    return new Promise((resolve, reject) => {
      const op = { id: randomUUID(), password: code, authority, attempts: new Map(), sent: new Set(), expiresAt: 0, finish };
      lookup = op;
      function aborted() { finish('ABORTED'); }
      function finish(reason) {
        if (lookup !== op) return;
        lookup = null; clearTimeout(op.timer); signal?.removeEventListener('abort', aborted);
        op.password = null;
        let selected = null, count = 0;
        if (!reason && current(op)) {
          for (const attempt of op.attempts.values()) {
            if (!attempt.match || !inScope(op, attempt)) continue;
            selected = attempt; count++;
          }
        }
        const result = count === 1 && !reason ? {
          host: selected.host, port: selected.match.port, localAddress: selected.scope.host,
          credential: { id: selected.match.id, peerDeviceId: selected.match.deviceId, key: selected.key, expiresAt: now() + HANDOFF_MS },
        } : null;
        if (result) selected.key = null;
        for (const attempt of op.attempts.values()) { attempt.key?.fill(0); attempt.ack?.fill(0); }
        op.attempts.clear();
        if (result) resolve(result);
        else reject(fault(reason || (count > 1 ? 'AMBIGUOUS' : 'NO_MATCH')));
      }
      signal?.addEventListener('abort', aborted, { once: true });
      Promise.all([open(), opaque()]).then(([wire, library]) => {
        if (lookup !== op) return;
        const ad = local();
        if (signal?.aborted || !authorized(authority)) { finish('ABORTED'); return; }
        if (!ad || !available()) { finish('UNAVAILABLE'); return; }
        op.wire = wire; op.library = library; op.ad = ad; op.expiresAt = now() + LOOKUP_MS;
        op.timer = setTimeout(() => finish(), LOOKUP_MS); op.timer.unref();
        return wire.multicast({ protocol: LAN_CODE_PROTOCOL, type: 'locate', id: op.id }, op.sent, () => lookup === op)
          .then(sent => { if (!sent) finish('UNAVAILABLE'); });
      }).catch(() => finish('UNAVAILABLE'));
    });
  }
  function inScope(op, item) { return op.wire.scope(item.host)?.id === item.scope.id; }
  function send(op, type, id, fields, port, host) {
    op.wire.send({ protocol: LAN_CODE_PROTOCOL, type, id, ...fields }, port, host);
  }
  function onOfferFrame(value, { address: host, port }) {
    const op = getOffer(), scope = op?.wire.scope(host);
    if (!scope || port !== op.wire.port) return;
    const { type, id } = value;
    if (type === 'locate' && wireShape(value)) {
      const previous = op.offers.get(host), time = now();
      if (op.offerCount >= MAX_OFFERS || previous?.until > time || (op.sources.get(host) ?? 0) >= MAX_PER_SOURCE) return;
      if (!authorized(op.authority)) { retireOffer(op); return; }
      op.offerCount++;
      op.offers.set(host, { id, scope, until: time + START_MS });
      send(op, 'offer', id, {}, port, host);
    } else if (type === 'start' && wireShape(value, 'deviceId', 'ke1') && isId(value.deviceId) && value.deviceId !== op.ad.deviceId
      && decode(value.ke1, 96)) {
      const previous = op.offers.get(host), count = op.sources.get(host) ?? 0;
      if (!previous || previous.until <= now() || previous.id !== id || previous.scope.id !== scope.id
        || op.attempts.has(id) || op.attempts.size >= MAX_STARTS || count >= MAX_PER_SOURCE || !currentOffer(op)) return;
      // Charge before processing a KE1, even if the library rejects it.
      const attempt = { host, port, scope, peerDeviceId: value.deviceId, challenge: randomUUID(), until: now() + FINISH_MS };
      op.attempts.set(id, attempt); op.sources.set(host, count + 1);
      const { loginResponse, serverLoginState } = op.library.server.startLogin({ serverSetup: op.setup,
        registrationRecord: op.record, userIdentifier: RECORD, startLoginRequest: value.ke1 });
      attempt.state = serverLoginState;
      attempt.digest = transcript(id, attempt.challenge, attempt.peerDeviceId, value.ke1, loginResponse, op.ad);
      send(op, 'reply', id, { challenge: attempt.challenge, ke2: loginResponse, ad: op.ad }, port, host);
    } else if (type === 'finish' && wireShape(value, 'challenge', 'ke3', 'proof') && decode(value.ke3, 64) && decode(value.proof, 32)) {
      const attempt = op.attempts.get(id);
      if (!attempt?.state || attempt.until <= now() || attempt.challenge !== value.challenge || attempt.host !== host
        || attempt.port !== port || !inScope(op, attempt) || !currentOffer(op)) return;
      const state = attempt.state; attempt.state = null;
      const { sessionKey } = op.library.server.finishLogin({ serverLoginState: state, finishLoginRequest: value.ke3 });
      const { key, confirm } = derive(sessionKey, attempt.digest);
      try {
        if (!matches(value.proof, mac(confirm, 'initiator'))) { key.fill(0); return; }
        attempt.key = key;
        attempt.handoffUntil = Math.min(op.expiresAt, now() + LOOKUP_MS + HANDOFF_MS);
        attempt.timer = setTimeout(() => { attempt.key?.fill(0); attempt.key = null; }, Math.max(1, attempt.handoffUntil - now()));
        attempt.timer.unref();
        send(op, 'confirm', id, { challenge: attempt.challenge, proof: mac(confirm, 'responder').toString('base64url') }, port, host);
      } finally { confirm.fill(0); }
    }
  }
  function onLookupFrame(value, { address: host, port }) {
    const op = lookup;
    if (!op?.wire || value.id !== op.id || now() >= op.expiresAt || port !== op.wire.port) return;
    const scope = op.wire.scope(host);
    if (!scope || !op.sent.has(scope.id)) return;
    const attempt = op.attempts.get(host), { type, id } = value;
    if (type === 'offer' && wireShape(value) && !attempt) {
      if (op.attempts.size >= MAX_RESPONDERS) { op.finish('TOO_MANY'); return; }
      if (!current(op)) { op.finish('ABORTED'); return; }
      const login = { host, port, scope };
      op.attempts.set(host, login);
      const { startLoginRequest, clientLoginState } = op.library.client.startLogin({ password: op.password });
      login.state = clientLoginState; login.ke1 = startLoginRequest;
      send(op, 'start', id, { deviceId: op.ad.deviceId, ke1: startLoginRequest }, port, host);
    } else if (type === 'reply' && attempt?.state && inScope(op, attempt) && wireShape(value, 'challenge', 'ke2', 'ad')
      && isId(value.challenge) && decode(value.ke2, 320) && shape(value.ad, ['deviceId', 'name', 'platform', 'version', 'port'])) {
      const ad = normalizeAdvertisement(value.ad);
      if (!ad || ad.deviceId === op.ad.deviceId) return;
      if (!current(op)) { op.finish('ABORTED'); return; }
      const state = attempt.state; attempt.state = null;
      const login = op.library.client.finishLogin({ clientLoginState: state, loginResponse: value.ke2, password: op.password });
      if (!login || !inScope(op, attempt) || now() >= op.expiresAt) return;
      const { key, confirm } = derive(login.sessionKey, transcript(id, value.challenge, op.ad.deviceId, attempt.ke1, value.ke2, ad));
      try {
        attempt.key = key; attempt.ad = ad; attempt.challenge = value.challenge; attempt.ack = mac(confirm, 'responder');
        send(op, 'finish', id, { challenge: value.challenge, ke3: login.finishLoginRequest, proof: mac(confirm, 'initiator').toString('base64url') }, port, host);
      } finally { confirm.fill(0); }
    } else if (type === 'confirm' && attempt?.ack && inScope(op, attempt) && wireShape(value, 'challenge', 'proof')
      && value.challenge === attempt.challenge && matches(value.proof, attempt.ack)) {
      attempt.ack.fill(0); attempt.ack = null;
      attempt.match = { id: attempt.challenge, deviceId: attempt.ad.deviceId, port: attempt.ad.port };
    }
  }
  function receive(value, address) {
    if (!isId(value.id)) return;
    try {
      if (['locate', 'start', 'finish'].includes(value.type)) onOfferFrame(value, address);
      else onLookupFrame(value, address);
    } catch { /* Unauthenticated wire input never becomes a plugin or UI diagnostic. */ }
  }
  function takeIncoming(id, host, localAddress, peerPort) {
    const op = getOffer();
    if (!op || peerPort !== op.ad.port) return null;
    for (const attempt of op.attempts.values()) {
      if (!attempt.key || attempt.challenge !== id || attempt.host !== host || attempt.scope.host !== localAddress || !inScope(op, attempt)) continue;
      if (attempt.handoffUntil <= now()) { attempt.key.fill(0); attempt.key = null; return null; }
      if (!currentOffer(op) || attempt.handoffUntil <= now()) return null;
      const lease = { id: op.id, sessionId: op.sessionId, expiresAt: attempt.handoffUntil, timer: null };
      handoff = lease;
      lease.timer = setTimeout(() => retireHandoff(lease), Math.max(1, attempt.handoffUntil - now())); lease.timer.unref();
      const result = { id, peerDeviceId: attempt.peerDeviceId, key: attempt.key, expiresAt: attempt.handoffUntil,
        accept() {
          const active = handoff === lease && now() < attempt.handoffUntil && inScope(op, attempt) && current(op);
          retireHandoff(lease);
          return active;
        } };
      attempt.key = null;
      retireOffer(op);
      return result;
    }
    return null;
  }
  function stop() { if (offering) retireOffer(offering); retireHandoff(handoff); lookup?.finish('ABORTED'); }
  return Object.freeze({ generate, connect, cancel, status, receive, takeIncoming, stop, joining: () => lookup !== null });
}
