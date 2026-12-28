import { types } from 'node:util';
import { createAgentPeerSessionRefusal, isAgentPeerSessionRefusal, createAgentPeerSessionUnconfirmed, isAgentPeerSessionUnconfirmed } from './agent-peer-transport.mjs';

const MESSAGE = 'dualtransfer-session-message-v1';
const SEND = 'dualtransfer-session-send-v1';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ENVELOPE = ['protocol', 'sourceDeviceId', 'sourceSessionId', 'sourceToken', 'targetDeviceId', 'targetSessionId', 'targetToken', 'messageId', 'text', 'createdAt'];
const RESULT_ROUTE = ['sourceDeviceId', 'sourceSessionId', 'targetDeviceId', 'targetSessionId'];
const error = code => Object.assign(new Error(code), { code });
const check = (condition, code) => { if (!condition) throw error(code); };
const uuid = value => typeof value === 'string' && value.length === 36 && UUID.test(value);
const session = value => typeof value === 'string' && value.length >= 1 && value.length <= 128 && value.isWellFormed() && !/[\u0000-\u001f\u007f-\u009f]/u.test(value);
const label = value => typeof value === 'string' && value.length <= 80 && value.isWellFormed();
const readAborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get;
function isAborted(signal) {
  if (signal === undefined) return false;
  check(signal && typeof signal === 'object' && !types.isProxy(signal), 'SESSION_INPUT_INVALID');
  try { return readAborted.call(signal); } catch { throw error('SESSION_INPUT_INVALID'); }
}

// Copy only plain, enumerable data properties: never invoke a DTO getter.
function dto(value, required, optional = [], code = 'SESSION_INPUT_INVALID') {
  try {
    check(value && typeof value === 'object' && !types.isProxy(value)
      && [Object.prototype, null].includes(Object.getPrototypeOf(value)), code);
    const descriptors = Object.getOwnPropertyDescriptors(value), keys = Reflect.ownKeys(descriptors);
    check(required.every(key => Object.hasOwn(descriptors, key))
      && keys.every(key => typeof key === 'string' && [...required, ...optional].includes(key)
        && descriptors[key].enumerable && Object.hasOwn(descriptors[key], 'value')), code);
    return Object.fromEntries(keys.map(key => [key, descriptors[key].value]));
  } catch { throw error(code); }
}
function route(value) {
  const result = dto(value, ['sessionId', 'token'], ['label']);
  if (!Object.hasOwn(result, 'label')) result.label = '';
  check(session(result.sessionId) && uuid(result.token) && label(result.label), 'SESSION_INPUT_INVALID');
  return Object.freeze(result);
}
function envelope(value) {
  const result = dto(value, ENVELOPE, [], 'SESSION_ENVELOPE_INVALID');
  check(result.protocol === MESSAGE, 'SESSION_PROTOCOL_UNSUPPORTED');
  check(uuid(result.sourceDeviceId) && uuid(result.targetDeviceId) && uuid(result.sourceToken) && uuid(result.targetToken)
    && uuid(result.messageId) && session(result.sourceSessionId) && session(result.targetSessionId)
    && typeof result.text === 'string' && result.text.isWellFormed() && Buffer.byteLength(result.text, 'utf8') <= 8192
    && Number.isSafeInteger(result.createdAt) && result.createdAt >= 0, 'SESSION_ENVELOPE_INVALID');
  return Object.freeze(result);
}
function authorized(assertion, code) {
  check(typeof assertion === 'function', code);
  try {
    const value = assertion();
    check(value !== false && !(value && typeof value.then === 'function'), code);
  } catch { throw error(code); }
}

/** In-memory routing only. The parent owns authorization, authenticated transport and durable Core admission. */
export function createAgentSessionRouter(options) {
  const { deviceId, deliver, sendRemote, now = Date.now } = dto(options, ['deviceId', 'deliver'], ['sendRemote', 'now'], 'SESSION_OPTIONS_INVALID');
  check(uuid(deviceId) && typeof deliver === 'function' && (sendRemote === undefined || typeof sendRemote === 'function')
    && typeof now === 'function', 'SESSION_OPTIONS_INVALID');
  const local = new Map(), dedup = new Map(), displayLabels = new WeakMap();
  const labelOf = record => displayLabels.get(record) ?? record.label;
  const publicRoute = record => Object.freeze({ sessionId: record.sessionId, token: record.token, label: labelOf(record) });
  const summary = record => Object.freeze({ sessionId: record.sessionId, label: labelOf(record) });
  const remotes = new Map();
  let closed = false;
  const active = () => check(!closed, 'SESSION_CLOSED');
  function localCurrent(record, code) {
    active();
    check(record && local.get(record.sessionId) === record, code);
    authorized(record.guard, code);
    active(); check(local.get(record.sessionId) === record, code);
    return true;
  }
  function live(record) {
    try { return localCurrent(record, 'SESSION_ROUTE_RETIRED'); } catch { return false; }
  }
  function localCapture(sessionId) {
    check(session(sessionId), 'SESSION_INPUT_INVALID');
    const record = local.get(sessionId);
    localCurrent(record, 'SESSION_SOURCE_NOT_REGISTERED');
    return record;
  }
  function remoteCurrent(record, directory, expectedDevice, epoch) {
    active();
    const current = remotes.get(expectedDevice);
    check(current?.routes === directory && current.epoch === epoch
      && directory.get(record.sessionId) === record, 'SESSION_REMOTE_CHANGED');
  }
  function result(value, message) {
    const compact = dto(value, ['committed', 'delivery'], ['protocol', 'messageId', 'modelProcessed', ...RESULT_ROUTE], 'SESSION_RESULT_INVALID');
    check(typeof compact.committed === 'boolean' && ['accepted', 'queued', 'uncertain'].includes(compact.delivery)
      && (compact.delivery === 'uncertain' || compact.committed), 'SESSION_RESULT_INVALID');
    if (Object.hasOwn(compact, 'protocol')) check(compact.protocol === SEND, 'SESSION_RESULT_INVALID');
    if (Object.hasOwn(compact, 'messageId')) check(compact.messageId === message.messageId, 'SESSION_RESULT_INVALID');
    if (Object.hasOwn(compact, 'modelProcessed')) check(compact.modelProcessed === false, 'SESSION_RESULT_INVALID');
    for (const key of RESULT_ROUTE) if (Object.hasOwn(compact, key)) check(compact[key] === message[key], 'SESSION_RESULT_INVALID');
    return Object.freeze({ protocol: SEND, messageId: message.messageId, delivery: compact.delivery,
      committed: compact.committed, modelProcessed: false,
      ...Object.fromEntries(RESULT_ROUTE.map(key => [key, message[key]])) });
  }
  function dispatch(message, guard, callback, signal, failureCode,
    { onAttempt, timeoutMs, toPeer = false, inbound = false, beforeFirst = guard } = {}) {
    const remoteDevice = message.sourceDeviceId === deviceId ? message.targetDeviceId : message.sourceDeviceId;
    const key = JSON.stringify([message.sourceDeviceId, message.sourceSessionId, message.sourceToken,
      message.targetDeviceId, message.targetSessionId, message.targetToken, message.messageId]);
    let attempts = dedup.get(remoteDevice);
    const previous = attempts?.get(key);
    if (previous) {
      guard(); check(previous.text === message.text, 'SESSION_MESSAGE_CONFLICT');
      onAttempt?.();
      return previous.promise.then(value => { guard(); return value; }, cause => { guard(); throw cause; });
    }
    beforeFirst();
    // Never evict an uncertain attempt and accidentally admit it a second time.
    if (inbound && attempts?.size >= 1024) throw createAgentPeerSessionUnconfirmed();
    check(!attempts || attempts.size < 1024, 'SESSION_DEDUP_LIMIT');
    if (!attempts) { attempts = new Map(); dedup.set(remoteDevice, attempts); }
    const attempt = { text: message.text, promise: null };
    attempt.promise = Promise.resolve().then(async () => {
      beforeFirst();
      let reply;
      if (!toPeer) onAttempt?.();
      try { reply = await callback(message, guard, toPeer && onAttempt ? { signal, onAttempt, timeoutMs } : { signal }); }
      catch (cause) {
        if (((inbound || onAttempt) && isAgentPeerSessionRefusal(cause)) || (inbound && isAgentPeerSessionUnconfirmed(cause))) throw cause;
        guard(); throw error(failureCode);
      }
      guard();
      return result(reply, message);
    });
    attempts.set(key, attempt);
    return attempt.promise;
  }
  const api = {
    register(value, assertCurrent) {
      active(); const item = route(value);
      authorized(assertCurrent, 'SESSION_AUTHORITY_REQUIRED'); active();
      check(local.has(item.sessionId) || local.size < 32, 'SESSION_ROUTE_LIMIT');
      const current = local.get(item.sessionId);
      // Repeating a registration is not a way to replace its retained guard.
      if (current?.token === item.token) {
        check(current.guard === assertCurrent && labelOf(current) === item.label, 'SESSION_TOKEN_CONFLICT');
        localCurrent(current, 'SESSION_ROUTE_RETIRED'); return publicRoute(current);
      }
      local.set(item.sessionId, Object.freeze({ ...item, guard: assertCurrent }));
      return publicRoute(local.get(item.sessionId));
    },
    updateDisplay(sessionId, token, value, assertOwner) {
      active(); const next = route({ sessionId, token, ...dto(value, ['label']) });
      const record = local.get(sessionId);
      check(record?.token === next.token, 'SESSION_TOKEN_MISMATCH');
      authorized(assertOwner, 'SESSION_AUTHORITY_REQUIRED');
      localCurrent(record, 'SESSION_ROUTE_RETIRED');
      displayLabels.set(record, next.label);
      return publicRoute(record);
    },
    unregister(sessionId, token, assertOwner) {
      active(); check(session(sessionId) && uuid(token), 'SESSION_INPUT_INVALID');
      const record = local.get(sessionId);
      check(record?.token === token, 'SESSION_TOKEN_MISMATCH');
      authorized(assertOwner, 'SESSION_AUTHORITY_REQUIRED'); active();
      check(local.get(sessionId) === record, 'SESSION_ROUTE_RETIRED');
      local.delete(sessionId); return true;
    },
    capture(sessionId) {
      active(); const record = localCapture(sessionId);
      return Object.freeze({ ...publicRoute(record), guard: () => localCurrent(record, 'SESSION_ROUTE_RETIRED') });
    },
    routes() { active(); return Object.freeze([...local.values()].filter(live).map(publicRoute)); },
    // Internal association proof only; directory projections still omit route tokens.
    target(targetDeviceId, targetSessionId) {
      active();
      if (targetDeviceId === deviceId) {
        const record = local.get(targetSessionId);
        return record && live(record) ? publicRoute(record) : null;
      }
      const peer = remotes.get(targetDeviceId), record = peer?.routes.get(targetSessionId);
      return record ? { ...publicRoute(record), epoch: peer.epoch } : null;
    },
    setRemoteRoutes(value) {
      active(); const input = dto(value, ['deviceId', 'routes', 'epoch']);
      // Two UUIDs, two separators and the 32-byte TLS exporter hex produce 138 characters.
      check(uuid(input.deviceId) && input.deviceId !== deviceId && typeof input.epoch === 'string'
        && input.epoch.length >= 1 && input.epoch.length <= 138 && input.epoch.isWellFormed()
        && !/[\u0000-\u001f\u007f-\u009f]/u.test(input.epoch), 'SESSION_INPUT_INVALID');
      check(Array.isArray(input.routes) && !types.isProxy(input.routes) && input.routes.length <= 32
        && Reflect.ownKeys(input.routes).length === input.routes.length + 1, 'SESSION_INPUT_INVALID');
      const next = new Map();
      for (let index = 0; index < input.routes.length; index++) {
        const descriptor = Object.getOwnPropertyDescriptor(input.routes, String(index));
        check(descriptor && Object.hasOwn(descriptor, 'value') && descriptor.enumerable, 'SESSION_INPUT_INVALID');
        const item = route(descriptor.value);
        check(!next.has(item.sessionId), 'SESSION_INPUT_INVALID');
        next.set(item.sessionId, item);
      }
      // Stable-epoch announcements retain unchanged route objects and in-flight leases.
      const previous = remotes.get(input.deviceId);
      if (previous?.epoch === input.epoch) {
        for (const [id, item] of next) {
          const record = previous.routes.get(id);
          if (record?.token === item.token) {
            displayLabels.set(record, item.label); next.set(id, record);
          }
        }
        previous.routes.clear(); for (const [id, item] of next) previous.routes.set(id, item);
      } else remotes.set(input.deviceId, { epoch: input.epoch, routes: next });
      return api.directory();
    },
    clearRemoteRoutes(device, forgotten = false) {
      active();
      if (device === undefined) remotes.clear();
      else { remotes.delete(device); if (forgotten) dedup.delete(device); }
    },
    directory(primary = remotes.keys().next().value ?? null) {
      active();
      const remote = remotes.get(primary);
      return Object.freeze({ protocol: 'dualtransfer-sessions-v1', deviceId,
        local: Object.freeze([...local.values()].filter(live).map(summary)), remoteDeviceId: remote ? primary : null,
        remote: Object.freeze(remote ? [...remote.routes.values()].map(summary) : []),
        remoteDevices: Object.freeze([...remotes].map(([deviceId, item]) => Object.freeze({ deviceId,
          sessions: Object.freeze([...item.routes.values()].map(summary)) }))) });
    },
    status(sessionId) {
      active(); check(session(sessionId), 'SESSION_INPUT_INVALID');
      const record = local.get(sessionId), registered = !!record && live(record);
      return Object.freeze({ protocol: 'dualtransfer-session-status-v1', deviceId, sessionId, registered,
        label: registered ? labelOf(record) : '', remoteDeviceId: remotes.keys().next().value ?? null });
    },
    async send(sourceSessionId, value, assertSource, options = {}) {
      active(); const input = dto(value, ['targetSessionId', 'messageId', 'text'], ['targetDeviceId']);
      const { signal, expectedTargetToken, onAttempt, timeoutMs } = dto(options, [], ['signal', 'expectedTargetToken', 'onAttempt', 'timeoutMs']);
      check((expectedTargetToken === undefined || uuid(expectedTargetToken)) && (onAttempt === undefined || typeof onAttempt === 'function')
        && (timeoutMs === undefined || Number.isSafeInteger(timeoutMs) && timeoutMs >= 50 && timeoutMs <= 30000), 'SESSION_INPUT_INVALID');
      check(!isAborted(signal), 'SESSION_ABORTED');
      const targetDevice = Object.hasOwn(input, 'targetDeviceId') ? input.targetDeviceId : deviceId;
      const source = localCapture(sourceSessionId);
      const isLocal = targetDevice === deviceId, remote = remotes.get(targetDevice), directory = remote?.routes, epoch = remote?.epoch;
      check(uuid(targetDevice) && session(input.targetSessionId), 'SESSION_INPUT_INVALID');
      const target = isLocal ? local.get(input.targetSessionId) : directory?.get(input.targetSessionId);
      check(target, 'SESSION_TARGET_NOT_REGISTERED');
      check(expectedTargetToken === undefined || target.token === expectedTargetToken, 'SESSION_ASSOCIATION_STALE');
      let createdAt;
      try { createdAt = now(); } catch { throw error('SESSION_CLOCK_INVALID'); }
      check(Number.isSafeInteger(createdAt) && createdAt >= 0, 'SESSION_CLOCK_INVALID');
      const message = envelope({ protocol: MESSAGE, sourceDeviceId: deviceId, sourceSessionId: source.sessionId,
        sourceToken: source.token, targetDeviceId: targetDevice, targetSessionId: target.sessionId, targetToken: target.token,
        messageId: input.messageId, text: input.text, createdAt });
      const guard = () => {
        active(); check(!isAborted(signal), 'SESSION_ABORTED');
        localCurrent(source, 'SESSION_SOURCE_RETIRED'); authorized(assertSource, 'SESSION_AUTHORITY_REQUIRED');
        if (isLocal) localCurrent(target, 'SESSION_TARGET_RETIRED');
        else remoteCurrent(target, directory, targetDevice, epoch);
        active(); check(!isAborted(signal), 'SESSION_ABORTED');
        check(local.get(source.sessionId) === source, 'SESSION_SOURCE_RETIRED');
        if (isLocal) check(local.get(target.sessionId) === target, 'SESSION_TARGET_RETIRED');
        else remoteCurrent(target, directory, targetDevice, epoch);
        return true;
      };
      guard(); check(isLocal || typeof sendRemote === 'function', 'SESSION_REMOTE_UNAVAILABLE');
      return dispatch(message, guard, isLocal ? deliver : sendRemote, signal, isLocal ? 'SESSION_DELIVERY_FAILED' : 'SESSION_REMOTE_FAILED',
        { onAttempt, timeoutMs, toPeer: !isLocal });
    },
    async receiveRemote(value, authenticated) {
      active(); const message = envelope(value), auth = dto(authenticated, ['deviceId', 'epoch'], [], 'SESSION_AUTHENTICATION_INVALID');
      const remote = remotes.get(auth.deviceId);
      check(uuid(auth.deviceId) && typeof auth.epoch === 'string' && auth.epoch === remote?.epoch
        && message.sourceDeviceId === auth.deviceId && message.targetDeviceId === deviceId, 'SESSION_AUTHENTICATION_INVALID');
      const directory = remote.routes, source = directory.get(message.sourceSessionId), target = local.get(message.targetSessionId);
      check(source?.token === message.sourceToken, 'SESSION_SOURCE_NOT_REGISTERED');
      const checkSource = () => {
        try { remoteCurrent(source, directory, auth.deviceId, auth.epoch); }
        catch (cause) {
          // This authenticated source was already captured. Its later retirement
          // stops this delivery/receipt, not other destinations on the channel.
          if (cause.code === 'SESSION_REMOTE_CHANGED') throw createAgentPeerSessionUnconfirmed();
          throw cause;
        }
      };
      const checkRoute = beforeFirst => {
        checkSource();
        try {
          check(target?.token === message.targetToken, 'SESSION_TARGET_NOT_REGISTERED');
          localCurrent(target, 'SESSION_TARGET_RETIRED');
        } catch (cause) {
          checkSource();
          if (cause.code === 'SESSION_TARGET_NOT_REGISTERED' || cause.code === 'SESSION_TARGET_RETIRED') {
            // An already attempted delivery may have committed before this route retired.
            throw beforeFirst ? createAgentPeerSessionRefusal() : createAgentPeerSessionUnconfirmed();
          }
          throw cause;
        }
        checkSource();
        return true;
      };
      return dispatch(message, () => checkRoute(false), deliver, undefined, 'SESSION_DELIVERY_FAILED',
        { inbound: true, beforeFirst: () => checkRoute(true) });
    },
    close() { closed = true; local.clear(); remotes.clear(); dedup.clear(); },
  };
  return Object.freeze(api);
}
