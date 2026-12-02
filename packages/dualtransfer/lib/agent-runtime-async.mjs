// Async transport only. The original runtime in the Worker remains authoritative.
import path from 'node:path';
import { Worker, MessageChannel, receiveMessageOnPort } from 'node:worker_threads';
import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { isBindingResumeQuery, bindingResumeProofMatchesQuery } from './agent-binding-format.mjs';
import { normalizeChannelRenewalGrant } from './agent-existing-binding-format.mjs';

const PROTOCOL = 'dsh-owner-worker-v1';
const RUNTIME_PROTOCOL = 'dsh-owner-set-v2';
const RESERVATIONS = Symbol.for('dsh.dualtransfer.runtime-owner-worker-reservations.v1');
const METHODS = new Set(['open', 'prepareDirectory', 'acquire', 'acquireExistingBinding', 'canAcquire', 'inspectBindingResume', 'inspectExistingBinding', 'transitionExistingBinding',
  'beginBarrier', 'fail', 'started', 'close', 'release', 'barrier.complete', 'barrier.fail']);
const PHASES = new Set(['unopened', 'initializing', 'starting', 'running', 'quiescing',
  'blocked', 'recovering', 'stopped', 'closed']);
const ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const CODE = /^[A-Z][A-Z0-9_]{1,95}$/;
const STAGE = /^[A-Za-z][A-Za-z0-9._:-]{0,95}$/;
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const failure = (code, stage = 'worker') => Object.assign(new Error(code), { code, stage });
const safeCode = (code, fallback = 'OWNER_RUNTIME_FAILED') => typeof code === 'string' && CODE.test(code) ? code : fallback;

function reservations() {
  if (!(globalThis[RESERVATIONS] instanceof Map)) {
    Object.defineProperty(globalThis, RESERVATIONS, { value: new Map() });
  }
  return globalThis[RESERVATIONS];
}
function validProjection(snapshot, capacity) {
  return object(snapshot) && snapshot.protocol === RUNTIME_PROTOCOL && PHASES.has(snapshot.phase)
    && (snapshot.errorCode === null || (typeof snapshot.errorCode === 'string' && CODE.test(snapshot.errorCode)))
    && ['guardHeld', 'childUncertain', 'recoverySupported', 'maintenanceRequired', 'existingBindingRecorded'].every(key => typeof snapshot[key] === 'boolean')
    && Number.isSafeInteger(snapshot.leases) && snapshot.leases >= 0 && snapshot.leases <= 128
    && object(capacity) && Number.isSafeInteger(capacity.entries) && capacity.entries >= 0 && capacity.entries <= 128
    && capacity.maxEntries === 128 && typeof capacity.memberSlotAvailable === 'boolean'
    && (capacity.journalBytes === null || (Number.isSafeInteger(capacity.journalBytes) && capacity.journalBytes >= 0))
    && capacity.maxJournalBytes === 4 * 1024 * 1024 && capacity.stopBudgetGuaranteed === false;
}
function exactRecord(value, keys) {
  if (!object(value) || types.isProxy(value)
    || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) return false;
  const own = Reflect.ownKeys(value);
  return own.length === keys.length && own.every(key => typeof key === 'string' && keys.includes(key)
    && Object.getOwnPropertyDescriptor(value, key)?.enumerable === true
    && Object.hasOwn(Object.getOwnPropertyDescriptor(value, key), 'value'));
}
function uint64(value, positive = false) {
  return typeof value === 'string' && /^(?:0|[1-9][0-9]{0,19})$/.test(value)
    && BigInt(value) <= 18446744073709551615n && (!positive || BigInt(value) > 0n);
}
function resumeIdentity(value) {
  if (exactRecord(value, ['dev', 'ino', 'birth'])) {
    return uint64(value.dev) && uint64(value.ino, true) && uint64(value.birth, true);
  }
  return exactRecord(value, ['dev', 'ino', 'birth', 'nodeDev', 'nodeIno', 'nodeBirth', 'nativeFileId'])
    && uint64(value.dev) && uint64(value.birth, true) && uint64(value.nodeDev)
    && uint64(value.nodeIno, true) && uint64(value.nodeBirth, true)
    && typeof value.nativeFileId === 'string' && /^[0-9a-f]{32}$/.test(value.nativeFileId)
    && value.nativeFileId !== '00000000000000000000000000000000' && value.ino === value.nativeFileId;
}
function resumeFile(value, limit, requireRaw) {
  const hasRaw = object(value) && !types.isProxy(value) && Object.hasOwn(value, 'raw');
  if (!exactRecord(value, hasRaw ? ['identity', 'bytes', 'sha256', 'raw'] : ['identity', 'bytes', 'sha256'])
    || (requireRaw && !hasRaw) || !resumeIdentity(value.identity)
    || !Number.isSafeInteger(value.bytes) || value.bytes < 1 || value.bytes > limit
    || typeof value.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(value.sha256)) return false;
  return !hasRaw || (typeof value.raw === 'string' && value.raw.isWellFormed()
    && Buffer.byteLength(value.raw, 'utf8') === value.bytes
    && createHash('sha256').update(value.raw, 'utf8').digest('hex') === value.sha256);
}
function resumeProof(value, requireRaw, query) {
  if (!bindingResumeProofMatchesQuery(value, query)
    || typeof value.rootId !== 'string' || !ID.test(value.rootId)
    || !resumeIdentity(value.directoryIdentity) || !resumeIdentity(value.bindingIdentity)
    || !resumeIdentity(value.coreIdentity) || !resumeFile(value.core, 32 * 1024 * 1024, requireRaw)
    || (value.cursor !== null && !resumeFile(value.cursor, 64 * 1024, requireRaw))) return false;
  const windows = Object.hasOwn(value.directoryIdentity, 'nativeFileId');
  return [value.bindingIdentity, value.coreIdentity, value.core.identity,
    ...(value.cursor === null ? [] : [value.cursor.identity])]
    .every(identity => Object.hasOwn(identity, 'nativeFileId') === windows);
}
function existingBindingValue(value, args, action) {
  if (action === undefined && object(value) && Object.hasOwn(value, 'record')) {
    if (!exactRecord(value, ['rootId', 'runId', 'revision', 'digest', 'record', 'file'])
      || ![value.rootId, value.runId].every(id => typeof id === 'string' && ID.test(id))
      || !Number.isSafeInteger(value.revision) || value.revision < 0
      || !exactRecord(value.file, ['identity', 'bytes', 'sha256']) || !resumeFile(value.file, 128 * 1024, false)
      || value.digest !== value.file.sha256 || !Array.isArray(args) || args.length !== 2
      || args[1] !== undefined && args[1] !== value.digest) return false;
    const row = value.record;
    if (row === null) return args[0] === undefined;
    return exactRecord(row, ['operationId', 'sessionId', 'bindingId', 'revision', 'localTargetToken', 'createdAt', 'updatedAt', 'expiresAt', 'state', 'errorCode'])
      && ID.test(row.operationId) && ID.test(row.bindingId)
      && typeof row.sessionId === 'string' && /^session-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(row.sessionId)
      && (args[0] === undefined || args[0] === row.sessionId) && row.revision === value.revision && row.revision > 0
      && typeof row.localTargetToken === 'string' && /^[0-9a-f]{64}$/.test(row.localTargetToken)
      && ['createdAt', 'updatedAt', 'expiresAt'].every(key => Number.isSafeInteger(row[key]) && row[key] >= 0)
      && row.updatedAt >= row.createdAt && row.expiresAt === row.createdAt + 120000
      && ['committed', 'retired'].includes(row.state) && row.errorCode === null;
  }
  if (!exactRecord(value, ['rootId', 'runId', 'revision', 'digest', 'grant', 'file'])
    || ![value.rootId, value.runId].every(id => typeof id === 'string' && ID.test(id))
    || !Number.isSafeInteger(value.revision) || value.revision < 1
    || typeof value.digest !== 'string' || !/^[0-9a-f]{64}$/.test(value.digest)
    || !exactRecord(value.file, ['identity', 'bytes', 'sha256']) || !resumeFile(value.file, 128 * 1024, false)
    || !Array.isArray(args) || args.length !== (action === undefined ? 2 : 4)
    || (args[0] !== undefined && typeof args[0] !== 'string')
    || (args[1] !== undefined && (typeof args[1] !== 'string' || !/^[0-9a-f]{64}$/.test(args[1])))) return false;
  try { normalizeChannelRenewalGrant(value.grant); } catch { return false; }
  if (value.grant.rootId !== value.rootId || (args[0] !== undefined && value.grant.originalSessionId !== args[0])) return false;
  if (action === undefined) return args[1] === undefined || value.digest === args[1];
  return ['resume', 'prepared', 'active', 'hold', 'stopping', 'stopped'].includes(action)
    && value.grant.phase === (action === 'resume' ? 'restoring' : action)
    && value.grant.ownerRunId === value.runId;
}
function validValue(method, value, snapshot, args) {
  if (method === 'inspectBindingResume') {
    if (!Array.isArray(args) || args.length !== 2 || !isBindingResumeQuery(args[0]) || !resumeProof(value, true, args[0])
      || (value.cursor !== null) !== args[0].cursor) return false;
    const expected = args[1];
    // Physical identity remapping remains the guarded Kernel's responsibility.
    return expected === undefined || (resumeProof(expected, false, args[0]) && expected.rootId === value.rootId
      && (expected.cursor !== null) === args[0].cursor
      && expected.core.bytes === value.core.bytes && expected.core.sha256 === value.core.sha256
      && (expected.cursor === null || (expected.cursor.bytes === value.cursor.bytes
        && expected.cursor.sha256 === value.cursor.sha256)));
  }
  if (method === 'inspectExistingBinding') return existingBindingValue(value, args);
  if (method === 'transitionExistingBinding') return existingBindingValue(value, args, args?.[2]);
  if (method === 'acquireExistingBinding') return exactRecord(value, ['leaseId']) && typeof value.leaseId === 'string' && ID.test(value.leaseId);
  if (method === 'acquire') return object(value) && typeof value.leaseId === 'string' && ID.test(value.leaseId);
  if (method === 'beginBarrier') return object(value) && typeof value.barrierId === 'string' && ID.test(value.barrierId);
  if (method === 'canAcquire') return typeof value === 'boolean';
  if (method === 'open') return object(value) && Object.keys(snapshot).every(key => value[key] === snapshot[key]);
  return value === undefined;
}

export function createRuntimeOwnership({ directory, legacyOrigin }, seams = {}) {
  if (typeof directory !== 'string' || !path.isAbsolute(directory) || directory.includes('\0')) throw failure('OWNER_DIRECTORY_INVALID');
  if (!object(seams) || Object.keys(seams).some(key => key !== 'Worker')
    || (seams.Worker !== undefined && typeof seams.Worker !== 'function')) throw failure('OWNER_WORKER_SEAM_INVALID');
  const WorkerConstructor = seams.Worker ?? Worker;
  const root = path.resolve(directory);
  // This is a process-local exclusion, not a substitute for the kernel guard.
  const key = process.platform === 'win32' ? root.toLowerCase() : root;
  const mine = {};
  const queue = [];
  const terminalListeners = new Map();
  let worker = null, port = null, ready = false, active = null;
  let sequence = 0, retiredSeq = 0;
  let terminal = null, authorityFailure = null, localDiagnostic = null;
  let closing = false, closed = false, closePromise = null, closeAck = null;
  let workerExited = false;
  let knownSnapshot = Object.freeze({ protocol: RUNTIME_PROTOCOL, phase: 'unopened', errorCode: null,
    guardHeld: false, leases: 0, childUncertain: false, recoverySupported: false, maintenanceRequired: false,
    existingBindingRecorded: false });
  let knownCapacity = Object.freeze({ entries: 0, maxEntries: 128, memberSlotAvailable: false,
    journalBytes: null, maxJournalBytes: 4 * 1024 * 1024, stopBudgetGuaranteed: false });

  const busy = () => !!active || queue.length > 0 || !!closeAck;
  function snapshot() {
    if (closed) return knownSnapshot;
    if (terminal || authorityFailure || localDiagnostic) return Object.freeze({ ...knownSnapshot, phase: 'blocked',
      errorCode: terminal?.code ?? localDiagnostic ?? authorityFailure.code, childUncertain: !!terminal || knownSnapshot.childUncertain,
      recoverySupported: false, maintenanceRequired: true });
    // A last-known running/closed value is not dispatch or close confirmation.
    if ((busy() || closing) && ['running', 'closed'].includes(knownSnapshot.phase)) {
      return Object.freeze({ ...knownSnapshot, phase: 'quiescing' });
    }
    return knownSnapshot;
  }
  function capacity() {
    return busy() || closing || terminal || authorityFailure || localDiagnostic || closed
      ? Object.freeze({ ...knownCapacity, memberSlotAvailable: false }) : knownCapacity;
  }
  function healthCode() {
    return localDiagnostic ?? knownSnapshot.errorCode
      ?? (knownSnapshot.childUncertain ? 'OWNER_CHILD_UNCERTAIN'
        : knownSnapshot.phase === 'blocked' || knownSnapshot.maintenanceRequired ? 'OWNER_RUNTIME_BLOCKED' : null);
  }
  function assertHealthy() {
    // This only rejects known invalidation. Unopened/idle is not fresh proof.
    if (authorityFailure || terminal) throw authorityFailure ?? terminal;
    const code = healthCode();
    if (code) throw failure(code, 'runtime');
    if (closed || workerExited || knownSnapshot.phase === 'closed') throw failure('OWNER_CAPABILITY_REVOKED');
  }
  function notifyListener(entry) {
    if (!authorityFailure || entry.notified || terminalListeners.get(entry.listener) !== entry) return;
    entry.notified = true;
    try { Promise.resolve(entry.listener(authorityFailure)).catch(() => {}); }
    catch {} // A listener cannot keep other consumers authoritative.
  }
  function signalAuthorityLoss(error) {
    if (authorityFailure) return;
    authorityFailure = Object.freeze(error); // Seal before any synchronous callback.
    for (const entry of [...terminalListeners.values()]) notifyListener(entry);
  }
  function signalKnownFailure(stage = 'runtime') {
    const code = healthCode();
    if (code) signalAuthorityLoss(failure(code, typeof stage === 'string' && STAGE.test(stage) ? stage : 'runtime'));
  }
  function onTerminal(listener) {
    if (typeof listener !== 'function') throw new TypeError('OWNER_TERMINAL_LISTENER_INVALID');
    let entry = terminalListeners.get(listener);
    if (!entry) {
      entry = { listener, notified: false, unsubscribe: () => {
        if (terminalListeners.get(listener) === entry) terminalListeners.delete(listener);
      } };
      terminalListeners.set(listener, entry);
    }
    notifyListener(entry); // Late subscriptions replay synchronously, once.
    return entry.unsubscribe;
  }
  function idle() {
    // Idle ownership must not keep an otherwise exiting Host alive. Pending RPC
    // (including close ACK -> exit) stays referenced, with no new total deadline.
    if (!busy()) { port?.unref(); worker?.unref?.(); }
  }
  function unknown(error) {
    if (closed || terminal) return;
    terminal = Object.freeze(error);
    const pending = [...queue]; queue.length = 0;
    if (active) pending.unshift(active);
    if (closeAck) pending.push(closeAck);
    active = null; closeAck = null;
    for (const item of pending) item.reject(terminal);
    // Keep reservation and all evidence. Neither error nor EOF proves exit,
    // and an exit/terminate never substitutes for original runtime.close().
    signalAuthorityLoss(terminal);
    idle();
  }
  function onMessage(message) {
    if (terminal || closed) return;
    if (!object(message) || message.protocol !== PROTOCOL
      || !validProjection(message.snapshot, message.capacity)) {
      unknown(failure('OWNER_WORKER_PROTOCOL')); return;
    }
    if (message.type === 'ready') {
      if (ready || message.seq !== 0 || message.pid !== process.pid || active || retiredSeq !== 0) {
        unknown(failure('OWNER_WORKER_PROTOCOL')); return;
      }
      ready = true;
      knownSnapshot = Object.freeze({ ...message.snapshot });
      knownCapacity = Object.freeze({ ...message.capacity });
      signalKnownFailure();
      pump(); return;
    }
    if (message.type !== 'response' || !Number.isSafeInteger(message.seq)
      || !active || message.seq <= retiredSeq || message.seq !== active.seq
      || !METHODS.has(message.method) || message.method !== active.method || typeof message.ok !== 'boolean'
      || (message.ok ? !validValue(message.method, message.value, message.snapshot, active.args)
        : !object(message.error) || typeof message.error.code !== 'string' || !CODE.test(message.error.code)
          || typeof message.error.stage !== 'string' || !STAGE.test(message.error.stage))) {
      unknown(failure('OWNER_WORKER_PROTOCOL')); return;
    }
    const item = active;
    active = null; retiredSeq = message.seq;
    knownSnapshot = Object.freeze({ ...message.snapshot });
    knownCapacity = Object.freeze({ ...message.capacity });
    if (item.method === 'close' && message.ok) {
      if (knownSnapshot.phase !== 'closed' || knownSnapshot.guardHeld || knownSnapshot.childUncertain) {
        item.reject(failure('OWNER_WORKER_CLOSE_UNKNOWN'));
        unknown(failure('OWNER_WORKER_CLOSE_UNKNOWN')); return;
      }
      closeAck = item;
      signalKnownFailure(); // A clean close itself is not an authority-loss event.
      // Do not resolve until the separate Worker exit event confirms code 0.
      return;
    }
    if (message.ok) item.resolve(message.value);
    else {
      if (item.method === 'close') localDiagnostic ??= message.error.code;
      item.reject(failure(message.error.code, message.error.stage));
    }
    signalKnownFailure(message.error?.stage);
    pump();
  }
  function onExit(code) {
    workerExited = true;
    if (terminal || closed) return;
    // 'exit' and a transferred MessagePort use different event channels. Drain
    // posted responses before judging exit, but never synthesize a close ACK.
    if (code === 0) {
      let received;
      while ((received = receiveMessageOnPort(port))) onMessage(received.message);
      if (terminal) return;
    }
    if (code !== 0 || !closeAck || active || queue.length) {
      unknown(failure('OWNER_WORKER_EXIT_UNKNOWN')); return;
    }
    const item = closeAck; closeAck = null;
    closed = true; closing = false;
    if (reservations().get(key) !== mine) {
      closed = false; item.reject(failure('OWNER_WORKER_RESERVATION_LOST'));
      unknown(failure('OWNER_WORKER_RESERVATION_LOST')); return;
    }
    reservations().delete(key); // Only original close + natural exit 0 releases.
    port.close();
    item.resolve();
  }
  function ensureWorker() {
    if (worker) return;
    const owners = reservations();
    if (owners.has(key) && owners.get(key) !== mine) throw failure('OWNER_SET_ACTIVE');
    owners.set(key, mine);
    const channel = new MessageChannel();
    port = channel.port1;
    port.on('message', onMessage);
    port.on('messageerror', () => unknown(failure('OWNER_WORKER_MESSAGE_ERROR')));
    port.on('close', () => {
      if (!closed && !closeAck) unknown(failure('OWNER_WORKER_EOF'));
    });
    try {
      // Fixed internal bootstrap works with both inherited commonjs/module input
      // types. Omit execArgv: Node filters process-global flags while preserving
      // its legal permission/loader inheritance; neither [] nor a denylist does.
      const workerUrl = new URL('./agent-runtime-worker.mjs', import.meta.url).href;
      const bootstrap = `import(${JSON.stringify(workerUrl)}).catch(error => process.nextTick(() => { throw error; }));`;
      worker = new WorkerConstructor(bootstrap, {
        eval: true,
        workerData: { protocol: PROTOCOL, options: { directory: root, legacyOrigin }, port: channel.port2 },
        transferList: [channel.port2],
      });
      if (!worker || typeof worker.on !== 'function') throw failure('OWNER_WORKER_CONSTRUCTOR');
      worker.on('error', () => unknown(failure('OWNER_WORKER_ERROR')));
      worker.on('messageerror', () => unknown(failure('OWNER_WORKER_MESSAGE_ERROR')));
      worker.on('exit', onExit);
    } catch (error) {
      // Constructor failure is retained as unknown; no guessed reservation rollback.
      channel.port2.close();
      throw error;
    }
  }
  function pump() {
    if (terminal || closed || workerExited || active || closeAck) return;
    if (!queue.length) { idle(); return; }
    try {
      ensureWorker();
      port.ref(); worker.ref?.();
      if (!ready) return;
      active = queue.shift();
      port.postMessage({ protocol: PROTOCOL, type: 'request', seq: active.seq,
        method: active.method, args: active.args });
    } catch (error) { unknown(failure(safeCode(error?.code, 'OWNER_WORKER_SEND_UNKNOWN'))); }
  }
  function request(method, args, duringClose = false) {
    if (terminal) return Promise.reject(terminal);
    if (closed || workerExited) return Promise.reject(failure('OWNER_CAPABILITY_REVOKED'));
    if (closing && !duringClose) return Promise.reject(failure('OWNER_CLOSE_PENDING'));
    const promise = new Promise((resolve, reject) => {
      queue.push({ method, args, seq: ++sequence, resolve, reject });
    });
    pump();
    return promise;
  }
  function noteFailure(code) { localDiagnostic ??= safeCode(code); }
  function fail(code, stage = 'runtime') {
    noteFailure(code); // Synchronous conservative projection, before enqueue/await.
    const pending = request('fail', [code, stage]);
    // Enqueue before callbacks so listener reentrancy cannot overtake this fail.
    // Known loss does not seal the transport: the original fail still needs ACK.
    signalKnownFailure(stage);
    return pending;
  }
  async function acquire(file, value) {
    const serialized = JSON.stringify(value);
    const { leaseId } = await request('acquire', [file, serialized]);
    let releasePromise;
    return () => {
      // Admission rejected before RPC is not an attempted release. A caller
      // may explicitly clean up after close's live-lease preflight rejects.
      if (!releasePromise && closing) return request('release', [leaseId]);
      return releasePromise ??= request('release', [leaseId]);
    };
  }
  async function acquireExistingBinding(query, expectedDigest, value) {
    const serialized = JSON.stringify(value);
    const { leaseId } = await request('acquireExistingBinding', [query, expectedDigest, serialized]);
    let releasePromise;
    return () => {
      if (!releasePromise && closing) return request('release', [leaseId]);
      return releasePromise ??= request('release', [leaseId]);
    };
  }
  async function beginBarrier(stage) {
    const { barrierId } = await request('beginBarrier', [stage]);
    return Object.freeze({
      // Every call reaches the original closure: complete retains its fresh
      // capability check, and fail after completion remains the original noop.
      complete: () => request('barrier.complete', [barrierId]),
      fail: (code = 'OWNER_DRAIN_FAILED') => request('barrier.fail', [barrierId, code]),
    });
  }
  function close() {
    if (closed) return closePromise ?? Promise.resolve();
    if (closePromise) return closePromise;
    closing = true;
    closePromise = request('close', [], true).catch(error => {
      // A caller may explicitly try again after cleanup of a rejected close.
      // There is no automatic retry, rollback, terminate, or early resolution.
      closing = false; closePromise = null;
      throw error;
    });
    return closePromise;
  }
  return Object.freeze({ open: () => request('open', []),
    prepareDirectory: file => request('prepareDirectory', [file]), acquire, acquireExistingBinding,
    inspectBindingResume: (query, expectedProof) => request('inspectBindingResume', [query, expectedProof]),
    inspectExistingBinding: (sessionId, expectedDigest) => request('inspectExistingBinding', [sessionId, expectedDigest]),
    transitionExistingBinding: (sessionId, expectedDigest, action, errorCode = null) =>
      request('transitionExistingBinding', [sessionId, expectedDigest, action, errorCode]),
    canAcquire: file => request('canAcquire', [file]), beginBarrier, fail,
    started: () => request('started', []), close, snapshot, capacity, assertHealthy, onTerminal });
}
