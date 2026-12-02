// The original runtime, including every Native/IO check, lives in this thread.
// worker_threads preserves process.pid and the Native helper's parent identity.
import { parentPort, workerData, isMainThread, MessagePort } from 'node:worker_threads';
import { randomUUID } from 'node:crypto';
import { createRuntimeOwnership } from './agent-runtime-ownership.mjs';

const PROTOCOL = 'dsh-owner-worker-v1';
const METHODS = new Set(['open', 'prepareDirectory', 'acquire', 'acquireExistingBinding', 'canAcquire', 'inspectBindingResume', 'inspectExistingBinding', 'transitionExistingBinding',
  'beginBarrier', 'fail', 'started', 'close', 'release', 'barrier.complete', 'barrier.fail']);
const ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const failure = code => Object.assign(new Error(code), { code });
const safeCode = error => typeof error?.code === 'string' && /^[A-Z][A-Z0-9_]{1,95}$/.test(error.code)
  ? error.code : 'OWNER_OPERATION_FAILED';

if (isMainThread || !parentPort || !object(workerData) || workerData.protocol !== PROTOCOL
  || !object(workerData.options) || !(workerData.port instanceof MessagePort)) throw failure('OWNER_WORKER_INPUT');
const port = workerData.port;
parentPort.close(); // The explicit port exposes EOF even while Native handles live.

// Do not accept a runtime URL, platform adapter or business callback over RPC.
const runtime = createRuntimeOwnership(workerData.options);
const releases = new Map();
const barriers = new Map();
let acceptedSeq = 0;
let serial = Promise.resolve();
let closing = false, closeQueued = false;

function projection() { return { snapshot: runtime.snapshot(), capacity: runtime.capacity() }; }
function fatal(error) {
  // A broken channel is not a request to drain or roll back the ownership set.
  queueMicrotask(() => { throw error; });
}
function validRequest(message) {
  if (!object(message) || message.protocol !== PROTOCOL || message.type !== 'request'
    || !Number.isSafeInteger(message.seq) || message.seq !== acceptedSeq + 1
    || !METHODS.has(message.method) || !Array.isArray(message.args) || closing || closeQueued) return false;
  const lengths = { open: 0, prepareDirectory: 1, acquire: 2, acquireExistingBinding: 3, canAcquire: 1, inspectBindingResume: 2, inspectExistingBinding: 2, transitionExistingBinding: 4,
    beginBarrier: 1, fail: 2, started: 0, close: 0, release: 1, 'barrier.complete': 1, 'barrier.fail': 2 };
  return message.args.length === lengths[message.method];
}
function token(map, id) {
  if (typeof id !== 'string' || !ID.test(id) || !map.has(id)) throw failure('OWNER_WORKER_TOKEN');
  return map.get(id);
}
async function dispatch(method, args) {
  switch (method) {
    case 'acquire': {
      // Main serializes once so toJSON, Buffer and omitted object fields retain
      // the original JSON contract rather than structured-clone semantics.
      const value = args[1] === undefined ? undefined : JSON.parse(args[1]);
      const release = await runtime.acquire(args[0], value);
      const leaseId = randomUUID();
      releases.set(leaseId, release);
      return { leaseId };
    }
    case 'acquireExistingBinding': {
      const value = args[2] === undefined ? undefined : JSON.parse(args[2]);
      const release = await runtime.acquireExistingBinding(args[0], args[1], value);
      const leaseId = randomUUID();
      releases.set(leaseId, release);
      return { leaseId };
    }
    case 'release': return await token(releases, args[0])();
    case 'beginBarrier': {
      const barrier = await runtime.beginBarrier(args[0]);
      const barrierId = randomUUID();
      barriers.set(barrierId, barrier);
      return { barrierId };
    }
    // Retain these opaque handles until close: the original closures decide
    // idempotence, including complete/fail calls crossing in the queue.
    case 'barrier.complete': return await token(barriers, args[0]).complete();
    case 'barrier.fail': return await token(barriers, args[0]).fail(args[1]);
    default: return await runtime[method](...args);
  }
}
async function handle(message) {
  let ok = true, value, error;
  try { value = await dispatch(message.method, message.args); }
  catch (cause) { ok = false; error = { code: safeCode(cause),
    stage: typeof cause?.stage === 'string' && /^[A-Za-z][A-Za-z0-9._:-]{0,95}$/.test(cause.stage)
      ? cause.stage : message.method }; }
  port.postMessage({ protocol: PROTOCOL, type: 'response', seq: message.seq,
    method: message.method, ok, value, ...(error && { error }), ...projection() });
  if (message.method === 'close' && ok) {
    // Only original close success closes the port. No terminate/process.exit:
    // Main also requires this Worker to finish naturally with exit code zero.
    closing = true;
    releases.clear(); barriers.clear();
    port.close();
  } else if (message.method === 'close') closeQueued = false;
}
port.on('message', message => {
  if (!validRequest(message)) { fatal(failure('OWNER_WORKER_PROTOCOL')); return; }
  acceptedSeq = message.seq;
  if (message.method === 'close') closeQueued = true;
  serial = serial.then(() => handle(message));
  serial.catch(fatal);
});
port.on('messageerror', () => fatal(failure('OWNER_WORKER_MESSAGE_ERROR')));
port.on('close', () => { if (!closing) fatal(failure('OWNER_WORKER_EOF')); });
port.postMessage({ protocol: PROTOCOL, type: 'ready', seq: 0, pid: process.pid, ...projection() });
