import path from 'node:path';
import fs from 'node:fs/promises';
import { createFeedbackPreview } from './feedback-preview.mjs';
import { networkInterfaces, hostname, platform } from 'node:os';
import manifest from '../package.json' with { type: 'json' };
import { createLanDiscovery } from './lan-discovery.mjs';
import { isIPv4 } from 'node:net';
import { randomUUID } from 'node:crypto';
import { types } from 'node:util';
import { failure, safeDirectory } from './private-fs.mjs';
import { verifySourceContract } from './source-contract.mjs';
import { createAgentNodeProvider, getAgentNodeProviderErrorCode } from './agent-node-provider.mjs';
import { createAgentPeerTransport, isAgentPeerExistingScopeUnavailable } from './agent-peer-transport.mjs';
import { readAgentPeerPairingSummary } from './agent-peer-identity.mjs';
import { createAgentHostBinding, isAgentHostRetryableReadError } from './agent-host-binding.mjs';
import { createAgentSessionHost } from './agent-session-host.mjs';
import { sessionHistoryPage } from './agent-session-history.mjs';
import { createRuntimeOwnership } from './agent-runtime-async.mjs';
import { beginRuntimeBarrierAsync, failRuntimeBarrierAsync, createFailureLatch, brandAgentFailure, getAgentFailureDetails, safeFailureCode } from './agent-failure.mjs';

const SESSION = /^session-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$(?![\s\S])/u;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$(?![\s\S])/u;
const CODE_REQUEST_MS = 20000, MAX_CODE_REQUESTS = 64;
const MESSAGE_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$(?![\s\S])/u;
const SCOPE_KEYS = Object.freeze(['pairingId', 'generation', 'localDeviceId', 'peerDeviceId', 'localTargetToken', 'peerTargetToken']);
const OWNER_DATA_ACTIONS = new Set(['history', 'replyPolicy', 'setReplyPolicy', 'approveReply', 'denyReply', 'clearHistory']);
const BINDING_STAGES = new Set(['queued', 'acquiring-owner', 'draining-previous', 'resolving-agent', 'persisting-session',
  'opening-core', 'registering-tools', 'initializing-reader', 'committing-binding', 'publishing-readiness',
  'waiting-peer', 'ready', 'failed', 'retired']);
const drainFailureDetails = new WeakMap();
const sameScope = (a, b) => a === null || b === null ? a === b : SCOPE_KEYS.every(key => a[key] === b[key]);
const C6_DATA_ERRORS = new Set(['AGENT_RECEIPT_BATCH_INVALID', 'AGENT_RECEIPT_CONFLICT', 'AGENT_RECEIPT_RESERVED',
  'AGENT_HISTORY_CLEAR_INVALID', 'AGENT_HISTORY_VIEW_UNAVAILABLE', 'AGENT_HISTORY_VIEW_FULL', 'AGENT_HISTORY_VIEW_STALE']);
function code(error) {
  const branded = getAgentNodeProviderErrorCode(error);
  if (C6_DATA_ERRORS.has(branded)) return branded;
  const value = error?.code;
  // Reject forged or future leaf names in these new families; a prefix is not a public allowlist.
  if (typeof value === 'string' && (value.startsWith('AGENT_RECEIPT_') || value.startsWith('AGENT_HISTORY_CLEAR_')
    || value.startsWith('AGENT_HISTORY_VIEW_'))) return 'AGENT_OPERATION_FAILED';
  return /^[A-Z][A-Z0-9_]{0,63}$(?![\s\S])/u.test(value ?? '') ? value : 'AGENT_OPERATION_FAILED';
}
function record(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || types.isProxy(value)
    || Reflect.ownKeys(value).length !== keys.length || keys.some(key => {
      const d = Object.getOwnPropertyDescriptor(value, key); return !d || !Object.hasOwn(d, 'value');
    })) throw failure('INVALID_INPUT');
}
function check(assert) { if (typeof assert !== 'function' || assert() !== true) throw failure('INVALID_CONTEXT'); }
const select = (value, keys) => Object.fromEntries(keys.filter(key => Object.hasOwn(value ?? {}, key)).map(key => [key, value[key]]));

// Read only this package's own manifest, on an explicit feedback request.
// The imported manifest above is the separately reported loaded version.
async function readOwnDiskVersion() {
  let handle;
  try {
    handle = await fs.open(new URL('../package.json', import.meta.url), 'r');
    const buffer = Buffer.alloc(65537);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    if (bytesRead > 65536) return 'unknown';
    const value = JSON.parse(buffer.subarray(0, bytesRead).toString('utf8'));
    return typeof value.version === 'string' ? value.version : 'unknown';
  } catch { return 'unknown'; }
  finally { await handle?.close().catch(() => {}); }
}

/** One explicitly started, new Agent-only lifecycle. No legacy runtime or root is adopted. */
export function createAgentOnlyController({ ctx, defineTool, createUserMessage, Session, SessionId }, seams = {}) {
  const makePeer = seams.createTransport ?? createAgentPeerTransport;
  const makeProvider = seams.createProvider ?? createAgentNodeProvider;
  const makeBinding = seams.createBinding ?? createAgentHostBinding;
  const makeSessionHost = seams.createSessionHost ?? createAgentSessionHost;
  const validateSource = seams.verifySourceContract ?? (() => verifySourceContract({ createUserMessage, Session, SessionId }));
  const makeOwnership = seams.createRuntimeOwnership ?? createRuntimeOwnership;
  const failures = createFailureLatch();
  const timers = seams.timers ?? { setInterval, clearInterval };
  const readInterfaces = seams.networkInterfaces ?? networkInterfaces;
  const makeDiscovery = seams.createDiscovery ?? createLanDiscovery;
  const machineName = seams.hostname ?? hostname, machinePlatform = seams.platform ?? platform;
  const noEndpoint = Object.freeze({ listening: false, port: null, addresses: Object.freeze([]) });
  let phase = 'off', closed = false, errorCode = null, release = null;
  let peer = null, provider = null, binding = null, starting = null, stopping = null, interval = null, discovery = null;
  let tickTail = Promise.resolve(), lifecycle = 0, tickPending = false, bindingOperationId = null;
  let sessionHost = null, existingBinding = null, targetDisplayErrorCode = null;
  let disposePromise = null, drainDiagnostic = null, stopAttempt = null, runtime = null, runtimeOpened = false, runtimeOpenStarted = false;
  let ownershipError = null, unsubscribeOwnership = null;
  const readinessRetirements = new Set(), codeRequests = new Map();
  const pairingCodeScope = randomUUID();
  // Only the Host receives this view. Each withdrawal gets a single-call
  // capability; external owner operations still close immediately.
  function hostTransport(transport) {
    return Object.freeze({ ...transport,
      setTargetReadiness(value, authorization) {
        if (value?.ready !== false || value.localTargetToken !== null) return transport.setTargetReadiness(value, authorization);
        let active = true;
        const retirementOwner = () => {
          if (!active || peer !== transport) return false;
          active = false;
          return authorization() === true;
        };
        readinessRetirements.add(retirementOwner);
        try { return transport.setTargetReadiness({ ready: false, localTargetToken: null }, retirementOwner); }
        finally { active = false; readinessRetirements.delete(retirementOwner); }
      },
    });
  }
  function failedDrain(stages) {
    // Only locally selected, bounded stage names leave this boundary; never child messages, paths or causes.
    drainDiagnostic = Object.freeze({ protocol: 'agent-drain-v1', lifecycle, stages: Object.freeze([...stages]) });
    const error = failure('AGENT_DRAIN_FAILED');
    error.message = `AGENT_DRAIN_FAILED:${stages.join(',')}`;
    drainFailureDetails.set(error, drainDiagnostic);
    return brandAgentFailure(error, { rootCause: failures.snapshot(), drain: drainDiagnostic });
  }
  function assertOpen(assert) { if (closed) throw failure('AGENT_CONTROLLER_CLOSED'); check(assert); }
  // This is a synchronous authority withdrawal, not a physical retirement.
  // Unknown Native effects/handles stay owned; no close, journal, flush or release.
  function ownershipStartupStage(error, stage) {
    return stage === 'ownership-open' && error?.stage === 'startup-recovery' ? 'startup-recovery' : stage;
  }
  function invalidateOwnership(error, startupStage = 'ownership-open') {
    if (ownershipError) return;
    ownershipError = error instanceof Error ? error : failure('AGENT_OWNERSHIP_CAPABILITY_REQUIRED');
    const duringStartup = phase === 'starting' || (runtimeOpenStarted && !runtimeOpened);
    phase = 'failed'; errorCode = code(ownershipError); lifecycle++;
    failures.capture(ownershipError, { stage: duringStartup ? ownershipStartupStage(ownershipError, startupStage) : 'ownership-terminal',
      origin: 'ownership', lifecycle: duringStartup ? 'start' : 'bind' });
    try { binding?.invalidate(ownershipError); } catch {}
    try { sessionHost?.invalidate(ownershipError); } catch {}
  }
  function assertRuntimeAuthority(startupStage) {
    if (ownershipError) throw ownershipError;
    if (!runtime || typeof runtime.assertHealthy !== 'function') {
      invalidateOwnership(failure('AGENT_OWNERSHIP_CAPABILITY_REQUIRED'), startupStage); throw ownershipError;
    }
    try {
      const healthy = runtime.assertHealthy();
      if (healthy !== undefined && healthy !== true) {
        if (types.isPromise(healthy)) healthy.catch(() => {});
        throw failure('AGENT_OWNERSHIP_CAPABILITY_REQUIRED');
      }
    } catch (error) { invalidateOwnership(error, startupStage); throw ownershipError; }
  }
  function observeOwnership() {
    if (ownershipError) return false;
    if (!runtime || !['starting', 'running'].includes(phase)) return true;
    try { assertRuntimeAuthority(); return true; } catch { return false; }
  }
  function detachOwnershipObserver() {
    const unsubscribe = unsubscribeOwnership; unsubscribeOwnership = null;
    try { unsubscribe?.(); } catch {}
  }
  function localEndpoint(transport) {
    const ticket = lifecycle, port = transport?.port;
    const current = () => !closed && phase === 'running' && ticket === lifecycle;
    if (!current() || transport?.listening !== true || !Number.isInteger(port) || port < 1 || port > 65535) return noEndpoint;
    const addresses = [], seen = new Set();
    try {
      const interfaces = readInterfaces();
      if (interfaces && typeof interfaces === 'object' && !Array.isArray(interfaces) && !types.isProxy(interfaces)) {
        // OS metadata only: cap interfaces, entries per interface and returned IPv4s.
        outer: for (const interfaceName of Object.keys(interfaces).slice(0, 64)) {
          if (interfaceName.length > 80 || interfaceName !== interfaceName.trim()
            || !/^[\p{L}\p{M}\p{N}_.:() @#+-]+$(?![\s\S])/u.test(interfaceName)) continue;
          const entries = Object.getOwnPropertyDescriptor(interfaces, interfaceName)?.value;
          if (!Array.isArray(entries) || types.isProxy(entries)) continue;
          for (let index = 0; index < Math.min(entries.length, 32); index++) {
            const item = Object.getOwnPropertyDescriptor(entries, String(index))?.value;
            if (!item || typeof item !== 'object' || types.isProxy(item)) continue;
            const fields = Object.getOwnPropertyDescriptors(item), address = fields.address?.value, family = fields.family?.value;
            if (fields.internal?.value !== false || (family !== 'IPv4' && family !== 4) || typeof address !== 'string' || !isIPv4(address)) continue;
            const first = Number(address.split('.')[0]);
            if (first === 0 || first === 127 || first >= 224 || seen.has(address)) continue;
            seen.add(address); addresses.push(Object.freeze({ address, interfaceName }));
            if (addresses.length === 16) break outer;
          }
        }
      }
    } catch { addresses.length = 0; } // Enumeration failure never invents an address or leaks OS errors.
    if (!current()) return noEndpoint;
    return Object.freeze({ listening: true, port, addresses: Object.freeze(addresses) });
  }
  function snapshot(sessionId, operationId, observed, assert) {
    const healthy = observeOwnership();
    const p = provider?.snapshot() ?? { phase: 'off', listening: false };
    const observedTransport = peer?.snapshot();
    let transport = observedTransport ? { ...observedTransport, pairingKnown: Boolean(observedTransport.deviceId) }
      : { phase: 'off', paired: false, connected: false, pairingKnown: false };
    if (!transport.pairingKnown) {
      try {
        const saved = readAgentPeerPairingSummary({ directory: path.join(directory(), 'peer', 'identity') });
        transport = { ...transport, ...saved };
      } catch {
        transport = { ...transport, pairingKnown: false, pairingErrorCode: 'AGENT_IDENTITY_STATUS_UNAVAILABLE' };
      }
    }
    const t = healthy ? transport : { ...transport, localReady: false, peerReady: false, ready: false };
    const endpoint = localEndpoint(t);
    const local = healthy && binding ? binding.status() : { bound: false, dispatchReady: false };
    const sameOwner = sessionId === undefined || local.sessionId === sessionId;
    const selected = operationId ?? (sameOwner ? local.operationId ?? bindingOperationId : null);
    const operation = healthy ? observed ?? (binding && selected ? sessionId === undefined
      ? binding.query({ operationId: selected }) : binding.queryForSession({ sessionId, operationId: selected }, assert) : null) : null;
    if (operation && operation.operationId !== selected) throw failure('OPERATION_ID_MISMATCH');
    // Querying A never changes the global selector or borrows B's live READY.
    const active = healthy && !closed && !stopping && phase === 'running' && sameOwner
      && local.bound === true && local.operationId === selected && operation?.localReady === true;
    const stageOwned = typeof selected === 'string' && selected === operation?.bindingStageOperationId
      && BINDING_STAGES.has(operation.bindingStage);
    const b = { status: 'unconfirmed', ...operation, bound: active, localReady: active && local.localReady === true,
      dispatchReady: active && local.dispatchReady === true && operation?.status === 'confirmed' && operation.dispatchReady === true,
      // Stage is a current-operation observation, never another source of readiness or authority.
      bindingStage: stageOwned ? operation.bindingStage : null,
      bindingStageOperationId: stageOwned ? selected : null,
      resourceErrorCode: operation?.resourceErrorCode ?? null,
      rootCause: operation?.rootCause ?? null };
    const pairings = Array.isArray(t.pendingPairings) ? t.pendingPairings.map(item => select(item,
      ['pairingId', 'localApproved', 'peerApproved', 'expiresAt'])) : [];
    const canContinueStop = healthy && !closed && phase === 'stopping' && stopAttempt && stopAttempt.session.id === sessionId
      && ctx.agents?.get(sessionId) === stopAttempt.agent && ctx.sessions?.get(sessionId) === stopAttempt.session
      && stopAttempt.agent.session === stopAttempt.session;
    return { protocol: 'agent-only-v1', agentOnly: true, phase, pairingCodeSupported: 3, pairingCodeScope,
      ...(canContinueStop ? { stopId: stopAttempt.id } : {}),
      errorCode: errorCode ?? existingBinding?.errorCode ?? null, drain: drainDiagnostic,
      rootCause: failures.snapshot() ?? operation?.rootCause ?? null, localEndpoint: endpoint,
      provider: select(p, ['phase', 'listening', 'port', 'leaseHeld', 'errorCode']),
      peer: { ...select(t, ['phase', 'state', 'listening', 'port', 'deviceId', 'paired', 'pairingKnown', 'pairingErrorCode', 'connected', 'peerDeviceId', 'pairingId',
        'localReady', 'peerReady', 'ready', 'pendingPairingId', 'pendingExpiresAt', 'pendingFingerprint', 'peerFingerprint', 'invitationPending', 'generation', 'authorityVersion', 'lastErrorCode']),
        ...(Array.isArray(t.devices) ? { devices: t.devices.map(item => ({ ...select(item, ['deviceId', 'pairingId', 'generation']),
          connected: healthy && phase === 'running' && item.connected === true,
          sessionMultiplex: healthy && phase === 'running' && item.sessionMultiplex === true })),
        pairingAvailable: healthy && phase === 'running' && t.pairingAvailable === true } : {}),
        ...(healthy && phase === 'running' && t.nearbyPairing ? { nearbyPairing: select(t.nearbyPairing, ['pairingId', 'code', 'role', 'localApproved']) } : {}),
        pendingPairings: pairings },
      binding: select(b, ['protocol', 'operationId', 'status', 'phase', 'bound', 'localReady', 'dispatchReady', 'changed', 'errorCode', 'updatedAt', 'expiresAt',
        'bindingStage', 'bindingStageOperationId', 'resourceErrorCode', 'rootCause']) };
  }
  function directory() {
    const profile = ctx.get?.('profileContext');
    if (!profile || typeof profile.dir !== 'string' || !path.isAbsolute(profile.dir)
      || path.resolve(profile.dir) === path.parse(path.resolve(profile.dir)).root
      || path.resolve(profile.patchPath ?? '') !== path.join(path.resolve(profile.dir), 'cordis.patch.yml')) throw failure('AGENT_PROFILE_AUTHORITY_REQUIRED');
    return path.join(path.resolve(profile.dir), 'agent-only-v1');
  }
  function context() {
    if (!observeOwnership() || phase !== 'running' || !binding) return { scope: null, localReady: false, peerReady: false, authorityVersion: lifecycle };
    return binding.getContext();
  }
  // Process-local attestation only. No JSON field or target token proves Session authority.
  function ownerSession() {
    if (!observeOwnership() || closed || phase !== 'running' || !binding) return null;
    const local = binding.status();
    return local.bound === true && local.localReady === true && typeof local.sessionId === 'string'
      && SESSION.test(local.sessionId) ? local.sessionId : null;
  }
  function targetDisplayLocal() {
    if (!observeOwnership() || closed || phase !== 'running') return null;
    const local = binding?.status(), info = peer?.snapshot();
    if (local?.bound !== true || local.localReady !== true || !SESSION.test(local.sessionId || '') || !UUID.test(info?.deviceId || '')) return null;
    const agent = ctx.agents?.get(local.sessionId), session = ctx.sessions?.get(local.sessionId);
    if (!session || session.id !== local.sessionId || agent?.id !== local.sessionId || agent.session !== session) return null;
    let label = ctx.get?.('sessionTitle')?.get(session)?.title;
    label = typeof label === 'string' ? label.replace(/[\u0000-\u001f\u007f-\u009f]/gu, ' ').replace(/\s+/gu, ' ').trim().slice(0, 80) : '';
    if (/[\uD800-\uDBFF]$/u.test(label)) label = label.slice(0, -1);
    return { deviceId: info.deviceId, sessionId: local.sessionId, label };
  }
  function targetDisplayDirectory() {
    const info = peer?.snapshot(), active = observeOwnership() && !closed && phase === 'running';
    return { local: active ? targetDisplayLocal() : null,
      remote: active && info?.connected === true && info.peerReady === true && info.targetDisplaySupported === true && info.peerTargetDisplay
        ? { deviceId: info.peerDeviceId, sessionId: info.peerTargetDisplay.sessionId, label: info.peerTargetDisplay.label } : null,
      supported: active && info?.targetDisplaySupported === true,
      peerDeviceId: active && UUID.test(info?.peerDeviceId || '') ? info.peerDeviceId : null,
      peerReady: active && info?.connected === true && info.peerReady === true,
      errorCode: targetDisplayErrorCode || info?.targetDisplayErrorCode || null };
  }
  async function publishTargetDisplay() {
    const transport = peer, ticket = lifecycle;
    if (typeof transport?.setTargetDisplay !== 'function') return;
    const assertDisplay = () => { assertRuntimeAuthority(); return !closed && phase === 'running' && peer === transport && ticket === lifecycle; };
    try {
      const local = targetDisplayLocal();
      if (!assertDisplay()) return;
      await transport.setTargetDisplay(local ? { sessionId: local.sessionId, label: local.label } : null, assertDisplay);
      if (assertDisplay()) targetDisplayErrorCode = null;
    } catch (error) {
      if (ownershipError) throw ownershipError;
      if (!closed && phase === 'running' && peer === transport && ticket === lifecycle) targetDisplayErrorCode = code(error);
    }
  }
  async function start(assert) {
    assertOpen(assert); observeOwnership();
    if (phase === 'failed') throw brandAgentFailure(ownershipError ?? failure('AGENT_LIFECYCLE_FAILED'), { rootCause: failures.snapshot(), drain: drainDiagnostic });
    if (stopping) throw failure('AGENT_STOP_IN_PROGRESS');
    if (phase === 'running') return snapshot();
    if (starting) { await starting; assertOpen(assert); return snapshot(); }
    phase = 'starting'; errorCode = null; const ticket = ++lifecycle;
    let startupStage = 'source-contract';
    const assertStart = () => {
      assertOpen(assert);
      if (runtime) assertRuntimeAuthority(startupStage);
      if (phase !== 'starting' || ticket !== lifecycle) throw failure('AGENT_START_RETIRED');
    };
    starting = (async () => {
      try {
        if (validateSource() !== 'verified') throw failure('SOURCE_CONTRACT_REFUSED');
        assertStart(); startupStage = 'profile-authority';
        const root = directory(); assertStart(); startupStage = 'ownership-open';
        // Only initialize the authorized runtime directory. This neither adopts
        // old leases nor substitutes for the native root/ACL/anchor proof below.
        safeDirectory(root, { create: true });
        runtime = await makeOwnership({ directory: root });
        if (!runtime || !['open', 'acquire', 'canAcquire', 'prepareDirectory', 'beginBarrier', 'fail', 'started', 'close', 'snapshot', 'assertHealthy', 'onTerminal']
          .every(key => typeof runtime[key] === 'function')) {
          invalidateOwnership(failure('AGENT_OWNERSHIP_CAPABILITY_REQUIRED'), startupStage); throw ownershipError;
        }
        const ownedRuntime = runtime;
        try {
          unsubscribeOwnership = ownedRuntime.onTerminal(error => {
            if (runtime === ownedRuntime) invalidateOwnership(error, startupStage);
          });
          if (typeof unsubscribeOwnership !== 'function') throw failure('AGENT_OWNERSHIP_CAPABILITY_REQUIRED');
        } catch (error) { invalidateOwnership(error, startupStage); throw ownershipError; }
        assertStart(); runtimeOpenStarted = true;
        await runtime.open(); runtimeOpened = true; assertStart(); startupStage = 'product-owner';
        release = await runtime.acquire(path.join(root, 'owner.lock'), { schema: 1, product: 'dsh-agent-only-v1', pid: process.pid, nonce: randomUUID() });
        assertStart();
        assertStart();
        const livePairing = () => !closed && phase === 'running' && ticket === lifecycle;
        const authorizePairing = () => livePairing() && observeOwnership() && livePairing();
        peer = makePeer({ directory: path.join(root, 'peer'), host: '0.0.0.0', port: 0, runtime, authorizePairing,
          takeLanPairing: (id, address) => authorizePairing() ? discovery?.takeIncoming(id, address) ?? null : null,
          takeLanCode: (id, address, localAddress, localPort) => authorizePairing()
            ? discovery?.takeCodeIncoming?.(id, address, localAddress, localPort) ?? null : null,
          authorizeOwner: (authorization, purpose) => typeof authorization === 'function'
            && (readinessRetirements.has(authorization) ? purpose === 'retire-readiness' : !closed) && authorization() === true });
        assertStart();
        provider = makeProvider({ directory: path.join(root, 'provider'), transport: peer, getContext: context, getOwnerSession: ownerSession, runtime });
        assertStart();
        binding = makeBinding({ ctx, directory: path.join(root, 'host'), provider, transport: hostTransport(peer), defineTool, createUserMessage, runtime, assertAuthority: assertRuntimeAuthority });
        assertStart(); startupStage = 'provider-start'; await provider.start(); assertStart();
        interval = timers.setInterval(() => {
          if (!observeOwnership() || closed || phase !== 'running' || tickPending) return;
          tickPending = true;
          tickTail = tickTail.then(async () => {
            if (!observeOwnership() || phase !== 'running' || closed) return;
            assertRuntimeAuthority(); await tickExistingBinding();
            if (phase !== 'running' || closed) return;
            assertRuntimeAuthority(); await binding.tick(); assertRuntimeAuthority();
            await publishTargetDisplay(); assertRuntimeAuthority();
            await sessionHost?.tick(); assertRuntimeAuthority();
            if (errorCode === 'READ_IO_FAILED' && !failures.snapshot()) errorCode = null;
          }).catch(async error => {
              if (ownershipError) return;
              if (isAgentHostRetryableReadError(error)) { errorCode = 'READ_IO_FAILED'; return; }
              errorCode = code(error);
              failures.capture(error, { stage: 'tick', origin: 'host', lifecycle: 'bind' });
              try { await runtime?.fail(safeFailureCode(error), 'tick'); } catch {}
            }).finally(() => { tickPending = false; });
        }, 1000); interval?.unref?.();
        assertStart(); startupStage = 'runtime-started'; await runtime.started(); assertStart(); phase = 'running';
        return snapshot();
      } catch (error) {
        if (ownershipError) {
          // Authority is gone, not ownership. Do not turn a lost Worker into
          // an unacknowledged physical cleanup or release an uncertain lease.
          throw brandAgentFailure(ownershipError, { rootCause: failures.snapshot(), drain: drainDiagnostic });
        }
        // An intentional concurrent retirement is joined by stopInternal, not a
        // fictitious startup failure or a second close of its active barrier.
        if (['AGENT_START_RETIRED', 'AGENT_CONTROLLER_CLOSED'].includes(code(error))
          && (closed || stopping || ticket !== lifecycle)) throw error;
        const rootCause = failures.capture(error, { stage: ownershipStartupStage(error, startupStage),
          origin: ['ownership-open', 'product-owner', 'runtime-started'].includes(startupStage) ? 'ownership' : 'controller', lifecycle: 'start' });
        phase = 'failed'; errorCode = code(error);
        if (runtimeOpened) { try { await runtime.fail(rootCause?.code ?? 'AGENT_OPERATION_FAILED', startupStage); } catch {} }
        if (ownershipError) throw brandAgentFailure(ownershipError, { rootCause: failures.snapshot(), drain: drainDiagnostic });
        let cleanupStage = 'startup-cleanup', barrier;
        try {
          if (binding || provider || release) {
            barrier = await beginRuntimeBarrierAsync(runtime ?? undefined, 'startup-cleanup');
            assertRuntimeAuthority();
            const resources = await Promise.allSettled([
              Promise.resolve().then(() => { assertRuntimeAuthority(); return binding?.dispose(); }),
              Promise.resolve().then(() => { assertRuntimeAuthority(); return provider?.stop(); }),
            ]);
            const failed = resources.find(item => item.status === 'rejected');
            if (failed) throw failed.reason;
            assertRuntimeAuthority();
            cleanupStage = 'owner-release'; if (release) { await release(); assertRuntimeAuthority(); release = null; }
            await barrier?.complete(); assertRuntimeAuthority();
          }
          cleanupStage = 'runtime-close'; await runtime?.close(); detachOwnershipObserver(); runtime = null; runtimeOpened = false; runtimeOpenStarted = false;
        } catch (cleanup) {
          if (ownershipError) throw brandAgentFailure(ownershipError, { rootCause: failures.snapshot(), drain: drainDiagnostic });
          await failRuntimeBarrierAsync(runtime ?? undefined, barrier, cleanup, cleanupStage);
          errorCode = 'AGENT_DRAIN_FAILED'; throw failedDrain([cleanupStage]);
        }
        throw brandAgentFailure(failure(errorCode), { rootCause });
      }
    })();
    try { return await starting; } finally { starting = null; }
  }
  function preserveBindingCause() {
    // A confirmed current binding failure predates generic teardown errors.
    // Promote its already-safe process-local projection only when retiring the
    // whole controller; normal foreign-session observations still stay fenced.
    const rootCause = binding?.status()?.rootCause;
    if (rootCause && !failures.snapshot()) failures.capture(brandAgentFailure(failure('HOST_BIND_FAILED'), { rootCause }),
      { stage: 'host-bind', origin: 'host', lifecycle: 'bind' });
  }
  function stopInternal(sessionId) {
    if (stopping) return stopping;
    if (!observeOwnership()) return Promise.reject(brandAgentFailure(ownershipError, { rootCause: failures.snapshot(), drain: drainDiagnostic }));
    const guardRetirement = () => {
      if (ownershipError) throw ownershipError;
      if (runtime) assertRuntimeAuthority();
    };
    preserveBindingCause();
    let barrier, failureStage = 'ownership-barrier';
    const quiesceRunningPeer = phase === 'running';
    const agent = quiesceRunningPeer && sessionId ? ctx.agents?.get(sessionId) : null, session = agent?.session;
    // Withdraw process-local authority immediately. Resource effects wait for
    // the durable barrier, and every concurrent stop joins this same Promise.
    phase = 'stopping'; lifecycle += 1;
    stopping = Promise.resolve().then(async () => {
      try {
        // A retired factory continuation has no opened runtime or owned effects.
        // Once open has begun, its serialized Worker call must precede this barrier.
        guardRetirement();
        if (runtimeOpenStarted) barrier = await beginRuntimeBarrierAsync(runtime ?? undefined, 'controller-stop');
        guardRetirement();
        // Only the original live caller may rejoin, after Native acknowledged this stop.
        if (barrier && agent && agent.id === sessionId && session?.id === sessionId) stopAttempt = { id: randomUUID(), agent, session };
      }
      catch (error) {
        if (ownershipError) throw brandAgentFailure(ownershipError, { rootCause: failures.snapshot(), drain: drainDiagnostic });
        failures.capture(error, { stage: 'ownership-barrier', origin: 'ownership', lifecycle: 'stop' });
        throw failedDrain(['ownership-barrier']);
      }
      failureStage = 'controller-stop';
      if (interval !== null) { timers.clearInterval(interval); interval = null; }
      const activeSessionHost = sessionHost;
      const localDrain = Promise.allSettled([
        Promise.resolve().then(() => { guardRetirement(); return binding?.dispose(); }),
        Promise.resolve().then(() => { guardRetirement(); return activeSessionHost?.close(); }),
      ]).then(results => { const failed = results.find(item => item.status === 'rejected'); if (failed) throw failed.reason; });
      // Interrupt native writes before Host/queue joins; final stop still owns
      // all socket/frame/identity joins and every release.
      const activeDiscovery = discovery;
      const quiet = Promise.allSettled([
        quiesceRunningPeer ? Promise.resolve().then(() => { guardRetirement(); return peer?.quiesce?.(); }) : Promise.resolve(),
        Promise.resolve().then(() => { guardRetirement(); return activeDiscovery?.stop(); }),
      ]).then(results => { const failed = results.find(item => item.status === 'rejected'); if (failed) throw failed.reason; });
      const [host, startup] = await Promise.all([
        Promise.allSettled([localDrain, tickTail, quiet]), Promise.allSettled([starting]),
      ]);
      guardRetirement();
      const network = await Promise.allSettled([Promise.resolve().then(() => { guardRetirement(); return provider?.stop(); })]);
      guardRetirement();
      const stages = [];
      if (host[0].status === 'rejected') {
        failures.capture(host[0].reason, { stage: 'host-dispose', origin: 'host', lifecycle: 'stop' }); stages.push('host-dispose');
      }
      if (host[1].status === 'rejected') {
        failures.capture(host[1].reason, { stage: 'tick', origin: 'host', lifecycle: 'stop' }); stages.push('tick-join');
      }
      if (host[2].status === 'rejected') {
        failures.capture(host[2].reason, { stage: 'transport-stop', origin: 'peer', lifecycle: 'stop' }); stages.push('transport-stop');
      }
      if (startup.some(item => item.status === 'rejected' && item.reason?.code === 'AGENT_DRAIN_FAILED')) stages.push('startup-cleanup');
      if (network[0].status === 'rejected') {
        failures.capture(network[0].reason, { stage: 'provider-stop', origin: 'provider', lifecycle: 'stop' }); stages.push('provider-stop');
      }
      if (stages.length) throw failedDrain(stages);
      try { guardRetirement(); await finishExistingBinding(existingBinding); guardRetirement(); }
      catch (error) {
        if (ownershipError) throw brandAgentFailure(ownershipError, { rootCause: failures.snapshot(), drain: drainDiagnostic });
        failures.capture(error, { stage: 'existing-binding-retirement', origin: 'host', lifecycle: 'stop' });
        throw failedDrain(['existing-binding-retirement']);
      }
      try { guardRetirement(); if (release) { await release(); guardRetirement(); release = null; } }
      catch (error) {
        if (ownershipError) throw brandAgentFailure(ownershipError, { rootCause: failures.snapshot(), drain: drainDiagnostic });
        failures.capture(error, { stage: 'owner-release', origin: 'ownership', lifecycle: 'stop' }); throw failedDrain(['owner-release']);
      }
      try {
        guardRetirement(); await barrier?.complete(); guardRetirement();
        // A clean close ACK may arrive before Worker exit; existing waiters still join the original result.
        stopAttempt = null; await runtime?.close();
      }
      catch (error) {
        if (ownershipError) throw brandAgentFailure(ownershipError, { rootCause: failures.snapshot(), drain: drainDiagnostic });
        failures.capture(error, { stage: 'runtime-close', origin: 'ownership', lifecycle: 'stop' }); throw failedDrain(['runtime-close']);
      }
      detachOwnershipObserver(); runtime = null; runtimeOpened = false; runtimeOpenStarted = false;
      peer = null; provider = null; discovery = null; binding = null; sessionHost = null; existingBinding = null;
      bindingOperationId = null; phase = closed ? 'closed' : 'off'; errorCode = null; drainDiagnostic = null;
      failures.clear(); return snapshot();
    }).catch(async error => {
      stopAttempt = null;
      if (ownershipError) throw brandAgentFailure(ownershipError, { rootCause: failures.snapshot(), drain: drainDiagnostic });
      await failRuntimeBarrierAsync(runtime ?? undefined, barrier, error, failureStage);
      if (ownershipError) throw brandAgentFailure(ownershipError, { rootCause: failures.snapshot(), drain: drainDiagnostic });
      phase = 'failed'; errorCode = 'AGENT_DRAIN_FAILED';
      throw getAgentFailureDetails(error) ? error : failedDrain(['runtime-close']);
    });
    const finish = () => { stopping = null; }; stopping.then(finish, finish); return stopping;
  }
  function queryFence(assert, ticket, host, state) {
    if (assert !== undefined) assertOpen(assert);
    if (runtime) assertRuntimeAuthority();
    if (ticket !== lifecycle || host !== binding || state !== phase) throw failure('AGENT_QUERY_RETIRED');
  }
  async function query(payload, assert) {
    record(payload, ['sessionId', 'operationId']);
    payload = Object.freeze({ sessionId: payload.sessionId, operationId: payload.operationId });
    if (!SESSION.test(payload.sessionId ?? '') || !UUID.test(payload.operationId ?? '')) throw failure('INVALID_INPUT');
    assertOpen(assert);
    if (runtime) assertRuntimeAuthority();
    const ticket = lifecycle, host = binding, state = phase;
    // A miss is indistinguishable from a foreign owner; neither is observed.
    const value = host ? await host.queryForSession(payload, assert) : null;
    queryFence(assert, ticket, host, state);
    if (!value || value.status === 'unknown') throw failure('NOT_FOUND');
    if (value.operationId !== payload.operationId) throw failure('OPERATION_ID_MISMATCH');
    const local = host.status();
    const active = local.operationId === payload.operationId && local.sessionId === payload.sessionId && local.bound === true;
    const stageOwned = value.bindingStageOperationId === payload.operationId && BINDING_STAGES.has(value.bindingStage);
    const result = Object.freeze({ ...value, localReady: active && local.localReady === true && value.localReady === true,
      dispatchReady: active && local.dispatchReady === true && value.dispatchReady === true && value.status === 'confirmed',
      bindingStage: stageOwned ? value.bindingStage : null,
      bindingStageOperationId: stageOwned ? payload.operationId : null,
      resourceErrorCode: value.resourceErrorCode ?? null,
      rootCause: value.rootCause ?? null });
    queryFence(assert, ticket, host, state);
    return result;
  }
  function captureOwnerData(sessionId, assert) {
    assertOpen(assert); assertRuntimeAuthority();
    if (phase !== 'running' || !binding || !provider || typeof sessionId !== 'string' || !SESSION.test(sessionId)) throw failure('NOT_FOUND');
    const local = binding.status();
    if (local.bound !== true || local.sessionId !== sessionId) throw failure('NOT_FOUND');
    const current = context();
    return { lifecycle, host: binding, source: provider, sessionId, operationId: local.operationId,
      localReady: local.localReady === true, authorityVersion: current.authorityVersion,
      contextLocalReady: current.localReady === true, peerReady: current.peerReady === true,
      scope: current.scope ? Object.freeze(Object.fromEntries(SCOPE_KEYS.map(key => [key, current.scope[key]]))) : null };
  }
  function checkOwnerData(captured, assert) {
    assertOpen(assert); assertRuntimeAuthority();
    if (phase !== 'running' || captured.lifecycle !== lifecycle || captured.host !== binding || captured.source !== provider) throw failure('AGENT_OWNER_ACTION_RETIRED');
    const local = binding.status(), current = context();
    if (local.bound !== true || local.sessionId !== captured.sessionId || local.operationId !== captured.operationId
      || (local.localReady === true) !== captured.localReady || current.authorityVersion !== captured.authorityVersion
      || (current.localReady === true) !== captured.contextLocalReady || (current.peerReady === true) !== captured.peerReady
      || !sameScope(captured.scope, current.scope ?? null)) throw failure('AGENT_OWNER_ACTION_RETIRED');
  }
  async function ownerDataAction(action, payload, assert) {
    const captured = captureOwnerData(payload.sessionId, assert);
    const guard = () => { try { checkOwnerData(captured, assert); return true; } catch { return false; } };
    const mutation = action !== 'history' && action !== 'replyPolicy';
    if (mutation && payload.confirm !== true) throw failure('INVALID_INPUT');
    if (mutation && (!captured.scope || !captured.localReady || !captured.contextLocalReady || !captured.peerReady)) throw failure('NOT_FOUND');
    let result;
    try {
      checkOwnerData(captured, assert);
      if (action === 'history') result = await captured.source.history({ beforeSeq: payload.beforeSeq, limit: payload.limit });
      else if (action === 'replyPolicy') result = await captured.source.replyPolicySnapshot();
      else if (action === 'setReplyPolicy') {
        // Optimistic identity check, not authority: an old panel cannot trust a newly paired device.
        if (payload.pairingId !== captured.scope.pairingId) throw failure('NOT_FOUND');
        result = await captured.source.setReplyPolicy({ mode: payload.mode, expectedRevision: payload.expectedRevision,
          expectedSessionId: captured.sessionId }, guard);
      } else if (action === 'clearHistory') {
        // Clearing is a scoped view mutation, never permission to remove task/transport evidence.
        if (payload.pairingId !== captured.scope.pairingId) throw failure('NOT_FOUND');
        result = await captured.source.clearHistory({ throughSeq: payload.throughSeq,
          expectedSessionId: captured.sessionId }, guard);
      } else {
        const value = { messageId: payload.messageId, expectedRevision: payload.expectedRevision };
        // approveReply itself sends this original ID once. Never add a second retry here.
        result = action === 'approveReply' ? await captured.source.approveReply(value, guard) : await captured.source.denyReply(value, guard);
      }
      checkOwnerData(captured, assert);
    } catch (error) { checkOwnerData(captured, assert); throw error; }
    const field = action === 'history' ? 'history' : action === 'replyPolicy' || action === 'setReplyPolicy' ? 'replyPolicy' : 'operation';
    return { ...snapshot(captured.sessionId, undefined, undefined, guard), [field]: result };
  }
  async function requestProjectHandoff(payload, assert) {
    record(payload, ['sessionId', 'request']);
    const captured = captureOwnerData(payload.sessionId, assert);
    if (!captured.scope || !captured.localReady || !captured.contextLocalReady || !captured.peerReady) throw failure('NOT_FOUND');
    const guard = () => { try { checkOwnerData(captured, assert); return true; } catch { return false; } };
    try {
      checkOwnerData(captured, assert);
      const value = await captured.source.requestOwned(payload.request, guard);
      checkOwnerData(captured, assert);
      return value;
    } catch (error) { checkOwnerData(captured, assert); throw error; }
  }
  function openDiscovery(ticket, transport) {
    const current = () => observeOwnership() && !closed && phase === 'running' && ticket === lifecycle && peer === transport;
    if (!discovery) discovery = makeDiscovery({ interfaces: readInterfaces,
      canOfferCode: () => current() && transport.snapshot().pairingAvailable === true,
      getAdvertisement() {
        if (!current()) return null;
        const info = transport.snapshot();
        if (info.listening !== true || !UUID.test(info.deviceId || '') || !Number.isInteger(info.port) || info.port < 1 || info.port > 65535) return null;
        const name = String(machineName()).replace(/[\u0000-\u001f\u007f]/gu, '').trim().slice(0, 64) || 'Computer';
        const detected = machinePlatform();
        return { deviceId: info.deviceId, name, platform: ['darwin', 'win32', 'linux'].includes(detected) ? detected : 'unknown',
          version: manifest.version, port: info.port };
      } });
    return discovery;
  }
  async function ownerAction(action, payload, assert, bindSignal) {
    assertOpen(assert);
    if (OWNER_DATA_ACTIONS.has(action)) return ownerDataAction(action, payload, assert);
    if (action === 'status') {
      const view = snapshot(payload.sessionId, undefined, undefined, assert);
      // Reading status never starts discovery. An explicitly opened listener
      // can add a candidate after the original scan has returned.
      const engine = view.phase === 'running' && observeOwnership() ? discovery : null;
      const pairCode = payload.codeScope === pairingCodeScope && UUID.test(payload.codeId || '')
        ? { id: payload.codeId, state: engine?.codeStatus({ sessionId: payload.sessionId, id: payload.codeId }) ?? 'retired' } : null;
      return { ...view,
        ...(engine ? { discovery: { protocol: 'agent-lan-discovery-v1', candidates: engine.snapshot() } } : {}),
        ...(pairCode ? { pairingCodeStatus: pairCode } : {}) };
    }
    if (action === 'start') { await start(assert); assertOpen(assert); assertRuntimeAuthority(); return snapshot(payload.sessionId, undefined, undefined, assert); }
    if (action === 'stop') {
      const { sessionId, stopId } = payload;
      if (stopId === undefined && stopping) throw failure('AGENT_STOP_IN_PROGRESS');
      let work;
      if (stopId !== undefined) {
        const attempt = stopAttempt;
        if (phase !== 'stopping' || ownershipError || !stopping || !attempt || attempt.id !== stopId || attempt.session.id !== sessionId
          || ctx.agents?.get(sessionId) !== attempt.agent || ctx.sessions?.get(sessionId) !== attempt.session
          || attempt.agent.session !== attempt.session) throw failure('AGENT_STOP_NOT_RESUMABLE');
        assertRuntimeAuthority(); work = stopping;
      } else work = stopInternal(sessionId);
      let result;
      try { result = await work; } catch (error) { check(assert); throw error; }
      check(assert); return result;
    }
    if (action === 'query') {
      const ticket = lifecycle, host = binding, state = phase;
      const value = await query(payload, assert); queryFence(assert, ticket, host, state);
      return { ...snapshot(payload.sessionId, payload.operationId, value, assert), operation: value };
    }
    if (action === 'feedbackPreview') {
      const ticket = lifecycle;
      const diskVersion = await Promise.resolve().then(() => (seams.readDiskVersion ?? readOwnDiskVersion)()).catch(() => 'unknown');
      assertOpen(assert);
      if (ticket !== lifecycle) throw failure('AGENT_QUERY_RETIRED');
      const view = snapshot(payload.sessionId, undefined, undefined, assert);
      const feedbackPreview = createFeedbackPreview({ category: payload.category, note: payload.note,
        environment: { loadedVersion: manifest.version, diskVersion, hostVersion: 'unknown', platform: machinePlatform() },
        readiness: { serviceRunning: phase === 'running',
          peerConnected: typeof view.peer?.connected === 'boolean' ? view.peer.connected : null,
          localReceivingApproved: view.binding?.localReady ?? null,
          peerReceivingApproved: view.peer?.peerReady ?? null,
          // A UI-only probe is not a persisted server-side readiness proof.
          communicationPassed: null },
        failureCode: view.rootCause?.code ?? view.errorCode });
      return { ...view, feedbackPreview };
    }
    const assertLiveOwner = () => { assertOpen(assert); assertRuntimeAuthority(); return true; };
    if (action === 'discover') {
      // Discovery is only an explicitly requested list of untrusted candidates.
      // It never starts the service, pairs a device, or selects a receiving Agent.
      if (phase !== 'running' || !peer || peer.snapshot().listening !== true) throw failure('AGENT_NOT_STARTED');
      assertLiveOwner();
      const ticket = lifecycle, transport = peer;
      const engine = openDiscovery(ticket, transport), candidates = await engine.discover({ signal: bindSignal });
      assertLiveOwner();
      if (ticket !== lifecycle || peer !== transport || discovery !== engine || phase !== 'running') throw failure('AGENT_QUERY_RETIRED');
      return { ...snapshot(payload.sessionId, undefined, undefined, assert),
        discovery: { protocol: 'agent-lan-discovery-v1', candidates } };
    }
    if (action === 'cancelPairCode' || action === 'generatePairCode') {
      if (payload.codeScope !== undefined && payload.codeScope !== pairingCodeScope) throw failure('AGENT_QUERY_RETIRED');
      const time = Date.now(), key = `${payload.sessionId}:${payload.codeId}`;
      for (const [id, until] of codeRequests) if (until <= time) codeRequests.delete(id);
      if (action === 'cancelPairCode') {
        // Cancellation may reach the Host before the earlier generate request.
        // Keep the exact request retired for the full remaining admission window.
        if (phase === 'running' && observeOwnership()) discovery?.cancelCode({ sessionId: payload.sessionId, id: payload.codeId });
        if (codeRequests.size >= MAX_CODE_REQUESTS && !codeRequests.has(key)) throw failure('AGENT_LAN_CODE_PENDING');
        codeRequests.set(key, time + CODE_REQUEST_MS);
        return snapshot(payload.sessionId, undefined, undefined, assert);
      }
      if (payload.requestedAt > time || payload.requestedAt + CODE_REQUEST_MS <= time || codeRequests.has(key)) {
        throw failure('AGENT_LAN_CODE_ABORTED');
      }
      if (codeRequests.size >= MAX_CODE_REQUESTS) throw failure('AGENT_LAN_CODE_PENDING');
      codeRequests.set(key, payload.requestedAt + CODE_REQUEST_MS);
    }
    if (action === 'generatePairCode' || action === 'connectPairCode') {
      assertLiveOwner();
      if (phase !== 'running' || !peer || peer.snapshot().listening !== true) throw failure('AGENT_NOT_STARTED');
      if (peer.snapshot().pairingAvailable !== true) throw failure('AGENT_PAIR_ALREADY_PRESENT');
      const ticket = lifecycle, transport = peer, engine = openDiscovery(ticket, transport);
      const authority = () => {
        assertLiveOwner();
        return ticket === lifecycle && peer === transport && discovery === engine && phase === 'running';
      };
      if (action === 'generatePairCode') {
        const pairingCode = await engine.generateCode({ sessionId: payload.sessionId, id: payload.codeId,
          deadline: payload.requestedAt + CODE_REQUEST_MS, authority, signal: bindSignal });
        try {
          if (!authority() || bindSignal?.aborted) throw failure('AGENT_QUERY_RETIRED');
          return { ...snapshot(payload.sessionId, undefined, undefined, assert), pairingCode };
        } catch (error) {
          engine.cancelCode({ sessionId: payload.sessionId, id: pairingCode.id }); throw error;
        }
      }
      const matched = await engine.connectCode({ code: payload.code, authority, signal: bindSignal });
      try {
        if (!authority() || bindSignal?.aborted) throw failure('AGENT_QUERY_RETIRED');
        await transport.connectLanCandidate(matched, authority, bindSignal);
        if (!authority()) throw failure('AGENT_QUERY_RETIRED');
        return snapshot(payload.sessionId, undefined, undefined, assert);
      } finally { matched.credential.key.fill(0); }
    }
    if (action === 'connectCandidate') {
      if (phase !== 'running' || !peer || !discovery) throw failure('AGENT_LAN_CANDIDATE_STALE');
      assertLiveOwner();
      const ticket = lifecycle, transport = peer, engine = discovery;
      const credential = engine.takeCandidate({ candidateId: payload.candidateId, deviceId: payload.deviceId, host: payload.host, port: payload.port });
      if (!credential) throw failure('AGENT_LAN_CANDIDATE_STALE');
      await transport.connectLanCandidate({ credential, host: payload.host, port: payload.port }, assertLiveOwner, bindSignal);
      assertLiveOwner();
      if (ticket !== lifecycle || peer !== transport || discovery !== engine || phase !== 'running') throw failure('AGENT_QUERY_RETIRED');
      return snapshot(payload.sessionId, undefined, undefined, assert);
    }
    if (action === 'communicationCheck') {
      // The transport probe never starts/resolves/binds an Agent or sends an inbox message.
      if (phase !== 'running' || !peer) throw failure('AGENT_NOT_STARTED');
      assertLiveOwner();
      const ticket = lifecycle, transport = peer;
      const result = await transport.communicationCheck({ nonce: payload.nonce, signal: bindSignal }, assertLiveOwner);
      assertLiveOwner();
      if (ticket !== lifecycle || peer !== transport || phase !== 'running') throw failure('AGENT_QUERY_RETIRED');
      return { ...snapshot(payload.sessionId, undefined, undefined, assert), communicationCheck: result };
    }
    if (action === 'bind') { await start(assert); assertLiveOwner(); }
    if (phase !== 'running' || !provider || !binding || !peer) throw failure('AGENT_NOT_STARTED');
    assertLiveOwner();
    let value;
    if (action === 'bind') {
      if (!UUID.test(payload.operationId ?? '')) throw failure('INVALID_INPUT');
      const local = binding.status();
      // Reuse this active restored operation without retiring it. Other requests
      // are checked for durable operation ownership before any hand-off.
      const retry = existingBinding?.active === true && !existingBinding.cancelled && !existingBinding.manual
        && existingBinding.sessionId === payload.sessionId
        && local.bound === true && local.sessionId === payload.sessionId && local.operationId === payload.operationId;
      if (!retry) {
        const admission = await binding.assertFreshBindAllowed({ sessionId: payload.sessionId, operationId: payload.operationId }, assertLiveOwner);
        assertLiveOwner();
        if (admission.fresh) {
          if (existingBinding) { await finishExistingBinding(existingBinding); assertLiveOwner(); }
          existingBinding = { manual: true };
          bindingOperationId = payload.operationId;
        }
      }
      const ticket = lifecycle, host = binding, state = phase;
      const assertLiveBinding = () => { queryFence(assert, ticket, host, state); return true; };
      const accepted = await host.bind({ sessionId: payload.sessionId, operationId: payload.operationId }, assertLiveBinding, bindSignal);
      queryFence(assert, ticket, host, state);
      const current = await query({ sessionId: payload.sessionId, operationId: payload.operationId }, assert);
      queryFence(assert, ticket, host, state);
      value = { ...current, changed: accepted.changed === true };
    }
    else if (action === 'invite') value = await peer.createInvitation({ ttlMs: 120000 }, assertLiveOwner);
    else if (action === 'connect') value = await peer.connectInvitation({ invitation: payload.invitation, host: payload.host, port: payload.port }, assertLiveOwner);
    else if (action === 'updateEndpoint') value = await peer.updateEndpoint({ pairingId: payload.pairingId, host: payload.host, port: payload.port }, assertLiveOwner, bindSignal);
    else if (action === 'approve') value = await peer.approvePairing({ pairingId: payload.pairingId }, assertLiveOwner);
    else if (action === 'reject') value = await peer.rejectPairing({ pairingId: payload.pairingId }, assertLiveOwner);
    else if (action === 'forget') value = await peer.forgetPairing({ pairingId: payload.pairingId }, assertLiveOwner);
    else throw failure('INVALID_INPUT');
    assertLiveOwner();
    const view = snapshot(payload.sessionId, action === 'bind' ? payload.operationId : undefined, action === 'bind' ? value : undefined, assert);
    return action === 'invite' ? { ...view, invitation: value } : { ...view, operation: value };
  }
  // Reopen only the Native-verified existing grant. Resolve the exact original
  // Session when cold; never bind, register, firstBind, or create new authority.
  async function finishExistingBinding(record, target = 'stopped', reason = null) {
    if (!record) return;
    if (record.finishing) return record.finishing;
    record.cancelled = true;
    const work = (async () => {
      if (record.work) await record.work.catch(() => {});
      if (!record.release && !record.fresh) return;
      const owned = !record.fresh && record.observed.grant.ownerRunId === record.observed.runId;
      if (owned && record.observed.grant.phase !== target) {
        const action = target === 'hold' ? 'hold' : 'stopping';
        if (record.observed.grant.phase !== action && record.observed.grant.phase !== 'stopped')
          record.observed = await record.runtime.transitionExistingBinding(record.sessionId, record.observed.digest, action, reason);
      }
      const closed = await Promise.allSettled([record.host?.close(), record.session?.close()]);
      const failed = closed.find(result => result.status === 'rejected');
      if (failed) throw failed.reason;
      if ((record.host && record.host.snapshot().closed !== true) || (record.session && record.session.snapshot().closed !== true))
        throw Object.assign(new Error('AGENT_EXISTING_BINDING_CLOSE_UNACKNOWLEDGED'), { code: 'AGENT_EXISTING_BINDING_CLOSE_UNACKNOWLEDGED' });
      if (owned && target === 'stopped' && record.observed.grant.phase !== 'stopped')
        record.observed = await record.runtime.transitionExistingBinding(record.sessionId, record.observed.digest, 'stopped');
      await record.release?.(); record.release = null;
      record.host = null; record.session = null; record.active = false; record.sessionActivated = false;
    })();
    record.finishing = work;
    try { return await work; } finally { if (record.finishing === work) record.finishing = null; }
  }
  async function tickExistingBinding() {
    if (!runtime || existingBinding?.manual || existingBinding?.cancelled) return;
    if (!existingBinding) {
      if (!runtime.snapshot().existingBindingRecorded && !binding.hasCurrentBindingBook()) return;
      const observed = await runtime.inspectExistingBinding();
      if (phase !== 'running' || closed) return;
      const fresh = Object.hasOwn(observed, 'record');
      // The current selection never falls back to a superseded Legacy grant.
      if (fresh && !observed.record) { existingBinding = { manual: true }; return; }
      existingBinding = { observed, fresh, sessionId: fresh ? observed.record.sessionId : observed.grant.originalSessionId, runtime, peer,
        release: null, host: null, session: null, active: false, sessionActivated: false, cancelled: false, manual: false,
        work: null, finishing: null, errorCode: null };
    }
    const record = existingBinding;
    if (record.active) {
      const currentScope = peer.currentScope();
      const reason = !record.fresh && currentScope && !sameScope(currentScope, record.observed.grant.scope)
        ? 'AGENT_EXISTING_BINDING_SCOPE_CHANGED'
        : record.host.snapshot().closed === true || record.fresh && record.host.snapshot().active !== true ? 'AGENT_EXISTING_BINDING_RETIRED' : null;
      if (!reason) {
        if (!record.fresh && currentScope && !record.sessionActivated) {
          await record.session.activate(); record.sessionActivated = true;
        }
        return;
      }
      record.errorCode = reason;
      await finishExistingBinding(record, 'hold', reason);
      record.cancelled = false; record.finishing = null; record.host = null; record.session = null;
      return;
    }
    const physical = peer.snapshot(), sessionId = record.sessionId;
    if (!record.fresh && physical.connected !== true) return;
    let agent = ctx.agents.get(sessionId), session = ctx.sessions.get(sessionId);
    const life = lifecycle;
    const retained = () => {
      if (record.cancelled || existingBinding !== record || phase !== 'running' || closed || life !== lifecycle
        || runtime !== record.runtime || peer !== record.peer)
        throw Object.assign(new Error('AGENT_EXISTING_BINDING_CALLER_RETIRED'), { code: 'AGENT_EXISTING_BINDING_CALLER_RETIRED' });
      assertRuntimeAuthority(); return true;
    };
    const current = () => {
      retained();
      if (ctx.agents.get(sessionId) !== agent || ctx.sessions.get(sessionId) !== session || !agent || !session || agent.session !== session)
        throw Object.assign(new Error('AGENT_EXISTING_BINDING_CALLER_RETIRED'), { code: 'AGENT_EXISTING_BINDING_CALLER_RETIRED' });
      return true;
    };
    const work = (async () => {
      retained();
      const witness = record.fresh ? null : peer.observeExistingBindingScope(record.observed.grant.scope, retained, true);
      record.errorCode = null;
      record.observed = await runtime.inspectExistingBinding(sessionId, record.observed.digest); retained();
      if (witness) peer.assertExistingBindingScope(witness, retained);
      if (!agent || !session || agent.session !== session) {
        if (typeof ctx.sessionController?.resolveAgent !== 'function')
          throw Object.assign(new Error('AGENT_EXISTING_BINDING_AGENT_UNAVAILABLE'), { code: 'AGENT_EXISTING_BINDING_AGENT_UNAVAILABLE' });
        const previous = agent;
        const resolved = await ctx.sessionController.resolveAgent(sessionId); retained();
        if (witness) peer.assertExistingBindingScope(witness, retained);
        const live = ctx.agents.get(sessionId), attached = ctx.sessions.get(sessionId);
        if (!live || !attached || live.id !== sessionId || attached.id !== sessionId || live.session !== attached
          || resolved?.agent !== live || previous && previous !== live)
          throw Object.assign(new Error('AGENT_EXISTING_BINDING_AGENT_UNAVAILABLE'), { code: 'AGENT_EXISTING_BINDING_AGENT_UNAVAILABLE' });
        agent = live; session = attached;
      }
      current(); if (witness) peer.assertExistingBindingScope(witness, current);
      if (record.fresh) {
        record.host = await binding.prepareExistingBinding(sessionId, record.observed.digest, current); current();
        await record.host.activate(); current();
        if (record.host.snapshot().active !== true)
          throw Object.assign(new Error('AGENT_EXISTING_BINDING_ACTIVATION_UNACKNOWLEDGED'), { code: 'AGENT_EXISTING_BINDING_ACTIVATION_UNACKNOWLEDGED' });
        record.active = true; record.errorCode = null;
        return;
      }
      record.release = await runtime.acquireExistingBinding({ sessionId, grantId: record.observed.grant.grantId, kind: 'ledger' },
        record.observed.digest, { schema: 1, product: 'dsh-agent-only-v1', runId: record.observed.runId });
      current(); peer.assertExistingBindingScope(witness, current);
      record.observed = await runtime.transitionExistingBinding(sessionId, record.observed.digest, 'resume'); current();
      record.host = await binding.prepareExistingBinding(sessionId, record.observed.digest, current); current();
      const sessions = ensureSessionHost();
      if (!sessions) throw Object.assign(new Error('SESSION_HOST_UNAVAILABLE'), { code: 'SESSION_HOST_UNAVAILABLE' });
      record.session = await sessions.prepareExistingBinding(sessionId, record.observed.digest, current); current();
      peer.assertExistingBindingScope(witness, current);
      record.observed = await runtime.transitionExistingBinding(sessionId, record.observed.digest, 'prepared'); current();
      record.observed = await runtime.transitionExistingBinding(sessionId, record.observed.digest, 'active'); current();
      await record.host.activate(); current();
      const scope = peer.currentScope();
      if (scope !== null) {
        if (!sameScope(scope, record.observed.grant.scope))
          throw Object.assign(new Error('AGENT_EXISTING_BINDING_SCOPE_CHANGED'), { code: 'AGENT_EXISTING_BINDING_SCOPE_CHANGED' });
        await record.session.activate(); current(); record.sessionActivated = true;
      }
      if (record.host.snapshot().active !== true || (scope !== null && record.session.snapshot().active !== true))
        throw Object.assign(new Error('AGENT_EXISTING_BINDING_ACTIVATION_UNACKNOWLEDGED'), { code: 'AGENT_EXISTING_BINDING_ACTIVATION_UNACKNOWLEDGED' });
      record.active = true; record.errorCode = null;
    })();
    record.work = work;
    try { await work; }
    catch (error) {
      if (record.cancelled || phase !== 'running' || closed) return;
      if (isAgentPeerExistingScopeUnavailable(error)) {
        record.errorCode = code(error);
        if (record.release || record.host) await finishExistingBinding(record, 'hold', record.errorCode);
        record.cancelled = false; record.finishing = null; record.host = null; record.session = null;
        return;
      }
      if (record.release || record.host) await finishExistingBinding(record, 'hold', code(error));
      throw error;
    } finally { if (record.work === work) record.work = null; }
  }
  function ensureSessionHost() {
    if (observeOwnership() && !sessionHost && phase === 'running' && typeof peer?.setSessionHandlers === 'function') {
      const ticket = lifecycle, transport = peer;
      sessionHost = makeSessionHost({ ctx, defineTool, createUserMessage, transport, runtime, assertAuthority: assertRuntimeAuthority,
        directory: path.join(directory(), 'host'),
        isCurrent: () => observeOwnership() && !closed && phase === 'running' && lifecycle === ticket && peer === transport });
    }
    return sessionHost;
  }
  async function sessionAction(action, payload, assert, signal) {
    assertOpen(assert);
    if (!SESSION.test(payload?.sessionId || '')) throw failure('INVALID_INPUT');
    if (signal?.aborted) throw failure('INVALID_CONTEXT');
    const healthy = observeOwnership();
    if (action === 'history') {
      if (ownershipError) throw brandAgentFailure(ownershipError, { rootCause: failures.snapshot(), drain: drainDiagnostic });
      const deviceId = healthy && phase === 'running' && runtime ? peer?.snapshot()?.deviceId : null;
      if (!UUID.test(deviceId || '')) return sessionHistoryPage({ ...payload, deviceId: null, directory: null });
      assertRuntimeAuthority(); check(assert);
      // Read the local display ledger without registering a route, opening a
      // mailbox, querying the peer or requiring an Agent binding.
      const value = sessionHost ? sessionHost.history(payload, assert, signal)
        : sessionHistoryPage({ ...payload, deviceId, directory: directory() });
      assertRuntimeAuthority(); check(assert); return value;
    }
    if (healthy) ensureSessionHost();
    if (action === 'status') {
      const value = (healthy ? sessionHost?.status(payload.sessionId) : null) ?? {
        protocol: 'dualtransfer-sessions-v1', deviceId: peer?.snapshot()?.deviceId ?? null,
        sessionId: payload.sessionId, registered: false, localReady: false, remoteSupported: false,
        directory: { protocol: 'dualtransfer-sessions-v1', deviceId: peer?.snapshot()?.deviceId ?? null,
          local: [], remoteDeviceId: null, remote: [] }, pausedRemote: [], associations: null,
        errorCode: ownershipError ? code(ownershipError) : null,
      };
      return { ...value, agentBindings: targetDisplayDirectory() };
    }
    if (ownershipError) throw brandAgentFailure(ownershipError, { rootCause: failures.snapshot(), drain: drainDiagnostic });
    if (runtime) assertRuntimeAuthority();
    const preparing = action === 'prepareAssociation' || action === 'prepareGroupSend';
    if (!preparing && (!['register', 'unregister', 'unregisterTarget', 'remoteSending', 'associate', 'send'].includes(action)
      || payload.confirm !== true)) throw failure('INVALID_INPUT');
    if (preparing || action === 'associate' || action === 'send') {
      if (!sessionHost) throw failure('SESSION_SOURCE_NOT_REGISTERED');
      if (action === 'prepareAssociation') return sessionHost.prepareAssociation(payload, assert, signal);
      if (action === 'prepareGroupSend') return sessionHost.prepareGroupSend(payload, assert, signal);
      if (action === 'send') return sessionHost.sendAssociated(payload, assert, signal);
      sessionHost.setAssociation(payload, assert, signal);
      return sessionAction('status', payload, assert, signal);
    }
    if (action === 'unregisterTarget') {
      if (!SESSION.test(payload.targetSessionId || '')) throw failure('INVALID_INPUT');
      if (sessionHost) await sessionHost.unregister(payload.targetSessionId, assert, signal);
      if (runtime) assertRuntimeAuthority();
      return sessionAction('status', payload, assert, signal);
    }
    if (action === 'remoteSending') {
      if (!sessionHost || !SESSION.test(payload.targetSessionId || '') || !UUID.test(payload.targetDeviceId || '') || typeof payload.enabled !== 'boolean') throw failure('INVALID_INPUT');
      sessionHost.setRemoteSending(payload.targetDeviceId, payload.targetSessionId, payload.enabled, assert, signal);
      return sessionAction('status', payload, assert, signal);
    }
    if (action === 'register') {
      await start(assert); assertOpen(assert); assertRuntimeAuthority();
      if (!sessionHost) {
        const ticket = lifecycle, transport = peer;
        sessionHost = makeSessionHost({ ctx, defineTool, createUserMessage, transport, runtime, assertAuthority: assertRuntimeAuthority,
          directory: path.join(directory(), 'host'),
          isCurrent: () => observeOwnership() && !closed && phase === 'running' && lifecycle === ticket && peer === transport });
      }
      const registered = await sessionHost.register({ sessionId: payload.sessionId, label: payload.label }, assert, signal);
      assertOpen(assert); assertRuntimeAuthority(); return registered;
    }
    if (sessionHost) {
      const unregistered = await sessionHost.unregister(payload.sessionId, assert, signal);
      assertOpen(assert); assertRuntimeAuthority(); return unregistered;
    }
    return sessionAction('status', payload, assert, signal);
  }
  return Object.freeze({ snapshot, start, ownerAction, sessionAction, requestProjectHandoff,
    async bind(payload, assert, signal) { return ownerAction('bind', payload, assert, signal); }, query,
    dispose() {
      if (disposePromise) return disposePromise;
      closed = true;
      // stopInternal reserves stopping before any asynchronous barrier work.
      disposePromise = stopInternal(); disposePromise.catch(() => {}); return disposePromise;
    } });
}

const ACTION_KEYS = Object.freeze({ status: [], communicationCheck: ['confirm', 'nonce'], discover: ['confirm'], feedbackPreview: ['confirm', 'category', 'note'], start: ['confirm'], stop: ['confirm'], bind: ['confirm', 'operationId'],
  query: ['operationId'], invite: ['confirm'], connect: ['confirm', 'invitation', 'host', 'port'],
  connectCandidate: ['confirm', 'candidateId', 'deviceId', 'host', 'port'], updateEndpoint: ['pairingId', 'host', 'port', 'confirm'],
  generatePairCode: ['confirm', 'codeId', 'requestedAt'], connectPairCode: ['confirm', 'code'], cancelPairCode: ['confirm', 'codeId'],
  approve: ['confirm', 'pairingId'], reject: ['confirm', 'pairingId'], forget: ['confirm', 'pairingId'],
  history: ['beforeSeq', 'limit'], replyPolicy: [], setReplyPolicy: ['confirm', 'mode', 'expectedRevision', 'pairingId'],
  approveReply: ['confirm', 'messageId', 'expectedRevision'], denyReply: ['confirm', 'messageId', 'expectedRevision'],
  clearHistory: ['confirm', 'throughSeq', 'pairingId'] });
export function createAgentOnlyRpcHandler(ctx, connection, controller, resolveContext, isBrowser = peer => peer === connection.browserPeer) {
  const owner = peer => peer?.principal?.kind === 'owner' && isBrowser(peer) && connection.allowsRemoteAuthorities !== true;
  return async (method, request, signal, peer) => {
    try {
      if (!owner(peer)) throw failure('FORBIDDEN');
      if (method !== 'agent') throw failure('NOT_FOUND');
      record(request, ['action', 'payload']);
      const { action, payload: raw } = request;
      if (typeof action !== 'string' || !Object.hasOwn(ACTION_KEYS, action)) throw failure('INVALID_INPUT');
      const joiningStop = action === 'stop' && raw && typeof raw === 'object' && !types.isProxy(raw) && Object.hasOwn(raw, 'stopId');
      const codeScopeSupplied = ['status', 'generatePairCode', 'cancelPairCode'].includes(action) && raw && typeof raw === 'object'
        && !types.isProxy(raw) && Object.hasOwn(raw, 'codeScope');
      const keys = ['sessionId', ...ACTION_KEYS[action], ...(joiningStop ? ['stopId'] : []),
        ...(codeScopeSupplied ? action === 'status' ? ['codeScope', 'codeId'] : ['codeScope'] : [])];
      record(raw, keys);
      const payload = Object.freeze(Object.fromEntries(keys.map(key => [key, Object.getOwnPropertyDescriptor(raw, key).value])));
      if (typeof payload.sessionId !== 'string' || !SESSION.test(payload.sessionId) || (Object.hasOwn(payload, 'confirm') && payload.confirm !== true)
        || (joiningStop && (typeof payload.stopId !== 'string' || !UUID.test(payload.stopId)))
        || (Object.hasOwn(payload, 'operationId') && (typeof payload.operationId !== 'string' || !UUID.test(payload.operationId)))
        || (Object.hasOwn(payload, 'pairingId') && (typeof payload.pairingId !== 'string' || !UUID.test(payload.pairingId)))
        || (action === 'communicationCheck' && (typeof payload.nonce !== 'string' || !UUID.test(payload.nonce)))
        || (action === 'connectPairCode' && (typeof payload.code !== 'string' || !/^[0-9]{6}$(?![\s\S])/u.test(payload.code)))
        || (Object.hasOwn(payload, 'codeScope') && (typeof payload.codeScope !== 'string' || !UUID.test(payload.codeScope)))
        || (Object.hasOwn(payload, 'codeId') && (typeof payload.codeId !== 'string' || !UUID.test(payload.codeId)))
        || (action === 'generatePairCode' && (!Number.isSafeInteger(payload.requestedAt) || payload.requestedAt < 1))
        || (action === 'feedbackPreview' && (!['in-use', 'blocked', 'suggestion'].includes(payload.category)
          || typeof payload.note !== 'string' || Buffer.byteLength(payload.note) > 4096))
        || (action === 'history' && ((payload.beforeSeq !== null && (!Number.isSafeInteger(payload.beforeSeq) || payload.beforeSeq < 1))
          || !Number.isSafeInteger(payload.limit) || payload.limit < 1 || payload.limit > 50))
        || (Object.hasOwn(payload, 'throughSeq') && (!Number.isSafeInteger(payload.throughSeq) || payload.throughSeq < 0))
        || (Object.hasOwn(payload, 'expectedRevision') && (!Number.isSafeInteger(payload.expectedRevision) || payload.expectedRevision < 0))
        || (action === 'setReplyPolicy' && !['ask', 'trusted', 'deny'].includes(payload.mode))
        || (Object.hasOwn(payload, 'messageId') && (typeof payload.messageId !== 'string' || !MESSAGE_ID.test(payload.messageId)))
        || (['connect', 'updateEndpoint'].includes(action) && (typeof payload.host !== 'string' || payload.host.length > 253 || !payload.host.length
          || /[\s/\\@?#\x00]/u.test(payload.host) || !Number.isSafeInteger(payload.port) || payload.port < 1 || payload.port > 65535))
        || (action === 'connectCandidate' && (typeof payload.candidateId !== 'string' || !UUID.test(payload.candidateId)
          || typeof payload.deviceId !== 'string' || !UUID.test(payload.deviceId) || typeof payload.host !== 'string' || !isIPv4(payload.host)
          || !Number.isSafeInteger(payload.port) || payload.port < 1 || payload.port > 65535))
        || (action === 'connect' && (typeof payload.invitation !== 'string' || Buffer.byteLength(payload.invitation) > 8192))) throw failure('INVALID_INPUT');
      const binding = action === 'bind';
      const agent = joiningStop ? ctx.agents?.get(payload.sessionId) : null, session = agent?.session;
      // Cancellation ends this wait, not an accepted stop. A stop join never resumes a cold Agent.
      const current = () => owner(peer) && (binding || !signal?.aborted) && (!joiningStop
        || agent?.id === payload.sessionId && session?.id === payload.sessionId && agent.session === session
          && ctx.agents?.get(payload.sessionId) === agent && ctx.sessions?.get(payload.sessionId) === session);
      if (!current() || signal?.aborted) throw failure('INVALID_CONTEXT');
      const codeAction = ['generatePairCode', 'connectPairCode', 'cancelPairCode'].includes(action);
      const observation = joiningStop || codeAction || ['status', 'query', 'history', 'replyPolicy', 'communicationCheck', 'discover', 'connectCandidate', 'feedbackPreview'].includes(action);
      const valid = await resolveContext(ctx, payload.sessionId, { ...(binding ? {} : { signal }), observation, assertCurrent: current });
      const assert = () => current() && valid(); check(assert);
      if (signal?.aborted) throw failure('INVALID_CONTEXT');
      const value = await controller.ownerAction(action, payload, assert, binding || codeAction || ['updateEndpoint', 'communicationCheck', 'discover', 'connectCandidate'].includes(action) ? signal : undefined); check(assert);
      if (signal?.aborted) throw failure('INVALID_CONTEXT');
      return { ok: true, value };
    } catch (error) {
      // Only an error branded after this invocation's authorization can carry
      // diagnostics. Invalid/auth/stale-scope failures never borrow a snapshot.
      const branded = getAgentFailureDetails(error), drain = drainFailureDetails.get(error);
      const details = branded ?? (drain ? { drain } : {});
      return { ok: false, error: { code: code(error), message: 'Agent操作未确认。', details } };
    }
  };
}
