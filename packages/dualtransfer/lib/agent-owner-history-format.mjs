// Existing maintenance-history wire facts only. No filesystem, Native calls or runtime entrypoints.
import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';

export const MIN_MAINTENANCE_READER = 4;
const HASH = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const JOURNAL = /^journal(?:\.jsonl|-segment-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.jsonl)$/;
const LIMIT = 4 * 1024 * 1024;
const ID_KEYS = ['dev', 'ino', 'birth'];
const BRIDGE_KEYS = ['nodeDev', 'nodeIno', 'nodeBirth', 'nativeFileId'];
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const exact = (value, keys) => object(value) && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const u64 = value => typeof value === 'string' && /^(?:0|[1-9]\d{0,19})$/.test(value) && BigInt(value) <= 0xffffffffffffffffn;
const fileId = value => typeof value === 'string' && /^[0-9a-f]{32}$/.test(value) && value !== '0'.repeat(32);
function fail(code) { throw Object.assign(new Error(code), { code }); }
export function nativeIdentity(value) {
  const bridge = BRIDGE_KEYS.some(key => Object.hasOwn(value ?? {}, key));
  if (!exact(value, bridge ? [...ID_KEYS, ...BRIDGE_KEYS] : ID_KEYS)
    || !u64(value.dev) || !u64(value.birth) || value.birth === '0'
    || (bridge ? !fileId(value.ino) || value.nativeFileId !== value.ino
      || !BRIDGE_KEYS.slice(0, 3).every(key => u64(value[key])) || value.nodeIno === '0' || value.nodeBirth === '0'
      : !u64(value.ino) || value.ino === '0')) fail('OWNER_MAINTENANCE_IDENTITY');
}
function boundary(value) {
  if (!exact(value, ['basename', 'identity', 'bytes', 'sha256', 'lastSequence', 'lastRecordHash'])
    || !JOURNAL.test(value.basename ?? '') || !Number.isSafeInteger(value.bytes) || value.bytes < 1 || value.bytes > LIMIT
    || !HASH.test(value.sha256 ?? '') || !Number.isSafeInteger(value.lastSequence) || value.lastSequence < 1
    || !HASH.test(value.lastRecordHash ?? '')) fail('OWNER_MAINTENANCE_BOUNDARY');
  nativeIdentity(value.identity);
}
function hasMaintenance(state) { return object(state) && Object.hasOwn(state, 'maintenance'); }

// Returns the input, including unmodified legacy states. An own maintenance field
// (even undefined/null) always selects strict validation rather than legacy mode.
export function validateMaintenanceState(state) {
  if (!hasMaintenance(state)) return state;
  const value = state.maintenance;
  if (!exact(value, ['schema', 'minReader', 'transactionId', 'phase', 'prior', 'backup', 'proofSha256'])
    || value.schema !== 1 || value.minReader !== MIN_MAINTENANCE_READER
    || !UUID.test(value.transactionId ?? '') || value.transactionId === '00000000-0000-0000-0000-000000000000'
    || !['intent', 'committed'].includes(value.phase) || !HASH.test(value.proofSha256 ?? '')
    || !exact(value.prior, ['boundary', 'stateSha256', 'ownerSha256', 'rootAnchorSha256', 'bootstrapSha256'])
    || !['stateSha256', 'ownerSha256', 'rootAnchorSha256', 'bootstrapSha256'].every(key => HASH.test(value.prior[key] ?? ''))
    || !exact(value.backup, ['directoryIdentity', 'manifest'])
    || !exact(value.backup.manifest, ['identity', 'bytes', 'sha256'])
    || !Number.isSafeInteger(value.backup.manifest.bytes) || value.backup.manifest.bytes < 1
    || !HASH.test(value.backup.manifest.sha256 ?? '')) fail('OWNER_MAINTENANCE_STATE');
  boundary(value.prior.boundary);
  nativeIdentity(value.backup.directoryIdentity); nativeIdentity(value.backup.manifest.identity);
  nativeIdentity(state.rootIdentity); nativeIdentity(state.bootstrapIdentity); nativeIdentity(state.journalIdentity);
  if (!UUID.test(state.rootId ?? '') || state.rootId === '00000000-0000-0000-0000-000000000000'
    || !HASH.test(state.rootAnchor ?? '') || digest(state.rootAnchor) !== value.prior.rootAnchorSha256
    || (value.phase === 'intent' ? state.phase !== 'blocked'
      : !['starting', 'running', 'quiescing', 'blocked', 'recovering', 'stopped'].includes(state.phase))) fail('OWNER_MAINTENANCE_ROOT');
  return state;
}

// Identities are compared through the journal's existing physicalIdentity mapper;
// immutable metadata itself is never mapped or rewritten. The journal supplies
// priorState and exact prior boundary candidates across transport checkpoints.
export function assertMaintenanceTransition(previousState, event, nextState, context = {}) {
  validateMaintenanceState(previousState); validateMaintenanceState(nextState);
  const before = hasMaintenance(previousState) ? previousState.maintenance : null;
  const after = hasMaintenance(nextState) ? nextState.maintenance : null;
  const maintenanceEvent = event === 'maintenance-intent' || event === 'maintenance-commit';
  if (!before && !after) {
    if (maintenanceEvent) fail('OWNER_MAINTENANCE_TRANSITION');
    return;
  }
  if (!object(previousState) || !object(nextState) || !after) fail('OWNER_MAINTENANCE_DOWNGRADE');
  const sameIdentity = context.sameIdentity ?? isDeepStrictEqual;
  if (previousState.rootId !== nextState.rootId || (context.rootId !== undefined && nextState.rootId !== context.rootId)
    || previousState.rootAnchor !== nextState.rootAnchor
    || !sameIdentity(previousState.rootIdentity, nextState.rootIdentity)
    || !sameIdentity(previousState.bootstrapIdentity, nextState.bootstrapIdentity)) fail('OWNER_MAINTENANCE_ROOT');
  if (!before) {
    if (event !== 'maintenance-intent' || after.phase !== 'intent'
      || previousState.phase !== 'blocked' || !object(previousState.entries) || Object.keys(previousState.entries).length
      || previousState.pending !== null || !Array.isArray(previousState.barriers) || previousState.barriers.length) fail('OWNER_MAINTENANCE_TRANSITION');
    const priorState = context.priorState ?? previousState;
    const candidates = context.priorSnapshots ?? (context.boundaryCandidates ?? (context.previousBoundary ? [context.previousBoundary] : []))
      .map(candidate => ({ state: priorState, boundary: candidate }));
    if (!candidates.length || !candidates.some(candidate => {
      boundary(candidate.boundary);
      return sameIdentity(after.prior.boundary.identity, candidate.boundary.identity)
        && isDeepStrictEqual({ ...after.prior.boundary, identity: candidate.boundary.identity }, candidate.boundary)
        && after.prior.stateSha256 === digest(candidate.state) && after.prior.ownerSha256 === digest(candidate.state.owner)
        && after.prior.rootAnchorSha256 === digest(candidate.state.rootAnchor ?? null);
    })) fail('OWNER_MAINTENANCE_BINDING');
    // The intent changes only phase and adds metadata, apart from transport/dev
    // mapping already validated by the root codec. Every ownership field stays.
    const expected = structuredClone(previousState);
    expected.phase = 'blocked'; expected.maintenance = structuredClone(after);
    expected.journalIdentity = structuredClone(nextState.journalIdentity);
    const comparable = value => {
      const copy = structuredClone(value);
      delete copy.rootIdentity; delete copy.bootstrapIdentity;
      for (const [name, item] of Object.entries(copy.parents ?? {})) {
        const other = name in (nextState.parents ?? {}) ? nextState.parents[name] : null;
        if (!sameIdentity(item, other)) fail('OWNER_MAINTENANCE_BINDING');
        copy.parents[name] = other;
      }
      for (const [name, item] of Object.entries(copy.entries ?? {})) {
        const other = nextState.entries?.[name];
        if (!other || !sameIdentity(item.identity, other.identity) || !sameIdentity(item.parent, other.parent)) fail('OWNER_MAINTENANCE_BINDING');
        item.identity = other.identity; item.parent = other.parent;
      }
      return copy;
    };
    if (!isDeepStrictEqual(comparable(expected), comparable(nextState))) fail('OWNER_MAINTENANCE_BINDING');
    return;
  }
  if (!isDeepStrictEqual({ ...before, phase: after.phase }, after)) fail('OWNER_MAINTENANCE_REPLACED');
  if (event === 'checkpoint') {
    const expected = structuredClone(previousState);
    expected.journalIdentity = structuredClone(nextState.journalIdentity);
    if (!isDeepStrictEqual(expected, nextState)) fail('OWNER_MAINTENANCE_BINDING');
    return;
  }
  if (before.phase === 'intent') {
    if (event !== 'maintenance-commit' || after.phase !== 'committed' || nextState.phase !== 'stopped'
      || nextState.pending !== null || !Array.isArray(nextState.barriers) || nextState.barriers.length) fail('OWNER_MAINTENANCE_INCOMPLETE');
    const expected = structuredClone(previousState);
    expected.maintenance.phase = 'committed'; expected.phase = 'stopped'; expected.pending = null; expected.barriers = [];
    expected.journalIdentity = structuredClone(nextState.journalIdentity);
    if (!isDeepStrictEqual(expected, nextState)) fail('OWNER_MAINTENANCE_BINDING');
    return;
  }
  if (after.phase !== 'committed') fail('OWNER_MAINTENANCE_DOWNGRADE');
  if (maintenanceEvent) fail('OWNER_MAINTENANCE_TRANSITION');
}
