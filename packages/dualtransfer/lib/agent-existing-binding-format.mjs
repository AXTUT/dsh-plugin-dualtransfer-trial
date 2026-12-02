// Existing persisted binding facts only: no IO, writer, grant creation or authority.
import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { failure } from './private-fs.mjs';

const strictPattern = expression => Object.freeze({ test: value => typeof value === 'string' && expression.test(value) });
const UUID = strictPattern(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$(?![\s\S])/u);
const GRANT = strictPattern(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$(?![\s\S])/u);
const SESSION = strictPattern(/^session-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$(?![\s\S])/u);
const HASH = strictPattern(/^[0-9a-f]{64}$(?![\s\S])/u);
const CODE = strictPattern(/^[A-Z][A-Z0-9_]{1,95}$(?![\s\S])/u);
const LIMIT = 128 * 1024, MAX_GRANTS = 32;
const SCOPE = ['pairingId', 'generation', 'localDeviceId', 'peerDeviceId', 'localTargetToken', 'peerTargetToken'];
const RIGHTS = Object.freeze({ receiveNew: true, dispatchNew: true, userInitiatedSend: false,
  projectWrite: false, adoptOldResources: false, redispatchR56: false });
const TRANSITIONS = Object.freeze({ intent: ['activating', 'hold'], activating: ['prepared', 'hold', 'stopping'],
  restoring: ['prepared', 'hold', 'stopping'], prepared: ['active', 'hold', 'stopping'],
  active: ['hold', 'stopping'], hold: ['stopping'], stopping: ['stopped', 'hold'], stopped: [] });
const fail = code => { throw failure(code); };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const integer = value => Number.isSafeInteger(value) && value >= 0;
const digest = value => createHash('sha256').update(JSON.stringify(value), 'utf8').digest('hex');
function exact(value, keys) {
  if (!value || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value)
    || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) fail('RENEWAL_STORE_INVALID');
  const own = Reflect.ownKeys(value);
  if (own.length !== keys.length || own.some(key => typeof key !== 'string' || !keys.includes(key)
    || !Object.getOwnPropertyDescriptor(value, key)?.enumerable
    || !Object.hasOwn(Object.getOwnPropertyDescriptor(value, key), 'value'))) fail('RENEWAL_STORE_INVALID');
  return Object.fromEntries(keys.map(key => [key, value[key]]));
}
function nullableDigest(value) { return value === null || typeof value === 'string' && HASH.test(value); }
function resource(value, bindingId, grantId) {
  if (value === null) return null;
  const r = exact(value, ['bindingId', 'grantId', 'generation', 'proofDigest']);
  if (r.bindingId !== bindingId || r.grantId !== grantId || !UUID.test(r.generation ?? '')
    || r.generation === grantId || !HASH.test(r.proofDigest ?? '')) fail('RENEWAL_RESOURCE_INVALID');
  return r;
}
export function normalizeChannelRenewalGrant(value) {
  const g = exact(value, ['schema', 'authorityKind', 'grantId', 'authorizationRevision', 'resourceGenerationId',
    'originalSessionId', 'originalHostBindingId', 'originalSessionBindingId', 'rootId', 'ownerRunId',
    'original', 'scope', 'sessionRouteToken', 'rights', 'consent', 'phase', 'resources', 'previousGrantDigest', 'errorCode']);
  if (g.schema !== 1 || g.authorityKind !== 'channel-renewal-v1' || !GRANT.test(g.grantId ?? '')
    || g.resourceGenerationId !== g.grantId || !integer(g.authorizationRevision) || g.authorizationRevision === 0
    || !SESSION.test(g.originalSessionId ?? '') || !UUID.test(g.originalHostBindingId ?? '')
    || !UUID.test(g.originalSessionBindingId ?? '') || g.originalHostBindingId === g.originalSessionBindingId
    || !UUID.test(g.rootId ?? '') || !UUID.test(g.ownerRunId ?? '') || !UUID.test(g.sessionRouteToken ?? '')
    || typeof g.phase !== 'string' || !Object.hasOwn(TRANSITIONS, g.phase) || !nullableDigest(g.previousGrantDigest)
    || !(g.errorCode === null || typeof g.errorCode === 'string' && CODE.test(g.errorCode))) fail('RENEWAL_STORE_INVALID');
  const original = exact(g.original, ['hostRevision', 'sessionLedgerRevision', 'fourSourceHashes']);
  if (!integer(original.hostRevision) || original.hostRevision === 0 || !integer(original.sessionLedgerRevision)) fail('RENEWAL_STORE_INVALID');
  original.fourSourceHashes = exact(original.fourSourceHashes, ['identity', 'hostBook', 'sessionLedger', 'originalTaskJournal']);
  // New grants never adopt old Core state. null explicitly means that journal was not read.
  if (Object.entries(original.fourSourceHashes).some(([key, value]) => !(key === 'originalTaskJournal' && value === null)
    && (typeof value !== 'string' || !HASH.test(value)))) fail('RENEWAL_STORE_INVALID');
  const scope = exact(g.scope, SCOPE);
  if (SCOPE.slice(0, 4).some(key => typeof scope[key] !== 'string' || !UUID.test(scope[key]))
    || SCOPE.slice(4).some(key => typeof scope[key] !== 'string' || !HASH.test(scope[key]))
    || scope.localDeviceId === scope.peerDeviceId) fail('RENEWAL_STORE_INVALID');
  const rights = exact(g.rights, Object.keys(RIGHTS));
  if (!same(rights, RIGHTS)) fail('RENEWAL_RIGHTS_INVALID');
  const consent = exact(g.consent, ['previewDigest', 'nonceDigest', 'ownerContextDigest', 'expectedLedgerRevision',
    'runtimeJournalDigest', 'confirmedAt']);
  if (['previewDigest', 'nonceDigest', 'ownerContextDigest', 'runtimeJournalDigest'].some(key => !HASH.test(consent[key] ?? ''))
    || !integer(consent.expectedLedgerRevision) || !integer(consent.confirmedAt) || consent.confirmedAt === 0) fail('RENEWAL_STORE_INVALID');
  const resources = exact(g.resources, ['host', 'session']);
  resources.host = resource(resources.host, g.originalHostBindingId, g.grantId);
  resources.session = resource(resources.session, g.originalSessionBindingId, g.grantId);
  if (['restoring', 'prepared', 'active'].includes(g.phase) && (!resources.host || !resources.session)) fail('RENEWAL_RESOURCE_INVALID');
  if (g.phase === 'intent' && (resources.host !== null || resources.session !== null)) fail('RENEWAL_RESOURCE_INVALID');
  if (g.phase === 'hold' ? g.errorCode === null : g.errorCode !== null) fail('RENEWAL_STORE_INVALID');
  return { ...g, original, scope, rights, consent, resources };
}
export function normalizeChannelRenewalLedger(value, rootId) {
  if (typeof rootId !== 'string' || !UUID.test(rootId)) fail('RENEWAL_STORE_INVALID');
  if (value === null) return { schema: 1, kind: 'channel-renewals-v1', rootId, revision: 0, grants: [] };
  const ledger = exact(value, ['schema', 'kind', 'rootId', 'revision', 'grants']);
  if (ledger.schema !== 1 || ledger.kind !== 'channel-renewals-v1' || ledger.rootId !== rootId || !UUID.test(rootId ?? '')
    || !integer(ledger.revision) || !Array.isArray(ledger.grants) || types.isProxy(ledger.grants)
    || ledger.grants.length === 0 || ledger.grants.length > MAX_GRANTS
    || Reflect.ownKeys(ledger.grants).length !== ledger.grants.length + 1 || ledger.revision < ledger.grants.length) fail('RENEWAL_STORE_INVALID');
  const seen = new Set(), nonces = new Set();
  ledger.grants = Array.from({ length: ledger.grants.length }, (_, index) => {
    const descriptor = Object.getOwnPropertyDescriptor(ledger.grants, String(index));
    if (!descriptor || !Object.hasOwn(descriptor, 'value')) fail('RENEWAL_STORE_INVALID');
    const grant = normalizeChannelRenewalGrant(descriptor.value);
    if (grant.rootId !== rootId || grant.authorizationRevision !== index + 1 || seen.has(grant.grantId)
      || nonces.has(grant.consent.nonceDigest) || index === 0 && grant.previousGrantDigest !== null) fail('RENEWAL_STORE_INVALID');
    seen.add(grant.grantId); nonces.add(grant.consent.nonceDigest); return grant;
  });
  for (let index = 1; index < ledger.grants.length; index++) {
    if (!['hold', 'stopped'].includes(ledger.grants[index - 1].phase)
      || ledger.grants[index].previousGrantDigest !== digest(ledger.grants[index - 1])) fail('RENEWAL_STORE_INVALID');
  }
  if (Buffer.byteLength(JSON.stringify(ledger), 'utf8') > LIMIT) fail('RENEWAL_STORE_FULL');
  return ledger;
}

// Existing-only callers must never turn missing data into a first binding.
export function normalizeExistingBindingLedger(value, rootId) {
  if (value === null || value === undefined) fail('EXISTING_BINDING_LEDGER_MISSING');
  return normalizeChannelRenewalLedger(value, rootId);
}
