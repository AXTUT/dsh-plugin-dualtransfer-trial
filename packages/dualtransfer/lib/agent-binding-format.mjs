// Existing on-disk naming/DTO/reader facts only. These do not prove a grant or claim resources.
import { types } from 'node:util';

export const CHANNEL_RENEWAL_OWNER = 'host/channel-renewals-v1.owner.lock';
export const BINDING_NAMESPACE_READER = 8;
const UUID_SOURCE = '[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}';
const UUID = new RegExp(`^${UUID_SOURCE}$(?![\\s\\S])`);
const CORE_DIRECTORY = new RegExp(`^host/binding-${UUID_SOURCE}/core-${UUID_SOURCE}$(?![\\s\\S])`);
const CORE_OWNER = new RegExp(`^host/binding-${UUID_SOURCE}/core-${UUID_SOURCE}/owner\\.lock$(?![\\s\\S])`);
const RESOURCE = new RegExp(`^host/binding-${UUID_SOURCE}/(?:core-${UUID_SOURCE}(?:/.*)?|cursor-${UUID_SOURCE}\\.json)$(?![\\s\\S])`);
const LEGACY_PROOF = Object.freeze(['schema', 'rootId', 'directoryIdentity', 'bindingIdentity', 'coreIdentity', 'cursor', 'core']);
const GRANT_PROOF = Object.freeze(['schema', 'rootId', 'bindingId', 'grantId', 'directoryIdentity', 'bindingIdentity', 'coreIdentity', 'cursor', 'core']);
const fail = code => { throw Object.assign(new Error(code), { code }); };
function exact(value, required, optional = []) {
  if (!value || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value)
    || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) return false;
  const fields = Object.getOwnPropertyDescriptors(value), keys = Reflect.ownKeys(fields);
  return required.every(key => Object.hasOwn(fields, key)) && keys.every(key => typeof key === 'string'
    && [...required, ...optional].includes(key) && fields[key].enumerable && Object.hasOwn(fields[key], 'value'));
}
const validId = value => typeof value === 'string' && UUID.test(value);
export function bindingResourcePaths(input) {
  if (!exact(input, ['bindingId'], ['grantId']) || !validId(input.bindingId)
    || (Object.hasOwn(input, 'grantId') && input.grantId !== null && !validId(input.grantId))) fail('OWNER_BINDING_LAYOUT');
  const { bindingId, grantId = null } = input;
  const bindingDirectory = `host/binding-${bindingId}`;
  const coreDirectory = `${bindingDirectory}/${grantId === null ? 'core' : `core-${grantId}`}`;
  return Object.freeze({ bindingDirectory, coreDirectory, coreOwner: `${coreDirectory}/owner.lock`,
    cursor: `${bindingDirectory}/${grantId === null ? 'cursor.json' : `cursor-${grantId}.json`}` });
}
export const isBindingNamespaceDirectory = name => typeof name === 'string' && CORE_DIRECTORY.test(name);
export const isBindingNamespaceOwner = name => typeof name === 'string' && CORE_OWNER.test(name);
export const isBindingNamespaceResource = name => name === CHANNEL_RENEWAL_OWNER
  || typeof name === 'string' && RESOURCE.test(name);
export function isBindingResumeQuery(value) {
  return exact(value, ['bindingId', 'cursor'], ['grantId']) && validId(value.bindingId)
    && typeof value.cursor === 'boolean' && (!Object.hasOwn(value, 'grantId') || validId(value.grantId));
}
export function bindingResumeProofKeys(query) {
  if (!isBindingResumeQuery(query)) fail('OWNER_BINDING_RESUME_INPUT');
  return Object.hasOwn(query, 'grantId') ? GRANT_PROOF : LEGACY_PROOF;
}
export function bindingResumeProofMatchesQuery(value, query) {
  if (!isBindingResumeQuery(query)) return false;
  const grant = Object.hasOwn(query, 'grantId');
  return exact(value, grant ? GRANT_PROOF : LEGACY_PROOF) && value.schema === (grant ? 2 : 1)
    && (!grant || value.bindingId === query.bindingId && value.grantId === query.grantId)
    && (value.cursor !== null) === query.cursor;
}
export function validateBindingNamespaces(value) {
  const present = !!value && Object.hasOwn(value, 'bindingNamespaces');
  if (present && (!exact(value.bindingNamespaces, ['schema', 'minReader'])
    || value.bindingNamespaces.schema !== 1 || value.bindingNamespaces.minReader !== BINDING_NAMESPACE_READER)) fail('OWNER_BINDING_NAMESPACE_STATE');
  const names = [...Object.keys(value?.entries ?? {}), ...Object.keys(value?.retirement?.entries ?? {}),
    ...Object.keys(value?.parents ?? {}), ...Object.keys(value?.retirement?.parents ?? {}), value?.pending?.path];
  if (!present && names.some(isBindingNamespaceResource)) fail('OWNER_BINDING_NAMESPACE_REQUIRED');
  return present;
}
export function assertBindingNamespaceTransition(previous, event, next) {
  const before = validateBindingNamespaces(previous), after = validateBindingNamespaces(next);
  if (before && !after) fail('OWNER_BINDING_NAMESPACE_DOWNGRADE');
  if (!before && after && (!previous || previous.pending !== null || event !== 'claim-intent'
    || next.pending?.kind !== 'claim' || next.pending.path !== CHANNEL_RENEWAL_OWNER)) fail('OWNER_BINDING_NAMESPACE_TRANSITION');
}
