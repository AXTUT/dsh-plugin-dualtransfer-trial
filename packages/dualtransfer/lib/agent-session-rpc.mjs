// A separate owner-only route. Neither an Agent tool nor a paired device can
// register or resume a Session through this RPC.
import { types } from 'node:util';
const SESSION = /^session-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u;
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u;
const KEYS = { status: ['sessionId'], history: ['sessionId', 'beforeSeq', 'limit'], register: ['sessionId', 'confirm', 'label'], unregister: ['sessionId', 'confirm'],
  unregisterTarget: ['sessionId', 'confirm', 'targetSessionId'], remoteSending: ['sessionId', 'confirm', 'targetDeviceId', 'targetSessionId', 'enabled'],
  prepareAssociation: ['sessionId', 'targetDeviceId', 'targetSessionId'],
  associate: ['sessionId', 'confirm', 'targetDeviceId', 'targetSessionId', 'enabled', 'confirmationId'],
  prepareGroupSend: ['sessionId', 'associationRevision', 'text'],
  send: ['sessionId', 'confirm', 'associationRevision', 'text', 'targetDeviceId', 'targetSessionId'] };
const fail = code => { throw Object.assign(new Error(code), { code }); };
function exact(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || types.isProxy(value)
    || ![Object.prototype, null].includes(Object.getPrototypeOf(value))
    || Reflect.ownKeys(value).length !== keys.length
    || keys.some(key => { const d = Object.getOwnPropertyDescriptor(value, key); return !d || !Object.hasOwn(d, 'value'); })) fail('INVALID_INPUT');
}
export function createAgentSessionRpcHandler(ctx, connection, controller, resolveContext, isBrowser = peer => peer === connection.browserPeer) {
  const owner = peer => peer?.principal?.kind === 'owner' && isBrowser(peer) && connection.allowsRemoteAuthorities !== true;
  return async (method, request, signal, peer) => {
    try {
      if (!owner(peer)) fail('FORBIDDEN');
      if (method !== 'session') fail('NOT_FOUND');
      exact(request, ['action', 'payload']);
      const { action, payload } = request;
      if (typeof action !== 'string' || !Object.hasOwn(KEYS, action)) fail('INVALID_INPUT');
      const data = key => payload && typeof payload === 'object' && !types.isProxy(payload)
        ? Object.getOwnPropertyDescriptor(payload, key) : undefined;
      const all = action === 'send' && !!data('allAssociated');
      const removing = action === 'prepareAssociation' && !!data('enabled');
      const observing = action === 'status' || action === 'history';
      const preparing = action === 'prepareGroupSend' || action === 'prepareAssociation';
      const needsProof = all || action === 'associate';
      if (needsProof && !data('confirmationId')) fail('SESSION_CONFIRMATION_REQUIRED');
      const filteringHistory = action === 'history' && !!data('otherDeviceId');
      exact(payload, all ? ['sessionId', 'confirm', 'allAssociated', 'confirmationId']
        : removing ? [...KEYS.prepareAssociation, 'enabled', 'associationRevision']
          : filteringHistory ? [...KEYS.history, 'otherDeviceId'] : KEYS[action]);
      if (typeof payload.sessionId !== 'string' || !SESSION.test(payload.sessionId)
        || (!observing && !preparing && payload.confirm !== true) || all && payload.allAssociated !== true
        || needsProof && (typeof payload.confirmationId !== 'string' || !UUID.test(payload.confirmationId))
        || removing && (payload.enabled !== false || typeof payload.associationRevision !== 'string' || !UUID.test(payload.associationRevision))
        || (action === 'register' && (typeof payload.label !== 'string' || payload.label.length > 80 || /[\u0000-\u001f\u007f]/u.test(payload.label)))) fail('INVALID_INPUT');
      if (action === 'history' && (!(payload.beforeSeq === null || Number.isSafeInteger(payload.beforeSeq) && payload.beforeSeq > 0)
        || !Number.isSafeInteger(payload.limit) || payload.limit < 1 || payload.limit > 20
        || filteringHistory && !(payload.otherDeviceId === null || typeof payload.otherDeviceId === 'string' && UUID.test(payload.otherDeviceId)))) fail('INVALID_INPUT');
      if (['unregisterTarget', 'remoteSending', 'associate', 'prepareAssociation'].includes(action) || action === 'send' && !all) {
        if (typeof payload.targetSessionId !== 'string' || !SESSION.test(payload.targetSessionId)) fail('INVALID_INPUT');
      }
      if (['remoteSending', 'associate', 'prepareAssociation'].includes(action) || action === 'send' && !all) {
        if (typeof payload.targetDeviceId !== 'string' || !UUID.test(payload.targetDeviceId)) fail('INVALID_INPUT');
      }
      if (['remoteSending', 'associate'].includes(action) && typeof payload.enabled !== 'boolean') fail('INVALID_INPUT');
      if ((action === 'prepareGroupSend' || action === 'send' && !all) && (typeof payload.associationRevision !== 'string'
        || !UUID.test(payload.associationRevision) || typeof payload.text !== 'string')) fail('INVALID_INPUT');
      const current = () => owner(peer) && !signal?.aborted;
      if (!current()) fail('INVALID_CONTEXT');
      const valid = await resolveContext(ctx, payload.sessionId, { signal, observation: action !== 'register', assertCurrent: current });
      const assert = () => current() && valid() === true;
      if (!assert()) fail('INVALID_CONTEXT');
      const value = await controller.sessionAction(action, Object.freeze({ ...payload }), assert, signal);
      if (!assert()) fail('INVALID_CONTEXT');
      return { ok: true, value };
    } catch (error) {
      const code = /^[A-Z][A-Z0-9_]{0,95}$/u.test(error?.code || '') ? error.code : 'SESSION_OPERATION_FAILED';
      return { ok: false, error: { code, message: 'Session操作未确认。' } };
    }
  };
}
