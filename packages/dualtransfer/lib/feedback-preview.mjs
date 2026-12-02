import { safeFailureCode } from './agent-failure.mjs';

const CATEGORIES = new Set(['in-use', 'blocked', 'suggestion']);
const PLATFORMS = new Set(['darwin', 'win32', 'linux', 'unknown']);
const MAX_NOTE_BYTES = 4096, MAX_PREVIEW_BYTES = 8192;
const VERSION = /^v?\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?$(?![\s\S])/;
const EXTRA_CODES = new Set(`AGENT_QUERY_RETIRED AGENT_OWNER_ACTION_RETIRED
AGENT_PEER_DISCONNECTED AGENT_PEER_OWNER_REQUIRED AGENT_PEER_CONNECT_TIMEOUT AGENT_PEER_CONNECTION_PENDING
AGENT_PEER_OPTIONS_INVALID AGENT_PEER_AUTHENTICATION_FAILED AGENT_PEER_NOT_READY AGENT_PEER_ENDPOINT_INVALID
AGENT_PEER_FRAME_INVALID AGENT_PEER_TARGET_INVALID AGENT_COMMUNICATION_CHECK_UNSUPPORTED
AGENT_PAIR_ALREADY_PRESENT AGENT_PAIRING_EXPIRED AGENT_PAIRING_INVALID AGENT_PAIRING_APPROVAL_REQUIRED
AGENT_INVITATION_INVALID AGENT_INVITATION_TTL_INVALID AGENT_LAN_DISCOVERY_OPTIONS_INVALID AGENT_LAN_DISCOVERY_FAILED
AGENT_LAN_DISCOVERY_STOPPED AGENT_LAN_DISCOVERY_ABORTED AGENT_LAN_DISCOVERY_PENDING`.split(/\s+/));

function failure(code) { const error = new Error(code); error.code = code; return error; }
function descriptor(value, key) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  try { return Object.getOwnPropertyDescriptor(value, key); } catch { return undefined; }
}
function own(value, key) { const item = descriptor(value, key); return item && Object.hasOwn(item, 'value') ? item.value : undefined; }
function version(value) { return typeof value === 'string' && value.length <= 80 && VERSION.test(value) ? value : 'unknown'; }
function boolean(value) { return typeof value === 'boolean' ? value : null; }
function redact(value) {
  return value
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[credential]')
    .replace(/\b(?:dtagent|dualtransfer)[a-z0-9_-]*[.:][A-Za-z0-9_-]+/gi, '[invitation]')
    .replace(/\b(?:authorization|proxy-authorization|cookie|set-cookie)\s*[:=]\s*[^\r\n]*/gi, '[credential]')
    .replace(/\b(?:Bearer|Basic)\s+[A-Za-z0-9+/_=.-]+/gi, '[credential]')
    .replace(/\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b/g, '[credential]')
    .replace(/(\b(?:authorization|proxy-authorization|cookie|set-cookie|password|passwd|pwd|secret|token|access[_-]?token|refresh[_-]?token|api[_-]?key|private[_-]?key|pair[_-]?key|invitation|invite|session[_-]?id|device[_-]?id|pairing[_-]?id|generation)\s*["']?\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}&\]]+)/gi, '$1[credential]')
    .replace(/\b(?:https?|wss?|ftp|smb|file):\/\/[^\s<>"']+/gi, '[url]')
    .replace(/(["'])(?:[A-Za-z]:[\\/]|\/|\\\\)[^\r\n]*?\1/g, '[path]')
    .replace(/\b[A-Za-z]:[\\/][^\r\n]*/g, '[path]')
    .replace(/\\\\[^\r\n]*/g, '[path]')
    .replace(/\/(?:Users|home|private|var|tmp|Volumes|Applications|root|etc|opt|usr|mnt|run)(?:\/[^\s<>"']*)?/g, '[path]')
    .replace(/(^|[\s("'=：:\[{])\/(?!\/)[^\s<>"']+/g, '$1[path]')
    .replace(/\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b/gi, '[identifier]')
    .replace(/\b[0-9a-f]{32,}\b/gi, '[credential]')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, ' ');
}

// User-requested preview only: no snapshot traversal, persistence, submission or telemetry.
// Callers supply observed facts; in particular an absent communication result stays null.
export function createFeedbackPreview(input = {}) {
  const category = own(input, 'category');
  if (!CATEGORIES.has(category)) throw failure('AGENT_FEEDBACK_CATEGORY_INVALID');
  const noteDescriptor = descriptor(input, 'note'), note = own(input, 'note');
  if ((noteDescriptor && !Object.hasOwn(noteDescriptor, 'value')) || (note !== undefined
    && (typeof note !== 'string' || Buffer.byteLength(note, 'utf8') > MAX_NOTE_BYTES))) throw failure('AGENT_FEEDBACK_NOTE_INVALID');
  const environment = own(input, 'environment'), readiness = own(input, 'readiness');
  const platform = own(environment, 'platform'), code = own(input, 'failureCode');
  const preview = {
    schema: 'dualtransfer.feedback-preview.v1', category,
    ...(note === undefined ? {} : { note: redact(note) }),
    environment: Object.freeze({ loadedVersion: version(own(environment, 'loadedVersion')), diskVersion: version(own(environment, 'diskVersion')),
      hostVersion: version(own(environment, 'hostVersion')), platform: PLATFORMS.has(platform) ? platform : 'unknown' }),
    readiness: Object.freeze({ serviceRunning: boolean(own(readiness, 'serviceRunning')), peerConnected: boolean(own(readiness, 'peerConnected')),
      localReceivingApproved: boolean(own(readiness, 'localReceivingApproved')), peerReceivingApproved: boolean(own(readiness, 'peerReceivingApproved')),
      communicationPassed: boolean(own(readiness, 'communicationPassed')) }),
    ...(typeof code === 'string' && (safeFailureCode(code) === code || EXTRA_CODES.has(code)) ? { failureCode: code } : {}),
  };
  if (Buffer.byteLength(JSON.stringify(preview), 'utf8') > MAX_PREVIEW_BYTES) throw failure('AGENT_FEEDBACK_NOTE_INVALID');
  return Object.freeze(preview);
}
