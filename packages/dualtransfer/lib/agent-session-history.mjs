// A local display history, separate from InboxCore, its acknowledgements and the
// paired binding's business ledger. It never participates in routing or recovery.
import path from 'node:path';
import fs from 'node:fs';
import { atomicPrivate, readPrivate, safeDirectory } from './private-fs.mjs';

const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u;
const SESSION = /^session-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u;
const MESSAGE_ID = new RegExp(UUID.source, 'iu');
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/u;
const ROW_KEYS = ['seq', 'key', 'messageId', 'direction', 'source', 'target', 'text', 'createdAt', 'status', 'errorCode'];
const STORE_BYTES = 1024 * 1024, STORE_ROWS = 200, PAGE_BYTES = 65536;
const bytes = value => Buffer.byteLength(JSON.stringify(value), 'utf8');
const uuid = value => typeof value === 'string' && value.length === 36 && UUID.test(value);
const session = value => typeof value === 'string' && value.length === 44 && SESSION.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, keys) => value && typeof value === 'object' && !Array.isArray(value)
  && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const fail = code => { throw Object.assign(new Error(code), { code }); };

function fileFor(directory, deviceId, sessionId) {
  if (!path.isAbsolute(directory) || !uuid(deviceId) || !session(sessionId)) fail('SESSION_HISTORY_READ_FAILED');
  return path.join(directory, `session-history-v1-${sessionId.slice(8)}.json`);
}
function endpoint(value) {
  return exact(value, ['deviceId', 'sessionId', 'label']) && uuid(value.deviceId) && session(value.sessionId)
    && typeof value.label === 'string' && value.label.length <= 80 && value.label.isWellFormed() && !CONTROL.test(value.label);
}
function validRow(row, deviceId, sessionId) {
  if (!exact(row, ROW_KEYS) || !positive(row.seq) || !uuid(row.key) || typeof row.messageId !== 'string'
    || row.messageId.length !== 36 || !MESSAGE_ID.test(row.messageId) || !endpoint(row.source) || !endpoint(row.target)
    || typeof row.text !== 'string' || !row.text.isWellFormed() || Buffer.byteLength(row.text, 'utf8') > 8192
    || !Number.isSafeInteger(row.createdAt) || row.createdAt < 0
    || !(row.errorCode === null || typeof row.errorCode === 'string' && /^[A-Z][A-Z0-9_]{0,95}$/u.test(row.errorCode))) return false;
  if (row.direction === 'in') return row.target.deviceId === deviceId && row.target.sessionId === sessionId
    && row.status === 'queued' && row.errorCode === null;
  return row.direction === 'out' && row.source.deviceId === deviceId && row.source.sessionId === sessionId
    && ['queued', 'accepted', 'failed', 'uncertain'].includes(row.status)
    && (['queued', 'accepted'].includes(row.status) ? row.errorCode === null : row.errorCode !== null);
}
function load(file, deviceId, sessionId) {
  const data = readPrivate(file);
  if (data === null) return { schema: 1, deviceId, sessionId, tail: 0, limited: false, items: [] };
  if (!exact(data, ['schema', 'deviceId', 'sessionId', 'tail', 'limited', 'items']) || data.schema !== 1
    || data.deviceId !== deviceId || data.sessionId !== sessionId || !positive(data.tail) || typeof data.limited !== 'boolean'
    || !Array.isArray(data.items) || data.items.length < 1 || data.items.length > STORE_ROWS || bytes(data) + 1 > STORE_BYTES
    || data.tail < data.items.length || data.limited !== (data.tail > data.items.length)) fail('SESSION_HISTORY_READ_FAILED');
  const seen = new Set();
  for (const [offset, row] of data.items.entries()) {
    if (!validRow(row, deviceId, sessionId) || row.seq !== data.tail - offset) fail('SESSION_HISTORY_READ_FAILED');
    const key = `${row.direction}:${row.key}`;
    if (seen.has(key)) fail('SESSION_HISTORY_READ_FAILED');
    seen.add(key);
  }
  return data;
}

export function sessionHistoryPage({ directory, deviceId, sessionId, beforeSeq, limit, recordingError = null, otherDeviceId }) {
  if (otherDeviceId !== undefined && otherDeviceId !== null && !uuid(otherDeviceId)) fail('INVALID_INPUT');
  const byDevice = otherDeviceId !== undefined;
  const base = { protocol: 'dualtransfer-session-history-v1', deviceId, sessionId, available: directory !== null,
    items: [], hasMore: false, nextBeforeSeq: null, limited: false, recordingError,
    ...(byDevice ? { otherDeviceId, devices: [] } : {}) };
  if (directory === null) return base;
  if (!(beforeSeq === null || positive(beforeSeq)) || !positive(limit) || limit > 20) fail('INVALID_INPUT');
  try {
    const saved = load(fileFor(directory, deviceId, sessionId), deviceId, sessionId);
    const otherDevice = row => (row.direction === 'in' ? row.source : row.target).deviceId;
    if (byDevice) base.devices = [...new Set(saved.items.map(otherDevice))];
    let size = 0;
    for (const { key: _key, ...row } of saved.items) {
      if (otherDeviceId && otherDevice(row) !== otherDeviceId || beforeSeq !== null && row.seq >= beforeSeq) continue;
      const rowBytes = bytes(row);
      if (base.items.length >= limit || size + rowBytes > PAGE_BYTES) { base.hasMore = true; break; }
      base.items.push(row); size += rowBytes;
    }
    base.limited = saved.limited;
    base.nextBeforeSeq = base.hasMore ? base.items.at(-1).seq : null;
    return base;
  } catch { fail('SESSION_HISTORY_READ_FAILED'); }
}

export function appendSessionHistory(directory, deviceId, sessionId, entries, assert) {
  if (!entries.length) return;
  assert();
  // The product root is prepared and held by the existing owner. A display
  // update cannot initialize it, acquire its own lease, or substitute a root.
  if (!safeDirectory(directory)) fail('SESSION_HISTORY_WRITE_FAILED');
  const root = fs.lstatSync(directory, { bigint: true });
  const assertRoot = () => {
    assert();
    const current = fs.lstatSync(directory, { bigint: true });
    if (!current.isDirectory() || current.dev !== root.dev || current.ino !== root.ino || current.mode !== root.mode
      || current.uid !== root.uid || current.gid !== root.gid) fail('SESSION_HISTORY_WRITE_FAILED');
  };
  const file = fileFor(directory, deviceId, sessionId), saved = load(file, deviceId, sessionId);
  const seen = new Map(saved.items.map(row => [`${row.direction}:${row.key}`, row]));
  let changed = false;
  for (const input of entries) {
    const key = `${input.direction}:${input.key}`, previous = seen.get(key);
    const verified = previous?.status === 'uncertain' && ['queued', 'accepted'].includes(input.status) && previous.text === input.text;
    if (previous && !verified) continue;
    const row = previous ? { ...previous, status: input.status, errorCode: null } : { ...input, seq: saved.tail + 1 };
    if (!validRow(row, deviceId, sessionId)) fail('SESSION_HISTORY_WRITE_FAILED');
    if (previous) saved.items[saved.items.indexOf(previous)] = row;
    else { saved.tail = row.seq; saved.items.unshift(row); }
    seen.set(key, row); changed = true;
  }
  if (!changed) return;
  const sizes = saved.items.map(row => bytes(row) + 1);
  let size = bytes({ ...saved, items: [] }) + sizes.reduce((total, amount) => total + amount, 0);
  while (saved.items.length > STORE_ROWS || size > STORE_BYTES) {
    saved.items.pop(); size -= sizes.pop(); saved.limited = true;
  }
  assertRoot(); atomicPrivate(file, saved); assertRoot();
}
