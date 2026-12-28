// Cooperative private-UID ownership protocol. This is not a repair/admin Tool.
// A stable bootstrap id and one kernel guard cover the WHOLE runtime set.
// Unproven or partially written states require maintenance. A verified
// interrupted stop can retire its old owners without replaying business work.
// No PID-only inference, pathname deletion, rename/CAS claim, or weak fallback.
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import { createHash, randomUUID } from 'node:crypto';
import { isDeepStrictEqual, types } from 'node:util';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as native from './agent-owner-platform.mjs';
import { createOwnerJournal } from './agent-owner-journal.mjs';
import { createOwnerRoot } from './agent-owner-root.mjs';
import { normalizeExistingBindingLedger } from './agent-existing-binding-format.mjs';
import { nativeIdentity as validateHistoryNativeIdentity } from './agent-owner-history-format.mjs';
import { CHANNEL_RENEWAL_OWNER, isBindingNamespaceDirectory, isBindingNamespaceOwner, validateBindingNamespaces, BINDING_NAMESPACE_READER, bindingResourcePaths, isBindingResumeQuery, bindingResumeProofKeys, bindingResumeProofMatchesQuery } from './agent-binding-format.mjs';

const PROTOCOL = 'dsh-owner-set-v2';
const LIMIT = 4 * 1024 * 1024;
const CORE_LIMIT = 32 * 1024 * 1024;
const MEMBER_LIMIT = 128;
const ROOT_FILE = '.runtime-root-v2.json';
const CONTROL = '.runtime-ownership-v2';
const JOURNAL = 'journal.jsonl';
const BROKER = fileURLToPath(new URL('./agent-owner-file-op.mjs', import.meta.url));
const REGISTRY = Symbol.for('dsh.dualtransfer.runtime-owner-set.v2');
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const STARTUP_CLIENT = 'provider/client.json';
const STARTUP_OWNERS = ['owner.lock', 'peer/identity/peer-identity.owner.lock',
  'provider/agent-node-provider.owner.lock', 'provider/messages/agent-message-store.owner.lock'];
const FIXED = [...STARTUP_OWNERS, 'host/agent-host-owner.lock', STARTUP_CLIENT];
const CONTROLLER_STOP_STAGES = new Set(['controller-stop', 'host-dispose', 'host-retire', 'core-close',
  'transport-stop', 'provider-drain', 'provider-stop', 'store-close', 'identity-close']);
const coreBindingId = name => typeof name === 'string'
  ? /^host\/binding-([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\/core\/owner\.lock$(?![\s\S])/.exec(name)?.[1] : undefined;
const windowsFileTime = value => typeof value === 'string' && /^[1-9][0-9]{0,19}$(?![\s\S])/.test(value)
  && BigInt(value) <= 0xffffffffffffffffn;
const DIRECTORIES = ['', 'peer', 'peer/identity', 'provider', 'provider/messages', 'host', CONTROL];
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const bytesOf = value => Buffer.from(JSON.stringify(value) + '\n');
const triple = stat => ({ dev: String(stat.dev), ino: String(stat.ino), birth: String(stat.birthtimeNs) });
const same = (a, b) => !!a && !!b && ['dev', 'ino', 'birth'].every(key => a[key] === b[key]);
function refusal(code) { return Object.assign(new Error(code), { code }); }
function safeCode(error) {
  return typeof error?.code === 'string' && /^[A-Z][A-Z0-9_]{1,95}$/.test(error.code)
    ? error.code : 'OWNER_OPERATION_FAILED';
}
function object(value) { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function roleFor(relative) {
  if (FIXED.includes(relative)) return relative;
  if (/^host\/binding-[0-9a-f-]{36}\/(?:core\/)?owner\.lock$/.test(relative)) return 'binding-core';
  throw refusal('OWNER_ROLE_UNSUPPORTED');
}
function registry() {
  if (!(globalThis[REGISTRY] instanceof Map)) Object.defineProperty(globalThis, REGISTRY, { value: new Map() });
  return globalThis[REGISTRY];
}

// Historical role recognition is not permission to create or claim a member.
function recordedRoleFor(relative) {
  if (relative === CHANNEL_RENEWAL_OWNER) return 'channel-renewals';
  if (isBindingNamespaceOwner(relative)) return 'binding-core';
  return roleFor(relative);
}

export function createRuntimeOwnership({ directory, legacyOrigin }, seams = {}) {
  // Explicit seam objects retain their original getter/call/failure behavior.
  const hasExternalSeams = arguments.length > 1;
  if (typeof directory !== 'string' || !path.isAbsolute(directory) || directory.includes('\0')) throw refusal('OWNER_DIRECTORY_INVALID');
  const root = path.resolve(directory);
  const platform = seams.platform ?? native;
  const directories = new Map();
  const heldFiles = new Map();
  const nativeAnchors = [];
  const barriers = new Set();
  const leases = new Map();
  const mine = {};
  let server = null;
  let kernelGuard = null;
  let directoryQuerySession = null;
  let ioGuardKey = null;
  let ioGuardPort = null;
  let guardHeld = false;
  let registered = false;
  let opened = false;
  let revoked = false;
  let closed = false;
  let poisoned = false;
  let childUncertain = false;
  let effects = false;
  let diagnostic = null;
  let identity = null;
  let bootstrap = null;
  let journal = null;
  let journalStore = null;
  let state = null;
  let rootEvidence = null, rootStore = null;
  let rootInitializing = false, rootTransition = false, rootFirstEvent = null;

  const historicalSame = (a, b) => rootStore ? rootStore.sameIdentity(a, b) : same(a, b);
  function verifyPersistentDirectory(file) {
    if (!rootEvidence || (file !== root && !file.startsWith(root + path.sep))) return;
    const observed = platform.persistentDirectoryIdentity(file);
    if (observed.protocol !== 'dsh-owner-root-evidence-v1' || observed.platform !== identity.platform
      || observed.persistentFileIds !== true || observed.boot !== identity.boot
      || observed.machineId !== rootEvidence.machineId || observed.volumeId !== rootEvidence.volumeId
      || !same(observed.identity, directories.get(file)?.identity)) throw refusal('OWNER_ROOT_IDENTITY');
    assertDirectoryPaths();
  }

  const relative = file => {
    const absolute = path.resolve(file);
    const name = path.relative(root, absolute).split(path.sep).join('/');
    if (!name || name === '..' || name.startsWith('../') || path.isAbsolute(name)) throw refusal('OWNER_PATH_OUTSIDE');
    return name;
  };
  function mark(error) {
    diagnostic ??= safeCode(error);
    poisoned = true;
    if (state) state.phase = 'blocked';
    return error instanceof Error ? error : refusal(diagnostic);
  }
  function checkPrivate(stat, isDirectory = false) {
    if (isDirectory ? !stat.isDirectory() : !stat.isFile()) throw refusal('OWNER_FILE_TYPE');
    if (process.platform === 'darwin' && (stat.uid !== BigInt(process.getuid()) || (stat.mode & 0o077n))) throw refusal('OWNER_PRIVATE_REQUIRED');
    if (!isDirectory && stat.nlink !== 1n) throw refusal('OWNER_FILE_LINKED');
  }
  function assertDirectoryPaths() {
    const heldReader = directoryQuerySession ?? platform;
    if (process.platform === 'win32' && typeof heldReader.directoryIdentities === 'function') {
      // Each original check point obtains fresh evidence; never cache across
      // a seam, IO operation, await, lease or run. Parents may exceed one batch.
      const entries = [...directories];
      for (let offset = 0; offset < entries.length; offset += 128) {
        const batch = entries.slice(offset, offset + 128);
        // The existing session re-proves every requested path, including parents
        // held by the original anchors; its initial hold set is not a query limit.
        const observed = heldReader.directoryIdentities(batch.map(([file, entry]) => ({
          path: file, expected: entry.identity,
        })));
        if (!Array.isArray(observed) || observed.length < 1 || observed.length > batch.length) throw refusal('OWNER_NATIVE_OUTPUT');
        for (let index = 0; index < batch.length; index += 1) {
          if (index >= observed.length) throw refusal('OWNER_NATIVE_OUTPUT');
          if (!same(observed[index], batch[index][1].identity)) throw refusal('OWNER_ANCESTOR_CHANGED');
        }
      }
    } else {
      for (const [file, entry] of directories) {
        if (process.platform === 'darwin') {
          const named = fs.lstatSync(file, { bigint: true });
          const pinned = fs.fstatSync(entry.fd, { bigint: true });
          if (!named.isDirectory() || named.isSymbolicLink() || !same(triple(named), entry.identity)
            || !same(triple(pinned), entry.identity)) throw refusal('OWNER_ANCESTOR_CHANGED');
        } else if (!same(platform.directoryIdentity(file), entry.identity)) throw refusal('OWNER_ANCESTOR_CHANGED');
      }
    }
    for (const anchor of nativeAnchors) if (!anchor.isAlive()) throw refusal('OWNER_ANCHOR_LOST');
  }
  function assertCapability(allowBlocked = false) {
    if (closed || revoked || !guardHeld || !registered || registry().get(bootstrap?.rootId) !== mine) throw refusal('OWNER_CAPABILITY_REVOKED');
    if (childUncertain) throw refusal('OWNER_CHILD_UNCERTAIN');
    if (kernelGuard && !kernelGuard.isAlive()) throw mark(refusal('OWNER_GUARD_LOST'));
    if (poisoned && !allowBlocked) throw refusal(diagnostic ?? 'OWNER_RUNTIME_BLOCKED');
    assertDirectoryPaths();
  }
  function pinDirectory(file, privateRequired = true) {
    if (directories.has(file)) return directories.get(file).identity;
    if (process.platform === 'darwin') {
      const named = fs.lstatSync(file, { bigint: true });
      if (!named.isDirectory() || named.isSymbolicLink()) throw refusal('OWNER_ANCESTOR_REPARSE');
      if (privateRequired) checkPrivate(named, true);
      const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
      const current = fs.fstatSync(fd, { bigint: true });
      if (!same(triple(current), triple(named))) { fs.closeSync(fd); throw refusal('OWNER_ANCESTOR_CHANGED'); }
      directories.set(file, { fd, identity: triple(current) });
    } else directories.set(file, { fd: null, identity: platform.directoryIdentity(file) });
    verifyPersistentDirectory(file);
    return directories.get(file).identity;
  }
  function pinAncestors() {
    // The Windows adapter opens/holds its complete system ancestor chain. Only
    // our actual private target must satisfy the private-root ACL contract;
    // C:\\ and other system ancestors are not current-user private directories.
    if (process.platform === 'win32') { pinDirectory(root); return; }
    const parsed = path.parse(root);
    let current = parsed.root;
    pinDirectory(current, false);
    for (const part of root.slice(parsed.root.length).split(path.sep).filter(Boolean)) {
      current = path.join(current, part);
      pinDirectory(current, current === root);
    }
  }
  function holdFile(file, expected) {
    if (heldFiles.has(file)) {
      const held = heldFiles.get(file);
      if (!same(held.identity, expected)) throw refusal('OWNER_FILE_REPLACED');
      return;
    }
    const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
    try {
      const stat = fs.fstatSync(fd, { bigint: true });
      checkPrivate(stat);
      const bridge = process.platform === 'win32'
        ? { dev: expected.nodeDev, ino: expected.nodeIno, birth: expected.nodeBirth } : expected;
      if (!same(triple(stat), bridge)) throw refusal('OWNER_FD_IDENTITY_MISMATCH');
      heldFiles.set(file, { fd, identity: expected });
    } catch (error) { fs.closeSync(fd); throw error; }
  }
  function fileOperation(file, options, beforeGuard = false, { retainHandle = true } = {}) {
    if (!beforeGuard) assertCapability(true);
    else assertDirectoryPaths();
    const parent = path.dirname(file);
    const anchor = directories.get(parent);
    if (!anchor) throw refusal('OWNER_PARENT_NOT_ANCHORED');
    if (hasExternalSeams) {
      seams.beforeOperation?.({ action: options.action, relative: path.relative(root, file) });
      assertDirectoryPaths();
    }
    const input = { ...options, parent, name: path.basename(file), expectedParent: anchor.identity,
      ioGuardKey, ioGuardPort, ownerProcess: identity };
    let result;
    try {
      if (process.platform === 'win32') {
        const reply = platform.nativeFileOperation(input);
        result = options.action === 'mkdir' ? { identity: reply } : reply;
      } else {
        const child = spawnSync(process.execPath, [BROKER], {
          cwd: parent, input: JSON.stringify(input), encoding: 'utf8',
          timeout: 15_000, killSignal: 'SIGKILL',
          maxBuffer: (options.action === 'inspect' && input.name === 'journal.json' ? 48 : 12) * 1024 * 1024,
          env: { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C', ELECTRON_RUN_AS_NODE: '1' },
        });
        if (child.error || child.status === null || child.signal) {
          childUncertain = true;
          throw refusal('OWNER_CHILD_UNCERTAIN');
        }
        let reply;
        try { reply = JSON.parse(child.stdout); } catch { throw refusal('OWNER_BROKER_OUTPUT'); }
        if (child.status !== 0 || reply.ok !== true) throw refusal(reply.error?.code ?? 'OWNER_BROKER_FAILED');
        result = reply.result;
      }
      if (!object(result) || !object(result.identity)) throw refusal('OWNER_FILE_EVIDENCE_INVALID');
      if (options.action !== 'mkdir') {
        if (!/^[0-9a-f]{64}$/.test(result.sha256 ?? '') || !Number.isInteger(result.bytes)) throw refusal('OWNER_FILE_EVIDENCE_INVALID');
        if (retainHandle) holdFile(file, result.identity);
      }
      assertDirectoryPaths();
      return result;
    } catch (error) {
      if (/TIMEOUT|IO_UNCERTAIN|UNAVAILABLE|ANCHOR_UNKNOWN/.test(safeCode(error))) childUncertain = true;
      throw mark(error);
    }
  }
  function inspect(file, expected, expectedHash, beforeGuard = false, { retainHandle = true } = {}) {
    const checkedExpected = expected && rootStore ? rootStore.physicalIdentity(expected) : expected;
    const result = fileOperation(file, { action: 'inspect', ...(checkedExpected && { expected: checkedExpected }), ...(expectedHash && { expectedHash }) }, beforeGuard, { retainHandle });
    if (typeof result.data !== 'string') throw refusal('OWNER_FILE_DATA_INVALID');
    const data = Buffer.from(result.data, 'base64');
    if (data.toString('base64') !== result.data || data.length !== result.bytes || sha(data) !== result.sha256) throw refusal('OWNER_FILE_DATA_INVALID');
    return { ...result, raw: data };
  }
  function exists(file) {
    try { fs.lstatSync(file); return true; } catch (error) { if (error.code === 'ENOENT') return false; throw error; }
  }
  function scanMembers() {
    const current = state?.entries ?? {}, retired = state?.retirement?.entries ?? {};
    const archivedOnly = name => Object.hasOwn(retired, name) && !Object.hasOwn(current, name);
    const retiredBindings = new Set(Object.keys(retired).map(name => /^host\/(binding-[^/]+)\//.exec(name)?.[1])
      .filter(name => name && !Object.keys(current).some(key => key.startsWith(`host/${name}/`))));
    const found = new Set([...FIXED, CHANNEL_RENEWAL_OWNER]
      .filter(name => !archivedOnly(name) && exists(path.join(root, name))));
    const host = path.join(root, 'host');
    if (!exists(host)) return found;
    for (const entry of fs.readdirSync(host, { withFileTypes: true })) {
      if (!entry.name.startsWith('binding-')) continue;
      if (retiredBindings.has(entry.name)) continue;
      if (!/^binding-[0-9a-f-]{36}$/.test(entry.name) || !entry.isDirectory() || entry.isSymbolicLink()) throw refusal('OWNER_BINDING_LAYOUT');
      for (const leaf of ['owner.lock', 'core/owner.lock']) {
        const name = `host/${entry.name}/${leaf}`;
        if (!archivedOnly(name) && exists(path.join(root, name))) found.add(name);
      }
      for (const core of fs.readdirSync(path.join(host, entry.name), { withFileTypes: true })) {
        if (!/^core-/i.test(core.name)) continue;
        const directory = `host/${entry.name}/${core.name}`;
        if (!isBindingNamespaceDirectory(directory) || !core.isDirectory() || core.isSymbolicLink())
          throw refusal('OWNER_BINDING_LAYOUT');
        const name = `${directory}/owner.lock`;
        if (!archivedOnly(name) && exists(path.join(root, name))) found.add(name);
      }
    }
    return found;
  }
  async function prepareDirectory(file) {
    const absolute = path.resolve(file);
    const name = absolute === root ? '' : relative(absolute);
    if (opened) assertCapability();
    if (/^host\/binding-[^/]+\/core-/i.test(name) && !isBindingNamespaceDirectory(name))
      throw refusal('OWNER_BINDING_LAYOUT');
    const retiredParent = state?.retirement?.parents?.[name];
    if (retiredParent || isBindingNamespaceDirectory(name)) {
      const expected = state?.parents?.[name] ?? retiredParent;
      if (!expected) throw refusal('OWNER_RECORDED_DIRECTORY_MISSING');
      await pinRecordedDirectory(absolute, expected);
      return;
    }
    const parent = path.dirname(absolute);
    if (absolute !== root && !directories.has(parent)) await prepareDirectory(parent);
    if (!exists(absolute)) {
      if (!guardHeld) throw refusal('OWNER_INITIAL_DIRECTORY_MISSING');
      fileOperation(absolute, { action: 'mkdir' });
    }
    const wasPresent = directories.has(absolute);
    pinDirectory(absolute);
    if (process.platform === 'win32' && !wasPresent) {
      try { nativeAnchors.push(await platform.holdDirectoryAnchors([{ path: absolute, identity: directories.get(absolute).identity }])); }
      catch (error) { childUncertain = true; throw mark(error); }
    }
    if (state && !state.parents[path.relative(root, absolute).split(path.sep).join('/')]) {
      state.parents[path.relative(root, absolute).split(path.sep).join('/')] = directories.get(absolute).identity;
      persist('directory-prepared');
    }
  }
  async function pinRecordedDirectory(file, expected) {
    // Read/hold-only for a pre-existing ownership set. In particular there is
    // no exists-then-mkdir path if a recorded ancestor disappears mid-proof.
    const wasPresent = directories.has(file);
    try { pinDirectory(file); }
    catch (error) {
      if (error?.code === 'ENOENT') throw refusal('OWNER_RECORDED_DIRECTORY_MISSING');
      throw error;
    }
    const actual = directories.get(file).identity;
    if (expected && !historicalSame(actual, expected)) throw refusal('OWNER_PARENT_CHANGED');
    if (process.platform === 'win32' && !wasPresent) {
      try { nativeAnchors.push(await platform.holdDirectoryAnchors([{ path: file, identity: actual }])); }
      catch (error) { childUncertain = true; throw mark(error); }
    }
    assertDirectoryPaths();
  }
  async function pinRecordedDirectories(recorded) {
    const additions = [];
    // Recorded identities below are expectations, not cached proofs. Stage the
    // whole read-only set before one fresh group proof, instead of re-proving
    // every growing prefix for each historical directory. No mkdir or business IO.
    for (const { file, expected } of recorded) {
      const absolute = path.resolve(file);
      if (absolute !== root && !absolute.startsWith(root + path.sep)) throw refusal('OWNER_PARENT_OUTSIDE');
      const wasPresent = directories.has(absolute);
      if (!wasPresent) {
        try {
          if (process.platform === 'win32' && expected && rootStore) {
            directories.set(absolute, { fd: null, identity: rootStore.physicalIdentity(expected) });
          } else pinDirectory(absolute, true, false);
        } catch (error) {
          if (error?.code === 'ENOENT') throw refusal('OWNER_RECORDED_DIRECTORY_MISSING');
          throw error;
        }
      }
      const actual = directories.get(absolute).identity;
      if (expected && !historicalSame(actual, expected)) throw refusal('OWNER_PARENT_CHANGED');
      if (!wasPresent) additions.push({ path: absolute, identity: actual });
    }
    // The Native batch proves every path/ACL/ancestor and all seven identity
    // fields anew. Its root is freshly bound to the persistent machine/volume.
    if (rootEvidence) verifyPersistentDirectory(root); else assertDirectoryPaths();
    if (process.platform === 'win32') {
      for (let offset = 0; offset < additions.length; offset += 128) {
        try { nativeAnchors.push(await platform.holdDirectoryAnchors(additions.slice(offset, offset + 128))); }
        catch (error) { childUncertain = true; throw mark(error); }
        // Never carry a proof over the hold IO/await, including to the next batch.
        assertDirectoryPaths();
      }
    }
  }
  function existingBindingPhaseAllowed(retiring = false) {
    return ['starting', 'running'].includes(state.phase) || retiring && state.phase === 'quiescing'
      && state.barriers.some(item => item.stage === 'controller-stop' && barriers.has(item.token));
  }
  async function inspectExistingBinding(sessionId, expectedDigest, retiring = false) {
    // An omitted Session selects the Native-verified tail for discovery only.
    // Retirement is private to transitionExistingBinding, not a Worker argument.
    if (sessionId !== undefined && (typeof sessionId !== 'string'
      || !/^session-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(sessionId))
      || expectedDigest !== undefined && (typeof expectedDigest !== 'string' || !/^[0-9a-f]{64}$/.test(expectedDigest)))
      throw refusal('OWNER_EXISTING_BINDING_INPUT');
    if (!opened || !rootStore || !state) throw refusal('OWNER_NOT_OPEN');
    assertCapability();
    if (!existingBindingPhaseAllowed(retiring) || state.pending)
      throw refusal('OWNER_EXISTING_BINDING_UNCERTAIN');
    const currentFile = path.join(root, 'host', 'agent-host-bindings-current.json');
    if (!retiring && exists(currentFile)) {
      const parent = state.parents.host ?? state.retirement?.parents.host;
      if (!parent) throw refusal('OWNER_EXISTING_BINDING_UNKNOWN');
      await pinRecordedDirectories([{ file: path.join(root, 'host'), expected: rootStore.physicalIdentity(parent) }]);
      assertCapability();
      const proof = inspect(currentFile, undefined, undefined, false, { retainHandle: false });
      if (!Number.isSafeInteger(proof.bytes) || proof.bytes <= 0 || proof.bytes > 128 * 1024)
        throw refusal('OWNER_EXISTING_BINDING_LIMIT');
      let book;
      try { book = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(proof.raw)); }
      catch { throw refusal('OWNER_EXISTING_BINDING_UTF8'); }
      if (!object(book) || book.schema !== 2 || book.kind !== 'agent-host-v1' || book.blocked !== false
        || !Array.isArray(book.records) || book.records.length > 128 || !Number.isSafeInteger(book.revisionTail)
        || book.revisionTail < 0 || book.records.some(row => !object(row) || row.state === 'preparing'))
        throw refusal('OWNER_EXISTING_BINDING_UNCERTAIN');
      const rows = book.records.filter(row => row.revision === book.revisionTail);
      if (rows.length > 1) throw refusal('OWNER_EXISTING_BINDING_MISMATCH');
      const record = rows[0] ?? null;
      if (record && (!UUID.test(record.bindingId ?? '') || !UUID.test(record.operationId ?? '')
        || !/^session-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(record.sessionId ?? '')
        || !/^[0-9a-f]{64}$/.test(record.localTargetToken ?? '')))
        throw refusal('OWNER_EXISTING_BINDING_MISMATCH');
      const digest = proof.sha256;
      if (expectedDigest !== undefined && expectedDigest !== digest) throw refusal('OWNER_EXISTING_BINDING_CHANGED');
      if (sessionId !== undefined && record?.sessionId !== sessionId) throw refusal('OWNER_EXISTING_BINDING_SESSION_MISMATCH');
      inspect(currentFile, proof.identity, proof.sha256, false, { retainHandle: false });
      assertCapability();
      return { rootId: bootstrap.rootId, runId: state.runId, revision: book.revisionTail, digest,
        record: record && ['committed', 'retired'].includes(record.state) && record.errorCode === null ? record : null,
        file: { identity: proof.identity, bytes: proof.bytes, sha256: proof.sha256 } };
    }
    const owner = state.entries[CHANNEL_RENEWAL_OWNER] ?? state.retirement?.entries[CHANNEL_RENEWAL_OWNER];
    const parent = state.parents.host ?? state.retirement?.parents.host;
    if (!owner || owner.path !== CHANNEL_RENEWAL_OWNER || owner.role !== recordedRoleFor(CHANNEL_RENEWAL_OWNER)
      || !parent || !historicalSame(owner.parent, parent)) throw refusal('OWNER_EXISTING_BINDING_UNKNOWN');
    const host = path.join(root, 'host'), ownerFile = path.join(root, CHANNEL_RENEWAL_OWNER);
    const ledgerFile = path.join(host, 'channel-renewals-v1.json');
    await pinRecordedDirectories([{ file: host, expected: rootStore.physicalIdentity(parent) }]);
    assertCapability();
    if (!historicalSame(directories.get(host)?.identity, parent)) throw refusal('OWNER_EXISTING_BINDING_MISMATCH');
    inspect(ownerFile, owner.identity, owner.sha256);
    const proof = inspect(ledgerFile, undefined, undefined, false, { retainHandle: false });
    if (!Number.isSafeInteger(proof.bytes) || proof.bytes <= 0 || proof.bytes > 128 * 1024)
      throw refusal('OWNER_EXISTING_BINDING_LIMIT');
    let raw;
    try { raw = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(proof.raw); }
    catch { throw refusal('OWNER_EXISTING_BINDING_UTF8'); }
    const ledger = normalizeExistingBindingLedger(JSON.parse(raw), bootstrap.rootId);
    const digest = sha(Buffer.from(JSON.stringify(ledger), 'utf8'));
    if (expectedDigest !== undefined && expectedDigest !== digest) throw refusal('OWNER_EXISTING_BINDING_CHANGED');
    const grant = ledger.grants.at(-1);
    if (sessionId !== undefined && grant.originalSessionId !== sessionId) throw refusal('OWNER_EXISTING_BINDING_SESSION_MISMATCH');
    // Re-read both files with Native identity/hash expectations before returning
    // the pair of logical CAS facts and physical evidence to the caller.
    inspect(ledgerFile, proof.identity, proof.sha256, false, { retainHandle: false });
    inspect(ownerFile, owner.identity, owner.sha256);
    assertCapability();
    return { rootId: bootstrap.rootId, runId: state.runId, revision: ledger.revision, digest, grant,
      file: { identity: proof.identity, bytes: proof.bytes, sha256: proof.sha256 } };
  }
  async function transitionExistingBinding(sessionId, expectedDigest, action, errorCode = null) {
    const transitions = { restoring: ['prepared', 'hold', 'stopping'], prepared: ['active', 'hold', 'stopping'],
      active: ['hold', 'stopping'], hold: ['stopping'], stopping: ['stopped', 'hold'], stopped: [] };
    if (typeof expectedDigest !== 'string' || !/^[0-9a-f]{64}$/.test(expectedDigest)
      || !['resume', 'prepared', 'active', 'hold', 'stopping', 'stopped'].includes(action)
      || errorCode !== null && (typeof errorCode !== 'string' || !/^[A-Z][A-Z0-9_]{1,95}$/.test(errorCode))
      || action !== 'hold' && errorCode !== null) throw refusal('OWNER_EXISTING_BINDING_INPUT');
    const retiring = ['hold', 'stopping', 'stopped'].includes(action);
    const observed = await inspectExistingBinding(sessionId, expectedDigest, retiring), grant = observed.grant;
    assertCapability();
    const owner = state.entries[CHANNEL_RENEWAL_OWNER], ownerLease = leases.get(CHANNEL_RENEWAL_OWNER);
    if (!ownerLease || !owner || owner.released || owner.runId !== state.runId
      || !grant.resources?.host || !grant.resources?.session || ['intent', 'activating'].includes(grant.phase))
      throw refusal('OWNER_EXISTING_BINDING_OWNER_REQUIRED');
    if (action !== 'resume' && (grant.ownerRunId !== state.runId || !transitions[grant.phase]?.includes(action)))
      throw refusal('OWNER_EXISTING_BINDING_STATE');
    if (['prepared', 'active', 'stopped'].includes(action)) {
      for (const kind of ['host', 'session']) {
        const layout = bindingResourcePaths({ bindingId: grant.resources[kind].bindingId, grantId: grant.grantId });
        const entry = recordedEntry(layout.coreOwner), held = leases.has(layout.coreOwner);
        if (!entry || entry.role !== recordedRoleFor(layout.coreOwner)
          || (action === 'stopped' ? held || !entry.released : !held || entry.released || entry.runId !== state.runId))
          throw refusal('OWNER_EXISTING_BINDING_RESOURCES');
        inspect(path.join(root, layout.coreOwner), entry.identity, entry.sha256);
      }
    }
    const ledgerFile = path.join(root, 'host', 'channel-renewals-v1.json');
    const proof = inspect(ledgerFile, observed.file.identity, observed.file.sha256, false, { retainHandle: false });
    const ledger = normalizeExistingBindingLedger(JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(proof.raw)), bootstrap.rootId);
    if (sha(Buffer.from(JSON.stringify(ledger), 'utf8')) !== expectedDigest) throw refusal('OWNER_EXISTING_BINDING_CHANGED');
    const nextGrant = { ...ledger.grants.at(-1), ...(action === 'resume' ? { ownerRunId: state.runId } : {}),
      phase: action === 'resume' ? 'restoring' : action, errorCode };
    const next = normalizeExistingBindingLedger({ ...ledger, revision: ledger.revision + 1,
      grants: [...ledger.grants.slice(0, -1), nextGrant] }, bootstrap.rootId);
    const data = Buffer.from(JSON.stringify(next) + '\n', 'utf8');
    if (data.length > 128 * 1024) throw refusal('OWNER_EXISTING_BINDING_LIMIT');
    const digest = sha(Buffer.from(JSON.stringify(next), 'utf8'));
    assertCapability();
    if (state.runId !== observed.runId || !existingBindingPhaseAllowed(retiring) || state.pending !== null
      || leases.get(CHANNEL_RENEWAL_OWNER) !== ownerLease || state.entries[CHANNEL_RENEWAL_OWNER] !== owner)
      throw refusal('OWNER_EXISTING_BINDING_CHANGED');
    try {
      const written = fileOperation(ledgerFile, { action: 'replace', expected: rootStore.physicalIdentity(proof.identity),
        expectedHash: proof.sha256, data: data.toString('base64') }, false, { retainHandle: false });
      if (written.sha256 !== sha(data) || written.bytes !== data.length) throw refusal('OWNER_EXISTING_BINDING_COMMIT_UNCERTAIN');
      const verified = await inspectExistingBinding(sessionId, digest, retiring);
      if (verified.revision !== next.revision || JSON.stringify(verified.grant) !== JSON.stringify(next.grants.at(-1))
        || verified.file.sha256 !== written.sha256 || verified.file.bytes !== written.bytes
        || !same(verified.file.identity, written.identity) || leases.get(CHANNEL_RENEWAL_OWNER) !== ownerLease
        || state.entries[CHANNEL_RENEWAL_OWNER] !== owner)
        throw refusal('OWNER_EXISTING_BINDING_COMMIT_UNCERTAIN');
      return verified;
    } catch (error) {
      fail('OWNER_EXISTING_BINDING_COMMIT_UNCERTAIN', 'existing-binding-commit');
      throw error;
    }
  }
  async function inspectBindingResume(query, expectedProof) {
    // This is a read-only proof, not preparation or a caller-issued capability.
    // DTO accessors/proxies are rejected before any IO or await.
    const record = (value, required, optional = []) => {
      if (types.isProxy(value) || !object(value) || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) throw refusal('OWNER_BINDING_RESUME_INPUT');
      const fields = Object.getOwnPropertyDescriptors(value), keys = Reflect.ownKeys(fields);
      if (keys.some(key => typeof key !== 'string' || ![...required, ...optional].includes(key)
        || !Object.hasOwn(fields[key], 'value') || !fields[key].enumerable)
        || required.some(key => !Object.hasOwn(fields, key))) throw refusal('OWNER_BINDING_RESUME_INPUT');
      return Object.fromEntries(keys.map(key => [key, fields[key].value]));
    };
    const identityKeys = process.platform === 'win32'
      ? ['dev', 'ino', 'birth', 'nodeDev', 'nodeIno', 'nodeBirth', 'nativeFileId'] : ['dev', 'ino', 'birth'];
    const checkedIdentity = value => rootStore.physicalIdentity(record(value, identityKeys));
    const checkedFile = (value, limit) => {
      const data = record(value, ['identity', 'bytes', 'sha256'], ['raw']);
      data.identity = checkedIdentity(data.identity);
      if (!Number.isSafeInteger(data.bytes) || data.bytes < 0 || data.bytes > limit
        || !/^[0-9a-f]{64}$/.test(data.sha256 ?? '') || (Object.hasOwn(data, 'raw')
          && (typeof data.raw !== 'string' || !data.raw.isWellFormed()
            || Buffer.byteLength(data.raw, 'utf8') !== data.bytes || sha(Buffer.from(data.raw, 'utf8')) !== data.sha256))) throw refusal('OWNER_BINDING_RESUME_INPUT');
      return data;
    };
    if (!isBindingResumeQuery(query)) throw refusal('OWNER_BINDING_RESUME_INPUT');
    const input = record(query, ['bindingId', 'cursor'], ['grantId']);
    const paths = bindingResourcePaths({ bindingId: input.bindingId, ...(Object.hasOwn(input, 'grantId') && { grantId: input.grantId }) });
    const grant = Object.hasOwn(input, 'grantId');
    if (!opened || !rootStore || !state) throw refusal('OWNER_NOT_OPEN');
    try {
      let expected = null;
      if (expectedProof !== undefined) {
        expected = record(expectedProof, bindingResumeProofKeys(input));
        if (!bindingResumeProofMatchesQuery(expected, input) || expected.rootId !== bootstrap.rootId) throw refusal('OWNER_BINDING_RESUME_MISMATCH');
        for (const key of ['directoryIdentity', 'bindingIdentity', 'coreIdentity']) expected[key] = checkedIdentity(expected[key]);
        expected.core = checkedFile(expected.core, CORE_LIMIT);
        if (input.cursor) expected.cursor = checkedFile(expected.cursor, 64 * 1024);
      }
      assertCapability();
      if (state.phase === 'blocked' || state.pending) throw refusal('OWNER_BINDING_RESUME_UNCERTAIN');
      if (grant && !validateBindingNamespaces(state)) throw refusal('OWNER_BINDING_NAMESPACE_REQUIRED');
      const binding = paths.bindingDirectory, core = paths.coreDirectory;
      const names = ['host', binding, core];
      const trusted = names.map(name => {
        const value = state.parents[name] ?? state.retirement?.parents[name];
        if (!value) throw refusal('OWNER_BINDING_RESUME_UNKNOWN');
        return { file: path.join(root, name), expected: checkedIdentity(value) };
      });
      // Expectations originate in the guarded journal, never in expectedProof.
      // pinRecordedDirectories requires existing paths and re-proves the full
      // set after every hold await; it cannot mkdir or publish journal state.
      await pinRecordedDirectories(trusted);
      assertCapability();
      const identities = trusted.map(({ file, expected: durable }) => {
        const actual = checkedIdentity(directories.get(file)?.identity);
        if (!historicalSame(actual, durable)) throw refusal('OWNER_BINDING_RESUME_MISMATCH');
        return actual;
      });
      const ownerName = paths.coreOwner;
      const owner = state.entries[ownerName] ?? state.retirement?.entries[ownerName];
      if (!owner || owner.role !== 'binding-core' || owner.path !== ownerName
        || !historicalSame(owner.parent, identities[2])) throw refusal('OWNER_BINDING_RESUME_UNKNOWN');
      // The Core lock/tombstone must itself still be the exact journal member.
      inspect(path.join(root, ownerName), owner.identity, owner.sha256);
      const read = (name, limit, prior) => {
        const proof = inspect(path.join(root, name), prior?.identity, prior?.sha256, false, { retainHandle: false });
        if (!Number.isSafeInteger(proof.bytes) || proof.bytes < 0 || proof.bytes > limit
          || !Buffer.isBuffer(proof.raw) || proof.raw.length !== proof.bytes || sha(proof.raw) !== proof.sha256) throw refusal('OWNER_BINDING_RESUME_LIMIT');
        let raw;
        try { raw = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(proof.raw); }
        catch { throw refusal('OWNER_BINDING_RESUME_UTF8'); }
        const result = { identity: checkedIdentity(proof.identity), bytes: proof.bytes, sha256: proof.sha256, raw };
        if (prior && (!historicalSame(result.identity, prior.identity) || result.bytes !== prior.bytes
          || result.sha256 !== prior.sha256 || (Object.hasOwn(prior, 'raw') && result.raw !== prior.raw))) throw refusal('OWNER_BINDING_RESUME_MISMATCH');
        return result;
      };
      const result = { schema: grant ? 2 : 1, rootId: bootstrap.rootId,
        ...(grant && { bindingId: input.bindingId, grantId: input.grantId }),
        directoryIdentity: identities[0], bindingIdentity: identities[1], coreIdentity: identities[2],
        cursor: input.cursor ? read(paths.cursor, 64 * 1024, expected?.cursor) : null,
        core: read(`${core}/journal.json`, CORE_LIMIT, expected?.core) };
      assertCapability();
      if (expected && ['directoryIdentity', 'bindingIdentity', 'coreIdentity'].some(key => !historicalSame(result[key], expected[key]))) throw refusal('OWNER_BINDING_RESUME_MISMATCH');
      return result;
    } catch (error) { throw mark(error); }
  }
  function persist(event) {
    assertCapability(true);
    if (!journalStore || childUncertain) throw refusal('OWNER_JOURNAL_UNAVAILABLE');
    if (rootTransition && event !== rootFirstEvent) throw refusal('OWNER_ROOT_TRANSITION_UNCERTAIN');
    try {
      if (rootStore && !rootInitializing) rootStore.assertWritable(state);
      journal = journalStore.persist(event, state);
      if (rootStore && !rootInitializing) rootStore.assertWritable(state);
      if (rootTransition) { rootTransition = false; rootFirstEvent = null; }
    } catch (error) { throw mark(error); }
    finally { journal = journalStore.current(); }
  }
  function validateState(value) {
    validateBindingNamespaces(value);
    if (!object(value) || value.protocol !== PROTOCOL || value.rootId !== bootstrap.rootId
      || !object(value.parents) || !object(value.entries) || Object.keys(value.entries).length > MEMBER_LIMIT
      || !['initializing', 'starting', 'running', 'quiescing', 'blocked', 'recovering', 'stopped'].includes(value.phase)
      || !historicalSame(value.bootstrapIdentity, bootstrap.identity)
      || !historicalSame(value.rootIdentity, directories.get(root).identity)) throw refusal('OWNER_JOURNAL_STATE');
    const retired = Object.hasOwn(value, 'retirement') ? value.retirement : null;
    if (Object.hasOwn(value, 'retirement') && (!object(retired) || retired.schema !== 1 || retired.minReader !== 6
      || !object(retired.entries) || !object(retired.parents))) throw refusal('OWNER_JOURNAL_STATE');
    if (new Set([...Object.keys(value.entries), ...Object.keys(retired?.entries ?? {})]).size > 128)
      throw refusal('OWNER_JOURNAL_STATE');
    for (const [name, expected] of Object.entries(retired?.parents ?? {})) {
      const absolute = path.resolve(root, name), relative = path.relative(root, absolute);
      if (name.includes('\\') || path.isAbsolute(name) || relative === '..' || relative.startsWith(`..${path.sep}`)
        || path.isAbsolute(relative) || relative.split(path.sep).join('/') !== name) throw refusal('OWNER_JOURNAL_STATE');
      validateHistoryNativeIdentity(expected);
    }
    for (const [name, entry] of Object.entries(retired?.entries ?? {})) {
      const parent = path.posix.dirname(name), parentName = parent === '.' ? '' : parent;
      const expected = value.parents[parentName] ?? retired.parents[parentName];
      if (!entry || entry.released !== true || !expected) throw refusal('OWNER_JOURNAL_STATE');
      validateHistoryNativeIdentity(entry.parent); validateHistoryNativeIdentity(expected);
      if (!historicalSame(entry.parent, expected)) throw refusal('OWNER_JOURNAL_STATE');
    }
    for (const [name, entry] of [...Object.entries(value.entries), ...Object.entries(retired?.entries ?? {})]) {
      if (recordedRoleFor(name) !== entry.role || entry.path !== name || !UUID.test(entry.leaseId)
        || !UUID.test(entry.runId) || !object(entry.owner) || !object(entry.identity)
        || !/^[0-9a-f]{64}$/.test(entry.sha256 ?? '') || !Number.isInteger(entry.bytes)
        || typeof entry.released !== 'boolean' || !object(entry.parent)) throw refusal('OWNER_JOURNAL_MEMBER');
    }
  }
  async function loadJournal({ initialize = false } = {}) {
    const control = path.join(root, CONTROL);
    let previous, clientIntent = null, coreRelease = null;
    journalStore = createOwnerJournal({
      rootId: bootstrap.rootId, parentIdentity: directories.get(control).identity, validateState,
      bootstrapSha256: bootstrap.sha256,
      physicalIdentity: expected => rootStore ? rootStore.physicalIdentity(expected) : expected,
      rootMarkerName: () => rootStore?.markerName() ?? null,
      validateRecord(record, checkpoint, prefix) {
        rootStore?.record(record, checkpoint, prefix);
        if (process.platform !== 'win32') return;
        const candidate = record.state;
        // Keep the existing claim rule across transport-only checkpoints. A
        // release must be the actual tip: a subsequent checkpoint can be the
        // only published part of a second, interrupted recovery.
        if (checkpoint) coreRelease = null;
        else {
          const client = record.event === 'claim-intent' && candidate.phase === 'starting' && candidate.pending?.path === STARTUP_CLIENT;
          const core = record.event === 'release-intent' && candidate.phase === 'quiescing' && coreBindingId(candidate.pending?.path);
          const intent = (client || core) && previous?.pending === null
            && isDeepStrictEqual({ ...candidate, pending: null }, previous)
            ? { sequence: record.sequence, hash: record.hash } : null;
          clientIntent = client ? intent : null;
          coreRelease = core ? intent : null;
        }
        previous = candidate;
      },
      effect() { effects = true; },
      listNames() { assertCapability(true); return fs.readdirSync(control); },
      inspectFile(name, expected, expectedHash, retainHandle) {
        return inspect(path.join(control, name), expected, expectedHash, false, { retainHandle });
      },
      createFile(name, data, retainHandle) {
        return fileOperation(path.join(control, name), { action: 'create', data: data.toString('base64'), length: data.length }, false, { retainHandle });
      },
      appendFile(name, expected, expectedHash, data) {
        return fileOperation(path.join(control, name), { action: 'append', expected, expectedHash,
          data: data.toString('base64'), length: data.length });
      },
      closeFile(name, expected) {
        const file = path.join(control, name), held = heldFiles.get(file);
        if (!held || !same(held.identity, expected)) throw refusal('OWNER_FD_IDENTITY_MISMATCH');
        const stat = fs.fstatSync(held.fd, { bigint: true });
        checkPrivate(stat);
        const bridge = process.platform === 'win32'
          ? { dev: expected.nodeDev, ino: expected.nodeIno, birth: expected.nodeBirth } : expected;
        if (!same(triple(stat), bridge)) throw refusal('OWNER_FD_IDENTITY_MISMATCH');
        fs.closeSync(held.fd); heldFiles.delete(file);
      },
    });
    if (initialize) {
      // Only this invocation's O_EXCL-created bootstrap may initialize. The
      // journal engine likewise refuses an unexpected pre-existing journal.
      state = { schema: 2, protocol: PROTOCOL, rootId: bootstrap.rootId, phase: 'initializing',
        rootIdentity: directories.get(root).identity, bootstrapIdentity: bootstrap.identity,
        journalIdentity: null, parents: Object.fromEntries([...directories].filter(([p]) => p === root || p.startsWith(root + path.sep))
          .map(([p, v]) => [path.relative(root, p).split(path.sep).join('/'), v.identity])),
        entries: {}, runId: null, owner: null, pending: null, barriers: [] };
      journal = journalStore.initialize(state);
      state.journalIdentity = journal.identity; state.phase = 'stopped';
      persist('initialized');
      return;
    }
    const loaded = journalStore.load();
    journal = loaded.journal; state = loaded.state;
    // Eligibility applies only to the complete committed chain's FINAL tip.
    // Interior checkpoints may contain pending/barriers resolved downstream.
    const pending = state.pending, owner = state.owner;
    const startup = clientIntent && state.phase === 'starting' && rootStore.hash() && state.barriers?.length === 0
      && object(pending) && Object.keys(pending).length === 4 && pending.kind === 'claim' && pending.path === STARTUP_CLIENT
      && typeof pending.leaseId === 'string' && UUID.test(pending.leaseId)
      && typeof pending.sha256 === 'string' && /^[0-9a-f]{64}$/.test(pending.sha256)
      && owner?.platform === 'win32' && windowsFileTime(owner.birth);
    const member = coreRelease && object(pending) && Object.hasOwn(state.entries, pending.path) ? state.entries[pending.path] : null;
    const release = member?.role === 'binding-core' && member.released === false
      && Object.keys(pending).length === 3 && pending.kind === 'release'
      && typeof pending.leaseId === 'string' && pending.leaseId === member.leaseId
      && typeof state.runId === 'string' && member.runId === state.runId && isDeepStrictEqual(member.owner, owner)
      && owner?.platform === 'win32' && windowsFileTime(owner.birth)
      && interruptedControllerStop(pending);
    if (!Array.isArray(state.barriers) || (state.pending !== null
      || state.barriers.length || !['stopped', 'running'].includes(state.phase))
      && !startup && !release && !interruptedControllerStop() && !readOnlyHostFailure()) {
      const error = refusal('OWNER_RECOVERY_INCOMPLETE');
      if (process.platform === 'win32' && state.phase === 'recovering' && rootStore.hash()
        && pending?.kind === 'recover' && pending.members?.[0] === STARTUP_CLIENT
        && pending.startupClaim?.kind === 'claim' && pending.startupClaim.path === STARTUP_CLIENT) error.stage = 'startup-recovery';
      throw error;
    }
    return { startup: startup ? { ...clientIntent, ...pending } : null,
      stopRelease: release ? { ...coreRelease, ...pending } : null };
  }
  function interruptedControllerStop(release = null) {
    // Classify a committed shutdown checkpoint, not just the last stage name
    // or a particular number of closing sessions. The owner is proven in open().
    if (state.phase !== 'quiescing' || state.pending !== release || !rootStore.hash()
      || !UUID.test(state.runId ?? '') || !state.owner || !Array.isArray(state.barriers)) return false;
    const tokens = new Set(); let controllers = 0, closingCore = false;
    for (const barrier of state.barriers) {
      if (!object(barrier) || Object.keys(barrier).length !== 2 || !CONTROLLER_STOP_STAGES.has(barrier.stage)
        || (release !== null && typeof barrier.token !== 'string')
        || !UUID.test(barrier.token ?? '') || tokens.has(barrier.token)) return false;
      tokens.add(barrier.token);
      if (barrier.stage === 'controller-stop') controllers += 1;
      if (barrier.stage === 'core-close') closingCore = true;
    }
    return controllers === 1 && (release === null || closingCore);
  }
  function validateInterruptedControllerStop(active, stopRelease, validateCore) {
    // Current, non-grant owner records only. Existing grant transitions have
    // their own proof protocol; this path neither adopts nor edits them.
    if (stopRelease && (!active.includes(stopRelease.path) || !active.includes(STARTUP_CLIENT)
      || STARTUP_OWNERS.some(name => !active.includes(name)))) throw refusal('OWNER_RECOVERY_INCOMPLETE');
    const cores = active.filter(name => !FIXED.includes(name)).map(name => {
      const bindingId = coreBindingId(name);
      if (!bindingId) throw refusal('OWNER_RECOVERY_INCOMPLETE');
      return { bindingId, layout: bindingResourcePaths({ bindingId }) };
    });
    const proofs = [];
    const read = (name, limit) => {
      const file = path.join(root, name), proof = inspect(file, undefined, undefined, false, { retainHandle: false });
      if (proof.bytes <= 0 || proof.bytes > limit) throw refusal('OWNER_BINDING_STATE_UNKNOWN');
      let value;
      try { value = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(proof.raw)); }
      catch { throw refusal('OWNER_BINDING_STATE_UNKNOWN'); }
      if (stopRelease) {
        if (!object(value)) throw refusal('OWNER_BINDING_STATE_UNKNOWN');
        rootStore.physicalIdentity(proof.identity);
      }
      proofs.push({ file, identity: proof.identity, sha256: proof.sha256 });
      return value;
    };
    const present = name => {
      const file = path.join(root, name), found = exists(file);
      if (!found && stopRelease) proofs.push({ file, missing: true });
      return found;
    };
    const bookRows = (book, current) => {
      if (book === null) return [];
      if (!object(book) || !(current ? book.schema === 2 : [1, 2, 3].includes(book.schema))
        || book.kind !== 'agent-host-v1' || book.blocked !== false || !Array.isArray(book.records) || book.records.length > MEMBER_LIMIT
        || book.records.some(row => !object(row) || row.state === 'preparing' || !Number.isSafeInteger(row.revision) || row.revision < 1
          || stopRelease && (typeof row.bindingId !== 'string' || !UUID.test(row.bindingId))))
        throw refusal('OWNER_BINDING_STATE_UNCERTAIN');
      return book.records;
    };
    const currentName = 'host/agent-host-bindings-current.json', legacyName = 'host/agent-host-bindings.json';
    const current = present(currentName);
    const book = current ? read(currentName, 128 * 1024)
      : present(legacyName) ? read(legacyName, 128 * 1024) : null;
    const rows = bookRows(book, current);
    const session = /^session-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
    if (stopRelease) {
      const archived = current && present(legacyName) ? bookRows(read(legacyName, 128 * 1024), false) : [];
      const renewalName = 'host/channel-renewals-v1.json';
      const renewal = present(renewalName) ? normalizeExistingBindingLedger(read(renewalName, 128 * 1024), bootstrap.rootId) : null;
      if (book?.resumeIntent || Boolean(renewal) !== Boolean(recordedEntry(CHANNEL_RENEWAL_OWNER))
        || (renewal && renewal.grants.at(-1).phase !== 'stopped')
        || cores.some(({ bindingId }) => archived.some(row => row.bindingId === bindingId)
          || renewal?.grants.some(grant => [grant.originalHostBindingId, grant.originalSessionBindingId].includes(bindingId))))
        throw refusal('OWNER_BINDING_STATE_UNCERTAIN');
    }
    const revision = book === null || book.schema === 1 ? Math.max(0, ...rows.map(row => row.revision)) : book.revisionTail;
    const tail = rows.filter(row => row.revision === revision);
    if (!Number.isSafeInteger(revision) || revision < 0 || rows.some(row => row.revision > revision)
      || ((revision || rows.length) && tail.length !== 1)) throw refusal('OWNER_BINDING_STATE_UNCERTAIN');
    for (const { bindingId, layout } of cores) {
      const record = tail[0];
      const core = read(`${layout.coreDirectory}/journal.json`, CORE_LIMIT);
      if (core?.schema !== 1 || !UUID.test(core.generation ?? '') || !session.test(core.binding?.sessionId ?? ''))
        throw refusal('OWNER_BINDING_STATE_UNCERTAIN');
      if (stopRelease) {
        if (typeof core.generation !== 'string' || typeof core.binding.sessionId !== 'string')
          throw refusal('OWNER_BINDING_STATE_UNCERTAIN');
        try { validateCore(core, core.binding); } catch { throw refusal('OWNER_BINDING_STATE_UNCERTAIN'); }
      }
      if (record?.bindingId !== bindingId) {
        // Ordinary per-session inboxes have revision 1 and no transport cursor.
        // Never treat a mis-matched Host-bound Core as a disposable inbox.
        if (rows.some(row => row.bindingId === bindingId) || present(layout.cursor) || core.binding.revision !== 1)
          throw refusal('OWNER_BINDING_STATE_UNCERTAIN');
        continue;
      }
      if (stopRelease && rows.filter(row => row.bindingId === bindingId).length !== 1)
        throw refusal('OWNER_BINDING_STATE_UNCERTAIN');
      if (!active.includes('host/agent-host-owner.lock') || !['committed', 'retired'].includes(record.state) || record.errorCode !== null
        || !UUID.test(record.operationId ?? '') || !/^[0-9a-f]{64}$/.test(record.localTargetToken ?? '')
        || core.binding.sessionId !== record.sessionId || core.binding.revision !== record.revision) throw refusal('OWNER_BINDING_STATE_UNCERTAIN');
      const cursor = read(layout.cursor, 64 * 1024);
      if (cursor?.schema !== 1 || cursor.bindingId !== bindingId || cursor.bindingRevision !== record.revision
        || !Number.isSafeInteger(cursor.cursor) || cursor.cursor < 0
        || (stopRelease && (typeof cursor.epoch !== 'string'
          || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(cursor.epoch))))
        throw refusal('OWNER_BINDING_STATE_UNCERTAIN');
    }
    assertCapability();
    return proofs;
  }
  function readOnlyHostFailure() {
    // Eligibility only: neither an unpoison operation nor a substitute for the
    // original Whole/IO, complete-set and strictly dead-owner Native proofs.
    if (state.pending !== null || !Array.isArray(state.barriers)) return false;
    // A Mac exit may end after Host/Core release with either the Host or
    // the provider's remaining shutdown ACK outstanding. Only admit those
    // exact shapes; open() must still prove the complete set and dead owner.
    if (process.platform === 'darwin' && state.phase === 'quiescing') {
      const stages = new Set(state.barriers.map(barrier => barrier.stage));
      return state.barriers.length === 3 && stages.size === 3
        && stages.has('controller-stop') && stages.has('transport-stop')
        && (stages.has('host-dispose') || stages.has('provider-stop'))
        && new Set(state.barriers.map(barrier => barrier.token)).size === 3
        && state.barriers.every(barrier => UUID.test(barrier.token));
    }
    if (state.phase !== 'blocked') return false;
    if (state.failure?.stage === 'tick') return state.barriers.length === 0
      && ['AGENT_OPERATION_FAILED', 'HOST_EXISTING_BINDING_RECORD'].includes(state.failure.code);
    const stages = ['controller-stop', 'host-dispose', 'transport-stop'];
    return state.failure?.stage === 'host-dispose' && state.failure.code === 'HOST_DRAIN_FAILED'
      && state.barriers.length === stages.length
      && new Set(state.barriers.map(barrier => barrier.token)).size === stages.length
      && state.barriers.every(barrier => UUID.test(barrier.token))
      && stages.every(stage => state.barriers.filter(barrier => barrier.stage === stage).length === 1);
  }
  function validateReadOnlyHostFailure() {
    if (!readOnlyHostFailure()) throw refusal('OWNER_RECOVERY_INCOMPLETE');
    const owner = recordedEntry(CHANNEL_RENEWAL_OWNER), host = state.entries['host/agent-host-owner.lock'];
    if (state.phase === 'quiescing') {
      const expected = FIXED.filter(name => name !== 'host/agent-host-owner.lock');
      const active = Object.entries(state.entries).filter(([, entry]) => !entry.released);
      if (!host || host.released !== true || owner && owner.released !== true
        || [...Object.values(state.entries), ...Object.values(state.retirement?.entries ?? {})]
          .some(entry => entry.role === 'binding-core' && !entry.released)
        || active.length !== expected.length
        || active.some(([name, entry]) => !expected.includes(name) || entry.path !== name
          || entry.role !== name || entry.runId !== state.runId)) throw refusal('OWNER_RECOVERY_INCOMPLETE');
      // validateMembers() and the FINAL owner's dead-process proof have already
      // run. The original recovery path now backs up and rechecks all five
      // remaining files before releasing them and retiring these old barriers.
      assertCapability(); return [];
    }
    if (!owner || owner.released !== true || state.failure.stage === 'tick' && owner.runId !== state.runId || !host || host.released
      || [...Object.values(state.entries), ...Object.values(state.retirement?.entries ?? {})]
        .some(entry => entry.role === 'binding-core' && !entry.released)) throw refusal('OWNER_RECOVERY_INCOMPLETE');
    const parent = directories.get(path.join(root, 'host'))?.identity;
    if (owner.path !== CHANNEL_RENEWAL_OWNER || owner.role !== 'channel-renewals'
      || !historicalSame(owner.parent, parent)) throw refusal('OWNER_EXISTING_BINDING_MISMATCH');
    const ownerFile = path.join(root, CHANNEL_RENEWAL_OWNER);
    const ledgerFile = path.join(root, 'host', 'channel-renewals-v1.json');
    const bookFile = path.join(root, 'host', 'agent-host-bindings.json');
    const ownerProof = inspect(ownerFile, owner.identity, owner.sha256);
    const proof = inspect(ledgerFile, undefined, undefined, false, { retainHandle: false });
    if (!Number.isSafeInteger(proof.bytes) || proof.bytes <= 0 || proof.bytes > 128 * 1024)
      throw refusal('OWNER_EXISTING_BINDING_LIMIT');
    const raw = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(proof.raw);
    const ledger = normalizeExistingBindingLedger(JSON.parse(raw), bootstrap.rootId), grant = ledger.grants.at(-1);
    if (grant.phase !== 'hold' || grant.errorCode !== 'HOST_EXISTING_BINDING_RECORD'
      || grant.ownerRunId !== owner.runId || !grant.resources.host || !grant.resources.session)
      throw refusal('OWNER_RECOVERY_INCOMPLETE');
    const book = inspect(bookFile, undefined, grant.original.fourSourceHashes.hostBook, false, { retainHandle: false });
    // These are fresh Native FD identity/raw-hash checks, not cached JSON facts.
    inspect(ledgerFile, proof.identity, proof.sha256, false, { retainHandle: false });
    inspect(bookFile, book.identity, book.sha256, false, { retainHandle: false });
    inspect(ownerFile, owner.identity, owner.sha256);
    assertCapability();
    return [
      { file: ownerFile, identity: ownerProof.identity, sha256: ownerProof.sha256 },
      { file: ledgerFile, identity: proof.identity, sha256: proof.sha256 },
      { file: bookFile, identity: book.identity, sha256: book.sha256 },
    ];
  }
  function inspectWindowsRecoveryMember(name, expected, hash, length) {
    const file = path.join(root, name);
    const proof = inspect(file, expected, hash);
    const actual = rootStore.physicalIdentity(proof.identity), held = heldFiles.get(file);
    if ((expected && !historicalSame(actual, expected)) || (hash && proof.sha256 !== hash)
      || (length !== undefined && proof.bytes !== length) || !held || !historicalSame(held.identity, actual))
      throw refusal('OWNER_RECOVERY_INCOMPLETE');
    const pinned = fs.fstatSync(held.fd, { bigint: true });
    checkPrivate(pinned);
    if (!same(triple(pinned), { dev: actual.nodeDev, ino: actual.nodeIno, birth: actual.nodeBirth }))
      throw refusal('OWNER_FD_IDENTITY_MISMATCH');
    return { ...proof, identity: actual };
  }
  function inspectStartupClient(intent) {
    const old = state.entries[STARTUP_CLIENT];
    const parent = rootStore.physicalIdentity(state.parents.provider);
    if (!historicalSame(directories.get(path.join(root, 'provider'))?.identity, parent) || (old && !historicalSame(old.parent, parent)))
      throw refusal('OWNER_MEMBER_PARENT_CHANGED');
    const proof = inspectWindowsRecoveryMember(STARTUP_CLIENT, old?.identity, intent.sha256);
    let data;
    if (proof.bytes <= 0 || proof.bytes > 256) throw refusal('OWNER_RECOVERY_INCOMPLETE');
    try { data = JSON.parse(proof.raw.toString('utf8')); } catch { throw refusal('OWNER_RECOVERY_INCOMPLETE'); }
    const port = typeof data?.url === 'string' ? /^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})$/.exec(data.url) : null;
    if (!port || Number(port[1]) > 65535 || typeof data.token !== 'string' || !/^[a-f0-9]{64}$/.test(data.token)
      || !bytesOf({ url: data.url, token: data.token }).equals(proof.raw)) throw refusal('OWNER_RECOVERY_INCOMPLETE');
    // The crash record did not commit a lease. This evidence is only for
    // backing up and retiring the file, never for exposing the credentials.
    return { path: STARTUP_CLIENT, role: STARTUP_CLIENT, leaseId: intent.leaseId, runId: state.runId, owner: state.owner,
      parent, identity: proof.identity, sha256: proof.sha256, bytes: proof.bytes, released: false,
      providerLeaseId: state.entries['provider/agent-node-provider.owner.lock'].leaseId };
  }
  async function validateMembers(readOnlyHost, startup = null, stopRelease = null) {
    const parents = new Map(Object.entries(state.parents));
    // A reclaimed member can still depend on parents recorded in retirement.
    // Re-pin only its recorded ancestor chain, not unrelated retired directories.
    for (const name of Object.keys(state.entries)) {
      let parent = path.posix.dirname(name);
      const needed = [];
      while (parent !== '.' && !parents.has(parent)) {
        const expected = state.retirement?.parents?.[parent];
        if (!expected) throw refusal('OWNER_MEMBER_PARENT_CHANGED');
        needed.unshift([parent, expected]);
        parent = path.posix.dirname(parent);
      }
      for (const [name, expected] of needed) parents.set(name, expected);
    }
    await pinRecordedDirectories([...parents].map(([name, expected]) => ({
      file: name ? path.join(root, name) : root, expected,
    })));
    const found = scanMembers();
    const names = Object.keys(state.entries);
    if (startup && !Object.hasOwn(state.entries, STARTUP_CLIENT)) {
      // First creation adds exactly one native-proven leaf. An archived-only
      // client or any other unrecorded member is not this transaction.
      if (recordedEntry(STARTUP_CLIENT) || !memberSlotAvailable(STARTUP_CLIENT) || !found.delete(STARTUP_CLIENT))
        throw refusal('OWNER_RECOVERY_INCOMPLETE');
    }
    if (found.size !== names.length || names.some(name => !found.has(name))) throw refusal('OWNER_SET_MISMATCH');
    const active = names.filter(name => !state.entries[name].released);
    if (startup && (active.length !== STARTUP_OWNERS.length || STARTUP_OWNERS.some(name => !active.includes(name))))
      throw refusal('OWNER_RECOVERY_INCOMPLETE');
    if (state.phase === 'stopped' && active.length) throw refusal('OWNER_STOPPED_WITH_OWNERS');
    if ((state.phase === 'running' || readOnlyHost) && FIXED.filter(name => name !== 'host/agent-host-owner.lock')
      .some(name => !active.includes(name))) throw refusal('OWNER_RUNNING_SET_INCOMPLETE');
    for (const name of names) {
      const entry = state.entries[name];
      if (!historicalSame(directories.get(path.dirname(path.join(root, name)))?.identity, entry.parent)) throw refusal('OWNER_MEMBER_PARENT_CHANGED');
      if (startup && name === STARTUP_CLIENT) {
        if (!entry.released || entry.role !== STARTUP_CLIENT) throw refusal('OWNER_RECOVERY_INCOMPLETE');
        continue; // The separately proven client has replaced this exact tombstone in place.
      }
      if (startup || stopRelease) inspectWindowsRecoveryMember(name, entry.identity, entry.sha256, entry.bytes);
      else inspect(path.join(root, name), entry.identity, entry.sha256);
      if (!entry.released && (entry.runId !== state.runId || JSON.stringify(entry.owner) !== JSON.stringify(state.owner))) throw refusal('OWNER_MEMBER_INSTANCE_MISMATCH');
    }
    const client = state.entries['provider/client.json'];
    const provider = state.entries['provider/agent-node-provider.owner.lock'];
    if (client && !client.released && (!provider || provider.released || client.providerLeaseId !== provider.leaseId)) throw refusal('OWNER_CLIENT_ASSOCIATION');
    for (const name of ['agent-host-bindings.json', 'agent-host-bindings-current.json']) {
      const bookFile = path.join(root, 'host', name);
      if (!exists(bookFile)) continue;
      let book;
      // Do not retain mutable business-file handles across atomic replacement.
      try { book = JSON.parse(inspect(bookFile, undefined, undefined, false, { retainHandle: false }).raw.toString('utf8')); } catch { throw refusal('OWNER_BINDING_STATE_UNKNOWN'); }
      if (!object(book) || !Array.isArray(book.records) || book.blocked !== false
        || name === 'agent-host-bindings-current.json' && (book.schema !== 2 || book.kind !== 'agent-host-v1')
        || book.records.some(record => record.state === 'preparing')) throw refusal('OWNER_BINDING_STATE_UNCERTAIN');
    }
    return active;
  }
  async function acquireGuard() {
    const key = bootstrap.rootId;
    if (registry().has(key)) throw refusal('OWNER_SET_ACTIVE');
    registry().set(key, mine); registered = true;
    const hash = sha(Buffer.from(identity.guardScope + ':' + key));
    if (process.platform === 'win32') {
      try { kernelGuard = await platform.acquireKernelGuard({ key: hash }); }
      catch (error) { if (!/GUARD_BUSY/.test(safeCode(error))) childUncertain = true; throw error; }
      guardHeld = true;
      return;
    }
    const port = 20000 + (parseInt(hash.slice(0, 8), 16) % 20000);
    server = net.createServer(socket => socket.destroy());
    server.on('error', () => { if (guardHeld) { poisoned = true; diagnostic ??= 'OWNER_GUARD_ERROR'; } });
    await new Promise((resolve, reject) => {
      const error = () => reject(refusal('OWNER_SET_GUARD_BUSY'));
      server.once('error', error);
      server.listen({ host: '127.0.0.1', port, exclusive: true, ipv6Only: false }, () => {
        server.removeListener('error', error); guardHeld = true; resolve();
      });
    });
    server.on('close', () => { if (!revoked && !closed) { poisoned = true; diagnostic ??= 'OWNER_GUARD_LOST'; } });
  }
  async function probeIoGuard(key = ioGuardKey) {
    if (process.platform === 'win32') {
      const probe = await platform.acquireKernelGuard({ key });
      try { await probe.close(); } catch (error) { childUncertain = true; throw error; }
      return;
    }
    const port = 40000 + (parseInt(key.slice(0, 8), 16) % 20000);
    const probe = net.createServer(socket => socket.destroy());
    await new Promise((resolve, reject) => {
      probe.once('error', () => reject(refusal('OWNER_IO_GUARD_BUSY')));
      probe.listen({ host: '127.0.0.1', port, exclusive: true }, resolve);
    });
    try { await new Promise((resolve, reject) => probe.close(error => error ? reject(error) : resolve())); }
    catch (error) { childUncertain = true; throw error; }
  }
  async function open() {
    if (opened || closed || revoked) throw refusal('OWNER_OPEN_STATE');
    let startup, stopRelease;
    try {
      identity = platform.currentProcessIdentity();
      if (!['darwin', 'win32'].includes(process.platform) || identity.pid !== process.pid) throw refusal('OWNER_PLATFORM_UNSUPPORTED');
      if (process.platform !== 'darwin' && legacyOrigin !== undefined) throw refusal('OWNER_NATIVE_UNSUPPORTED');
      if (process.platform === 'win32' && !['privateFileOperations', 'ancestorReparseChecks', 'privateAclEvidence', 'anchoredDirectories']
        .every(key => identity.capabilities[key] === true)) throw refusal('OWNER_PLATFORM_UNSUPPORTED');
      pinAncestors();
      if (process.platform === 'win32') {
        const initialDirectories = [...directories].map(([p, v]) => ({ path: p, identity: v.identity }));
        if (typeof platform.createDirectoryQuerySession === 'function') {
          directoryQuerySession = platform.createDirectoryQuerySession(initialDirectories);
          // Register before the first await: not-ready never means child-free.
          nativeAnchors.push(directoryQuerySession);
          try { await directoryQuerySession.ready; }
          catch (error) { childUncertain = true; throw error; }
        } else nativeAnchors.push(await platform.holdDirectoryAnchors(initialDirectories));
      }
      ioGuardKey = sha(Buffer.from(identity.guardScope + ':io:' + JSON.stringify(directories.get(root).identity)));
      ioGuardPort = 40000 + (parseInt(ioGuardKey.slice(0, 8), 16) % 20000);
      const rootFile = path.join(root, ROOT_FILE);
      let createdBootstrap = false;
      if (!exists(rootFile)) {
        if (exists(path.join(root, CONTROL))) throw refusal('OWNER_BOOTSTRAP_INCOMPLETE');
        if (scanMembers().size) throw refusal('OWNER_LEGACY_MAINTENANCE_REQUIRED');
        const data = bytesOf({ schema: 2, protocol: PROTOCOL, rootId: randomUUID(),
          rootIdentity: directories.get(root).identity, guardScope: identity.guardScope });
        fileOperation(rootFile, { action: 'create', data: data.toString('base64') }, true);
        createdBootstrap = true;
      }
      const rootRecord = inspect(rootFile, undefined, undefined, true);
      let value;
      try { value = JSON.parse(rootRecord.raw.toString('utf8')); } catch { throw refusal('OWNER_BOOTSTRAP_INVALID'); }
      if (!object(value) || value.schema !== 2 || value.protocol !== PROTOCOL || !UUID.test(value.rootId)
        || !object(value.rootIdentity) || typeof value.guardScope !== 'string') throw refusal('OWNER_BOOTSTRAP_SCOPE');
      if (!createdBootstrap && !exists(path.join(root, CONTROL, JOURNAL))) throw refusal('OWNER_BOOTSTRAP_INCOMPLETE');
      bootstrap = { ...value, identity: rootRecord.identity, sha256: rootRecord.sha256 };
      await acquireGuard();
      await probeIoGuard();
      // Never trust a bootstrap cached before this invocation acquired Whole.
      inspect(rootFile, rootRecord.identity, rootRecord.sha256);
      rootEvidence = platform.persistentDirectoryIdentity(root);
      if (rootEvidence.platform !== identity.platform || !same(rootEvidence.identity, directories.get(root).identity)
        || rootEvidence.boot !== identity.boot) throw refusal('OWNER_ROOT_IDENTITY');
      verifyPersistentDirectory(root);
      // Freshness is latched from this invocation's O_EXCL bootstrap, not names.
      for (const name of DIRECTORIES.slice(1)) {
        const file = path.join(root, name);
        if (createdBootstrap) await prepareDirectory(file);
        else await pinRecordedDirectory(file);
      }
      const control = path.join(root, CONTROL);
      rootStore = createOwnerRoot({ rootId: bootstrap.rootId,
        bootstrap: { value, ...rootRecord }, evidence: rootEvidence,
        controlIdentity: directories.get(control).identity, guardScope: identity.guardScope, legacyOrigin,
        listNames() { assertCapability(true); return fs.readdirSync(control); },
        inspectFile(name, expected, expectedHash) {
          return inspect(path.join(control, name), expected, expectedHash, false, { retainHandle: false });
        },
        createFile(name, data) {
          return fileOperation(path.join(control, name), { action: 'create', data: data.toString('base64'), length: data.length }, false, { retainHandle: false });
        },
        effect() { effects = true; },
      });
      rootStore.load();
      rootInitializing = createdBootstrap;
      try { ({ startup, stopRelease } = await loadJournal({ initialize: createdBootstrap }) ?? {}); }
      finally { rootInitializing = false; }
      rootStore?.finish(journalStore.boundary());
      const interruptedStop = stopRelease || interruptedControllerStop();
      // Keep the stricter old check for its already-released Host shape. The
      // same three stage names also occur earlier while the Host is still live.
      const readOnlyHost = readOnlyHostFailure() && (!interruptedStop || state.entries['host/agent-host-owner.lock']?.released === true);
      const active = await validateMembers(readOnlyHost, startup, stopRelease);
      const startupClient = startup ? inspectStartupClient(startup) : null;
      const strictRecovery = Boolean(startupClient || stopRelease);
      // A same-boot old broker can still own the old dev-derived namespace.
      // Check it before converting RAM state; never replace the current IO key.
      const oldScope = state.owner?.guardScope ?? bootstrap.guardScope;
      if (oldScope === identity.guardScope) {
        const oldRoot = process.platform === 'darwin' ? { dev: state.rootIdentity.dev,
          ino: state.rootIdentity.ino, birth: state.rootIdentity.birth } : state.rootIdentity;
        const oldKey = sha(Buffer.from(oldScope + ':io:' + JSON.stringify(oldRoot)));
        if (oldKey !== ioGuardKey) await probeIoGuard(oldKey);
      }
      let reusedOwner = null;
      const isReuse = evidence => evidence.state === 'reused' && evidence.code === 'OWNER_PROCESS_REUSED';
      let stopOwnerProof = null;
      const recheckInterruptedWindowsOwner = () => {
        const owner = state.owner, observed = platform.probeProcessIdentity(owner);
        let proof = null;
        if (owner.boot === identity.boot) {
          if (owner.guardScope === identity.guardScope) {
            if (observed.state === 'dead' && observed.code === 'OWNER_PROCESS_ABSENT') proof = 'absent';
            else if (stopRelease && isReuse(observed)) proof = 'reused';
          }
        } else if (observed.state === 'unknown' && observed.code === 'OWNER_NATIVE_BOOT_MISMATCH') {
          const prior = platform.previousBootEvidence(owner, root, rootStore.stableRoot());
          if (prior.state !== 'prior-boot' || prior.code !== 'OWNER_PROCESS_PRIOR_BOOT') throw refusal(prior.code ?? 'OWNER_PROCESS_UNKNOWN');
          proof = 'prior-boot';
        }
        if (!proof) throw refusal(observed.code ?? 'OWNER_PROCESS_UNKNOWN');
        if (stopRelease) {
          if (stopOwnerProof !== null && stopOwnerProof !== proof) throw refusal('OWNER_NATIVE_PROCESS_UNKNOWN');
          stopOwnerProof = proof;
        }
      };
      const checkRecoveryBoundary = () => {
        const boundary = journalStore.boundary();
        inspectWindowsRecoveryMember(CONTROL + '/' + boundary.basename, boundary.identity, boundary.sha256, boundary.bytes);
      };
      if (strictRecovery) {
        checkRecoveryBoundary();
        recheckInterruptedWindowsOwner();
        if (stopRelease) journalStore.checkMarker();
      } else if (interruptedStop || active.length || (process.platform === 'win32' && state.owner && state.owner.boot !== identity.boot)) {
        const owner = state.owner, evidence = platform.probeProcessIdentity(owner);
        const sameBoot = owner.boot === identity.boot;
        const dead = evidence.state === 'dead' && (!interruptedStop || sameBoot && evidence.code === 'OWNER_PROCESS_ABSENT');
        // Native reports reuse only after checking boot and namespace and reading
        // creation time on the opened process handle. Require the recorded form
        // emitted by Windows; a noncanonical FILETIME is not an old identity.
        if (interruptedStop && process.platform === 'win32' && owner.platform === 'win32'
          && owner.platform === identity.platform && sameBoot && owner.guardScope === identity.guardScope
          && isReuse(evidence) && typeof owner.birth === 'string' && /^[1-9][0-9]{0,19}$/.test(owner.birth)
          && BigInt(owner.birth) <= 0xffffffffffffffffn) reusedOwner = owner;
        if (!dead && !reusedOwner) {
          if (readOnlyHost && !interruptedStop) throw refusal(evidence.code ?? 'OWNER_PROCESS_UNKNOWN');
          const stable = rootStore?.stableRoot();
          if (!stable || sameBoot || evidence.state === 'active' || /REUSED/.test(evidence.code ?? '')
            || ((interruptedStop || process.platform === 'win32')
              && (evidence.state !== 'unknown' || evidence.code !== 'OWNER_NATIVE_BOOT_MISMATCH'))) throw refusal(evidence.code ?? 'OWNER_PROCESS_UNKNOWN');
          const prior = platform.previousBootEvidence(owner, root, stable);
          if (prior.state !== 'prior-boot' || prior.code !== 'OWNER_PROCESS_PRIOR_BOOT') throw refusal(prior.code ?? 'OWNER_PROCESS_UNKNOWN');
        }
      }
      const validateCore = stopRelease ? (await import('./agent-owned-core.mjs')).validateCoreJournalState : undefined;
      const recoveryProofs = readOnlyHost ? validateReadOnlyHostFailure()
        : interruptedStop ? validateInterruptedControllerStop(active, stopRelease, validateCore) : [];
      const verifyRetirementTip = stopRelease ? journalStore.preserveRetirementTip() : null;
      const interruptedBarriers = interruptedStop || readOnlyHost ? JSON.stringify(state.barriers) : null;
      const recheckReuse = () => {
        if (!reusedOwner) return;
        const evidence = platform.probeProcessIdentity(reusedOwner);
        if (!isReuse(evidence)) throw refusal(evidence.code ?? 'OWNER_PROCESS_UNKNOWN');
      };
      // Reconfirm the same OLD identity; a changed result is not this proof.
      recheckReuse();
      // All old bytes/parents/members and the FINAL owner are proven first.
      const recovery = active.length ? randomUUID() : null;
      const recovering = active.length ? { kind: 'recover', recovery,
        members: startupClient ? [STARTUP_CLIENT, ...active] : active,
        ...(startupClient && { startupClaim: { ...startup, identity: startupClient.identity, parent: startupClient.parent,
          bytes: startupClient.bytes, providerLeaseId: startupClient.providerLeaseId } }),
        ...(stopRelease && { stopRelease }) } : null;
      const nextRunId = randomUUID();
      if (rootStore) {
        state = rootStore.liveState(state);
        const publication = rootStore.prepare(journalStore.boundary(), createdBootstrap);
        const first = structuredClone(state);
        if (publication) first.rootAnchor = publication.hash;
        const event = active.length ? 'recovery-intent' : 'run-begin';
        if (active.length) {
          first.phase = 'recovering'; first.pending = recovering;
        } else {
          first.runId = nextRunId; first.owner = identity; first.phase = 'starting';
          first.pending = null; first.barriers = [];
        }
        journalStore.preflight(event, first);
        if (publication) {
          rootTransition = true; rootFirstEvent = event;
          rootStore.publish();
          state.rootAnchor = publication.hash;
        }
      }
      if (recovering) {
        state.phase = 'recovering'; state.pending = recovering;
        persist('recovery-intent');
        const backupDirectory = path.join(root, CONTROL, 'backup-' + recovery);
        await prepareDirectory(backupDirectory);
        for (const [index, name] of recovering.members.entries()) {
          const entry = startupClient && name === STARTUP_CLIENT ? startupClient : state.entries[name];
          const original = strictRecovery ? inspectWindowsRecoveryMember(name, entry.identity, entry.sha256, entry.bytes)
            : inspect(path.join(root, name), entry.identity, entry.sha256);
          const backup = fileOperation(path.join(backupDirectory, String(index).padStart(3, '0') + '.bin'), {
            action: 'create', data: original.raw.toString('base64') });
          if (strictRecovery && (backup.sha256 !== original.sha256 || backup.bytes !== original.bytes))
            throw refusal('OWNER_FILE_DATA_INVALID');
          seams.afterBackup?.({ index, role: entry.role });
        }
        // Refuse a changed process observation after the backup await, then
        // revalidate the complete old set before any retirement.
        if (strictRecovery) {
          const current = await validateMembers(false, startup, stopRelease);
          if (startupClient && !isDeepStrictEqual(inspectStartupClient(startup), startupClient)
            || stopRelease && !isDeepStrictEqual(current, active)) throw refusal('OWNER_RECOVERY_INCOMPLETE');
          rootStore.assertWritable(state);
          checkRecoveryBoundary();
          recheckInterruptedWindowsOwner();
        } else {
          recheckReuse();
          for (const name of active) {
            const entry = state.entries[name];
            inspect(path.join(root, name), entry.identity, entry.sha256);
          }
        }
        for (const proof of recoveryProofs) {
          if (proof.missing) {
            if (exists(proof.file)) throw refusal('OWNER_BINDING_STATE_UNCERTAIN');
          } else {
            const checked = inspect(proof.file, proof.identity, proof.sha256, false, { retainHandle: false });
            if (stopRelease && !historicalSame(checked.identity, proof.identity)) throw refusal('OWNER_BINDING_STATE_UNCERTAIN');
          }
        }
        if (interruptedBarriers !== null && JSON.stringify(state.barriers) !== interruptedBarriers) throw refusal('OWNER_RECOVERY_INCOMPLETE');
        // The recovery appends may themselves have sealed the original segment.
        if (verifyRetirementTip) verifyRetirementTip();
        else if (startupClient) journalStore.checkMarker();
        // Retire old bytes in place; never commit the interrupted old operation.
        if (startupClient) releaseEntry(STARTUP_CLIENT, startupClient);
        for (const name of active) releaseEntry(name, null, Boolean(stopRelease));
        // The proven previous process's barriers retire with its complete owner set.
        if (interruptedBarriers !== null) state.barriers = [];
        state.pending = null; state.phase = 'stopped'; persist('recovery-committed');
      }
      state.runId = nextRunId; state.owner = identity; state.phase = 'starting';
      state.pending = null; state.barriers = []; persist('run-begin');
      opened = true;
      return snapshot();
    } catch (error) {
      // A failed acquire with no business/journal effect can be safely unwound.
      if (!effects && !childUncertain && !state?.pending && !guardHeld) diagnostic = safeCode(error);
      else mark(error);
      if (startup) throw Object.assign(refusal(safeCode(error)), { stage: 'startup-recovery' });
      throw error;
    }
  }
  function memberCount() {
    return new Set([...Object.keys(state.entries), ...Object.keys(state.retirement?.entries ?? {})]).size;
  }
  function recordedEntry(name) {
    return Object.hasOwn(state.entries, name) ? state.entries[name] : state.retirement?.entries?.[name];
  }
  function memberSlotAvailable(name) {
    return Boolean(recordedEntry(name)) || memberCount() < MEMBER_LIMIT;
  }
  function acquire(file, value) {
    assertCapability();
    const name = relative(file), role = roleFor(name);
    return claimMember(file, value, name, role);
  }
  function claimMember(file, value, name, role) {
    assertCapability();
    if (leases.has(name)) throw refusal('OWNER_LEASE_ACTIVE');
    const old = recordedEntry(name);
    // Normal admission refusal, before serialization, claim-intent or any effect.
    // Released paths still consume slots; legal same-path reuse is unchanged.
    if (!memberSlotAvailable(name)) throw refusal('OWNER_MEMBER_LIMIT');
    if (exists(file)) {
      if (!old?.released) throw refusal('OWNER_LEASE_UNKNOWN');
      inspect(file, old.identity, old.sha256);
    } else if (old) throw refusal('OWNER_LEASE_MISSING');
    const provider = state.entries['provider/agent-node-provider.owner.lock'];
    if (name === 'provider/client.json' && (!provider || provider.released || provider.runId !== state.runId)) throw refusal('OWNER_CLIENT_ASSOCIATION');
    const data = bytesOf(value);
    if (data.length > 65536) throw refusal('OWNER_LEASE_SIZE');
    // JSON serialization may run caller code; recheck before mutating state.
    if (!memberSlotAvailable(name)) throw refusal('OWNER_MEMBER_LIMIT');
    const leaseId = randomUUID();
    state.pending = { kind: 'claim', path: name, leaseId, sha256: sha(data) };
    persist('claim-intent'); effects = true;
    try {
      const result = fileOperation(file, { action: old ? 'replace' : 'create',
        ...(old && { expected: old.identity, expectedHash: old.sha256 }), data: data.toString('base64') });
      state.entries[name] = { path: name, role, leaseId, runId: state.runId, owner: identity,
        parent: directories.get(path.dirname(file)).identity, identity: result.identity,
        sha256: result.sha256, bytes: result.bytes, released: false,
        ...(name === 'provider/client.json' && { providerLeaseId: provider.leaseId }) };
      state.pending = null; persist('claim-committed');
      const token = {};
      leases.set(name, token);
      let released = false;
      return () => {
        if (released) return;
        assertCapability(true);
        if (leases.get(name) !== token) throw refusal('OWNER_LEASE_REPLACED');
        state.pending = { kind: 'release', path: name, leaseId };
        persist('release-intent');
        releaseEntry(name);
        state.pending = null; persist('release-committed');
        leases.delete(name); released = true;
      };
    } catch (error) { throw mark(error); }
  }
  function releaseEntry(name, startupClient = null, verifyReplacement = false) {
    const entry = startupClient ?? state.entries[name];
    if (!entry || entry.released) throw refusal('OWNER_RELEASE_STATE');
    const data = bytesOf({ schema: 2, protocol: PROTOCOL, kind: 'released', rootId: bootstrap.rootId,
      runId: entry.runId, leaseId: entry.leaseId, role: entry.role, previousHash: entry.sha256 });
    const result = fileOperation(path.join(root, name), { action: 'replace', expected: entry.identity,
      expectedHash: entry.sha256, data: data.toString('base64') });
    if ((startupClient || verifyReplacement) && (!historicalSame(result.identity, entry.identity)
      || result.sha256 !== sha(data) || result.bytes !== data.length)) throw refusal('OWNER_FILE_DATA_INVALID');
    entry.sha256 = result.sha256; entry.bytes = result.bytes; entry.released = true;
    if (startupClient) state.entries[name] = entry;
  }
  // Existing members only. This private Kernel operation is not business admission.
  // Public acquire/canAcquire retain their original roleFor restrictions.
  async function acquireExistingBinding(input, expectedDigest, value) {
    if (!input || typeof input !== 'object' || types.isProxy(input) || Array.isArray(input)
      || ![Object.prototype, null].includes(Object.getPrototypeOf(input))) throw refusal('OWNER_EXISTING_BINDING_INPUT');
    const fields = Object.getOwnPropertyDescriptors(input), keys = Reflect.ownKeys(fields);
    if (keys.length !== 3 || !['sessionId', 'grantId', 'kind'].every(key => Object.hasOwn(fields, key))
      || keys.some(key => typeof key !== 'string' || !fields[key].enumerable || !Object.hasOwn(fields[key], 'value')))
      throw refusal('OWNER_EXISTING_BINDING_INPUT');
    const query = Object.freeze(Object.fromEntries(keys.map(key => [key, fields[key].value])));
    if (typeof query.sessionId !== 'string' || query.sessionId.length !== 44
      || !/^session-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(query.sessionId)
      || typeof query.grantId !== 'string' || query.grantId.length !== 36
      || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(query.grantId)
      || !['ledger', 'host', 'session'].includes(query.kind)
      || typeof expectedDigest !== 'string' || expectedDigest.length !== 64 || /[^0-9a-f]/.test(expectedDigest))
      throw refusal('OWNER_EXISTING_BINDING_INPUT');
    if (!opened || !rootStore || !state) throw refusal('OWNER_NOT_OPEN');
    assertCapability();
    if (!['starting', 'running'].includes(state.phase) || state.pending !== null
      || !validateBindingNamespaces(state)) throw refusal('OWNER_EXISTING_BINDING_STATE');
    const observed = await inspectExistingBinding(query.sessionId, expectedDigest), grant = observed.grant;
    if (grant.grantId !== query.grantId || !grant.resources?.host || !grant.resources?.session
      || ['intent', 'activating'].includes(grant.phase)) throw refusal('OWNER_EXISTING_BINDING_STATE');
    let name = CHANNEL_RENEWAL_OWNER;
    if (query.kind !== 'ledger') {
      const owner = state.entries[CHANNEL_RENEWAL_OWNER];
      if (!leases.has(CHANNEL_RENEWAL_OWNER) || !owner || owner.released || owner.runId !== state.runId
        || grant.ownerRunId !== state.runId || !['restoring', 'prepared', 'active'].includes(grant.phase))
        throw refusal('OWNER_EXISTING_BINDING_OWNER_REQUIRED');
      const resource = grant.resources[query.kind];
      const layout = bindingResourcePaths({ bindingId: resource.bindingId, grantId: grant.grantId });
      await inspectBindingResume({ bindingId: resource.bindingId, grantId: grant.grantId, cursor: query.kind === 'host' });
      name = layout.coreOwner;
    }
    const role = recordedRoleFor(name), previous = recordedEntry(name);
    if (!previous || !previous.released || previous.role !== role) throw refusal('OWNER_EXISTING_BINDING_MEMBER_REQUIRED');
    await inspectExistingBinding(query.sessionId, expectedDigest);
    assertCapability();
    if (!['starting', 'running'].includes(state.phase) || state.pending !== null) throw refusal('OWNER_EXISTING_BINDING_STATE');
    return claimMember(path.join(root, name), value, name, role);
  }
  function canAcquire(file) {
    try {
      assertCapability();
      const name = relative(file);
      // A known historical name alone never grants admission to a new role.
      try { roleFor(name); } catch { return false; }
      const entry = recordedEntry(name);
      if (!entry) {
        if (!memberSlotAvailable(name)) return false; // No poison for full capacity.
        try { roleFor(name); } catch { return false; }
        const provider = state.entries['provider/agent-node-provider.owner.lock'];
        if (name === 'provider/client.json' && (!provider || provider.released || provider.runId !== state.runId)) return false;
        return !exists(file);
      }
      if (!entry.released) return false;
      inspect(file, entry.identity, entry.sha256);
      return true;
    } catch (error) { mark(error); return false; }
  }
  function beginBarrier(stage) {
    if (!opened || !state) throw refusal('OWNER_NOT_OPEN');
    assertCapability(true);
    if (typeof stage !== 'string' || !/^[A-Za-z][A-Za-z0-9._:-]{0,95}$/.test(stage)) throw refusal('OWNER_STAGE_INVALID');
    const token = randomUUID();
    barriers.add(token); state.barriers.push({ token, stage });
    if (!poisoned) state.phase = 'quiescing';
    persist('barrier-begin');
    let done = false;
    return Object.freeze({
      complete() {
        assertCapability(true);
        if (done) return;
        state.barriers = state.barriers.filter(entry => entry.token !== token);
        barriers.delete(token); done = true;
        if (!poisoned && !barriers.size) state.phase = leases.size ? 'running' : 'starting';
        persist('barrier-complete');
      },
      fail(code = 'OWNER_DRAIN_FAILED') { if (done) return; fail(code, stage); },
    });
  }
  function fail(code, stage = 'runtime') {
    if (!opened || !state) throw refusal('OWNER_NOT_OPEN');
    diagnostic ??= /^[A-Z][A-Z0-9_]{1,95}$/.test(code ?? '') ? code : 'OWNER_RUNTIME_FAILED';
    poisoned = true;
    if (state) {
      state.phase = 'blocked';
      state.failure = { code: diagnostic, stage: /^[A-Za-z][A-Za-z0-9._:-]{0,95}$/.test(stage) ? stage : 'runtime' };
      try { if (journal && !childUncertain) persist('runtime-blocked'); } catch { /* Keep guard and all evidence. */ }
    }
  }
  function started() {
    assertCapability();
    if (state.pending || barriers.size || !leases.has('owner.lock') || !leases.has('provider/client.json')) throw refusal('OWNER_START_INCOMPLETE');
    state.phase = 'running'; persist('run-started');
  }
  function snapshot() {
    return Object.freeze({ protocol: PROTOCOL, phase: closed ? 'closed' : state?.phase ?? 'unopened',
      errorCode: diagnostic, guardHeld, leases: leases.size, childUncertain,
      recoverySupported: !!identity && !poisoned, maintenanceRequired: poisoned || childUncertain,
      existingBindingRecorded: !!state && !!recordedEntry(CHANNEL_RENEWAL_OWNER) });
  }
  function capacity() {
    const entries = state ? memberCount() : 0;
    // Last verified journal operation, not a fresh external-file/health proof.
    // A free member slot does not reserve claim/release/barrier/stop bytes.
    return Object.freeze({ entries, maxEntries: MEMBER_LIMIT, memberSlotAvailable: !!state && entries < MEMBER_LIMIT,
      journalBytes: journal?.bytes ?? null, maxJournalBytes: LIMIT, stopBudgetGuaranteed: false });
  }
  async function close() {
    if (closed) return;
    const noOwnedEffects = !opened && !effects && !leases.size && !barriers.size;
    if (leases.size || barriers.size || childUncertain || rootTransition || (!noOwnedEffects && (poisoned || state?.pending))) throw refusal(diagnostic ?? 'OWNER_CLOSE_UNCERTAIN');
    // A failed read/acquire can release only THIS instance's guard and handles;
    // it must never mark a previously recorded owner's journal stopped.
    if (!noOwnedEffects && guardHeld && journal) { state.phase = 'stopped'; persist('run-stopped'); }
    revoked = true;
    // Revoke first; close confirmation is required for every owned child and FD.
    try {
      for (const anchor of nativeAnchors) await anchor.close();
      for (const { fd } of heldFiles.values()) fs.closeSync(fd);
      heldFiles.clear();
      for (const { fd } of [...directories.values()].reverse()) if (fd !== null) fs.closeSync(fd);
      directories.clear();
      if (guardHeld) {
        if (kernelGuard) await kernelGuard.close();
        else await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
      }
      guardHeld = false;
      if (registered && registry().get(bootstrap?.rootId) === mine) registry().delete(bootstrap.rootId);
      registered = false; closed = true;
    } catch (error) { childUncertain = true; throw mark(error); }
  }
  return Object.freeze({ open, prepareDirectory, acquire, acquireExistingBinding, canAcquire, beginBarrier, fail, started, close, snapshot, capacity, inspectBindingResume, inspectExistingBinding, transitionExistingBinding });
}
