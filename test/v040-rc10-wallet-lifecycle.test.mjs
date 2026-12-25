import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { fileURLToPath } from 'node:url';
import { walletSession, compare, mountWallet } from '../home/wallet.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ACCT_A = '0x' + 'aa'.repeat(20);
const ACCT_B = '0x' + 'bb'.repeat(20);
const ACCT_B_MIXED = '0x' + 'Bb'.repeat(20);

function makeProvider({ accounts = [ACCT_A], chainId = '0x4c18', useOffOnly = false } = {}) {
  const calls = [];
  const store = new Map();
  let curAccounts = [...accounts];
  let curChain = chainId;

  const p = {
    calls,
    setAccounts(next) { curAccounts = [...next]; },
    setChainId(next) { curChain = next; },
    async request({ method }) {
      calls.push(method);
      if (method === 'eth_requestAccounts' || method === 'eth_accounts') return [...curAccounts];
      if (method === 'eth_chainId') return curChain;
      throw new Error(`Unexpected RPC method: ${method}`);
    },
    on(event, fn) {
      if (!store.has(event)) store.set(event, []);
      store.get(event).push(fn);
    },
    emit(event, val) {
      for (const fn of [...(store.get(event) || [])]) fn(val);
    },
    totalListeners() {
      let total = 0;
      for (const arr of store.values()) total += arr.length;
      return total;
    },
    listenerCount(event) {
      return (store.get(event) || []).length;
    },
  };

  if (useOffOnly) {
    p.off = (event, fn) => {
      store.set(event, (store.get(event) || []).filter((x) => x !== fn));
    };
  } else {
    p.removeListener = (event, fn) => {
      store.set(event, (store.get(event) || []).filter((x) => x !== fn));
    };
  }
  return p;
}

function makeSessionFixture() {
  const renders = [];
  let state = null;
  let msg = '';
  let busy = false;
  const session = walletSession((s, m = '', b = false) => {
    state = s;
    msg = m;
    busy = b;
    renders.push({ state: s, msg: m, busy: b });
  });
  return {
    session,
    renders,
    get state() { return state; },
    get msg() { return msg; },
    get busy() { return busy; },
  };
}

test('RC10-01: accountsChanged updates address immediately, normalizes case, and emits immutable snapshots', async () => {
  const f = makeSessionFixture();
  let resolveChain;
  const p = new EventEmitter();
  p.request = async ({ method }) => {
    if (method === 'eth_requestAccounts') return [ACCT_A];
    if (method === 'eth_chainId') return new Promise((r) => { resolveChain = r; });
  };

  const pending = f.session.connect(p, 'MetaMask', { id: 'rdns:io.metamask' });
  await Promise.resolve();
  await Promise.resolve();

  // Account changes while eth_chainId is still pending: UI updates immediately and chain stays undefined (never green)
  p.emit('accountsChanged', [ACCT_B_MIXED]);
  assert.equal(f.state.account, ACCT_B);
  assert.equal(f.state.chain, undefined);
  assert.match(compare(f.state, { sender: ACCT_B, to: ACCT_A }), /Checking wallet network/);

  const beforeChainRef = f.state;
  resolveChain('0x4c18');
  assert.equal(await pending, true);
  assert.equal(f.state.account, ACCT_B);
  assert.equal(f.state.chain, '19480');
  assert.notEqual(f.state, beforeChainRef);
  assert.equal(beforeChainRef.chain, undefined);

  // Subsequent account switch must not mutate previous snapshot
  const onChainRef = f.state;
  p.emit('accountsChanged', [ACCT_A]);
  assert.equal(f.state.account, ACCT_A);
  assert.equal(onChainRef.account, ACCT_B);
  f.session.stop();
});

test('RC10-02: chainChanged clears QMS status on wrong network, handles numeric/hex, rejects invalid values, and survives late eth_chainId rejection', async () => {
  const f = makeSessionFixture();
  let rejectChain;
  const p = new EventEmitter();
  p.request = async ({ method }) => {
    if (method === 'eth_requestAccounts') return [ACCT_A];
    if (method === 'eth_chainId') return new Promise((_, rej) => { rejectChain = rej; });
  };

  const pending = f.session.connect(p, 'MetaMask');
  await Promise.resolve();
  await Promise.resolve();
  p.emit('chainChanged', '0x1');
  rejectChain(new Error('network transition'));
  assert.equal(await pending, true);
  assert.equal(f.state.chain, '1');
  assert.match(compare(f.state, { sender: ACCT_A, to: ACCT_B }), /Wrong network/);

  // Numeric chainChanged (seen in some wallets/wrappers) normalizes cleanly
  p.emit('chainChanged', 19480);
  assert.equal(f.state.chain, '19480');
  assert.match(compare(f.state, { sender: ACCT_A, to: ACCT_B }), /matches the transaction sender/);

  // Uppercase hex wrong network immediately leaves QMS Testnet 2
  p.emit('chainChanged', '0X89');
  assert.equal(f.state.chain, '137');
  assert.match(compare(f.state, { sender: ACCT_A, to: ACCT_B }), /Wrong network/);

  // Invalid chain values clear the session immediately
  p.emit('chainChanged', '0x0');
  assert.equal(f.state, null);
  assert.equal(p.listenerCount('chainChanged'), 0);
});

test('RC10-03: disconnect and empty accounts clear previous address and clean listeners', async () => {
  const f = makeSessionFixture();
  const p = makeProvider();
  assert.equal(await f.session.connect(p, 'MetaMask'), true);
  assert.equal(f.state.account, ACCT_A);
  assert.equal(p.totalListeners(), 3);

  p.emit('accountsChanged', []);
  assert.equal(f.state, null);
  assert.equal(p.totalListeners(), 0);

  assert.equal(await f.session.connect(p, 'MetaMask'), true);
  p.emit('disconnect', { code: 4900 });
  assert.equal(f.state, null);
  assert.equal(p.totalListeners(), 0);
});

test('RC10-04: restore() uses only eth_accounts and eth_chainId, never eth_requestAccounts, and respects cancellation', async () => {
  const f = makeSessionFixture();
  const p = makeProvider({ accounts: [ACCT_A], chainId: '0x4c18' });

  assert.equal(await f.session.restore(p, 'MetaMask', { id: 'rdns:io.metamask' }), true);
  assert.deepEqual(p.calls, ['eth_accounts', 'eth_chainId']);
  assert.equal(p.calls.includes('eth_requestAccounts'), false);
  assert.equal(f.state.account, ACCT_A);
  assert.equal(f.state.chain, '19480');
  assert.equal(f.busy, false);

  // Empty eth_accounts stays disconnected without busy flash
  p.setAccounts([]);
  assert.equal(await f.session.restore(p, 'MetaMask', { id: 'rdns:io.metamask' }), false);
  assert.equal(f.state, null);
  assert.equal(f.busy, false);
  assert.equal(p.totalListeners(), 0);

  // Late restore response after user watches an address must NOT overwrite watched address
  let resolveAccounts;
  const slow = new EventEmitter();
  slow.request = async ({ method }) => {
    if (method === 'eth_accounts') return new Promise((r) => { resolveAccounts = r; });
    return '0x4c18';
  };
  const restoring = f.session.restore(slow, 'MetaMask');
  f.session.watch(ACCT_B);
  resolveAccounts([ACCT_A]);
  assert.equal(await restoring, false);
  assert.equal(f.state.account, ACCT_B);
  assert.equal(f.state.manual, true);
  assert.equal(slow.listenerCount('accountsChanged'), 0);
});

test('RC10-05: sync() heals missed events, clears on revoke/4100, and never overwrites newer events with stale responses', async () => {
  const f = makeSessionFixture();
  const p = makeProvider({ accounts: [ACCT_A], chainId: '0x4c18' });
  await f.session.connect(p, 'MetaMask');

  // Missed account + chain change without events
  p.setAccounts([ACCT_B]);
  p.setChainId('0x1');
  assert.equal(await f.session.sync(), true);
  assert.equal(f.state.account, ACCT_B);
  assert.equal(f.state.chain, '1');

  // Stale in-flight sync must not overwrite a newer accountsChanged or chainChanged event
  let resolveSyncAcct, resolveSyncChain;
  p.request = async ({ method }) => {
    if (method === 'eth_accounts') return new Promise((r) => { resolveSyncAcct = r; });
    if (method === 'eth_chainId') return new Promise((r) => { resolveSyncChain = r; });
  };
  const syncing = f.session.sync();
  p.emit('accountsChanged', [ACCT_A]);
  p.emit('chainChanged', '0x4c18');
  resolveSyncAcct([ACCT_B]);
  resolveSyncChain('0x1');
  assert.equal(await syncing, false);
  assert.equal(f.state.account, ACCT_A);
  assert.equal(f.state.chain, '19480');

  // Unauthorized (4100) during sync immediately clears state
  p.request = async () => { throw { code: 4100 }; };
  await f.session.sync();
  assert.equal(f.state, null);
  assert.equal(p.totalListeners(), 0);
});

test('RC10-06: switching wallets cleans listeners on both removeListener and off-only providers and blocks stale events', async () => {
  const f = makeSessionFixture();
  const p1 = makeProvider({ accounts: [ACCT_A], chainId: '0x4c18', useOffOnly: true });
  const p2 = makeProvider({ accounts: [ACCT_B], chainId: '0x4c18', useOffOnly: false });

  await f.session.connect(p1, 'OffOnly');
  assert.equal(p1.totalListeners(), 3);

  await f.session.connect(p2, 'Standard');
  assert.equal(p1.totalListeners(), 0);
  assert.equal(p2.totalListeners(), 3);

  // Even if p1 somehow emits after switch, state stays bound to p2
  p1.emit('accountsChanged', [ACCT_A]);
  p1.emit('chainChanged', '0x1');
  p1.emit('disconnect');
  assert.equal(f.state.account, ACCT_B);
  assert.equal(f.state.chain, '19480');

  f.session.stop();
  assert.equal(p2.totalListeners(), 0);
});

function createFakeDomEnv(storageData = {}) {
  const elements = new Map();
  const makeEl = (id) => {
    const el = {
      id,
      hidden: false,
      open: false,
      value: '',
      textContent: '',
      dataset: {},
      children: [],
      attrs: new Map(),
      onclick: null,
      onsubmit: null,
      onclose: null,
      focus() {},
      setAttribute(k, v) { this.attrs.set(k, String(v)); },
      getAttribute(k) { return this.attrs.get(k) ?? null; },
      showModal() { this.open = true; },
      close() { this.open = false; this.onclose?.(); },
      replaceChildren(...nodes) { this.children = [...nodes]; },
      append(...nodes) { this.children.push(...nodes); },
    };
    elements.set(id, el);
    return el;
  };
  for (const id of [
    'wallet', 'providers', 'walletButton', 'publicAddress', 'match', 'comparison',
    'walletStatus', 'choose', 'accountView', 'detach', 'walletLabel', 'account',
    'walletNetwork', 'empty', 'walletClose', 'watchForm',
  ]) makeEl(id);

  const winListeners = new Map();
  const docListeners = new Map();
  const mem = new Map(Object.entries(storageData));
  const storage = {
    getItem: (k) => (mem.has(k) ? mem.get(k) : null),
    setItem: (k, v) => { mem.set(k, String(v)); },
    removeItem: (k) => { mem.delete(k); },
  };
  const win = {
    localStorage: storage,
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    dispatchEvent(event) {
      for (const fn of [...(winListeners.get(event.type) || [])]) fn(event);
    },
  };
  const doc = {
    visibilityState: 'visible',
    getElementById: (id) => elements.get(id) || null,
    createElement: (tag) => ({
      tagName: tag.toUpperCase(),
      type: '',
      textContent: '',
      onclick: null,
    }),
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    dispatchEvent(event) {
      for (const fn of [...(docListeners.get(event.type) || [])]) fn(event);
    },
  };
  return { elements, mem, storage, win, doc };
}

test('RC10-07: mountWallet restores authorized provider on reload without prompt, respects manual disconnect, and keeps RPC strictly read-only', async () => {
  const prevWin = globalThis.window;
  const prevDoc = globalThis.document;
  const prevEvent = globalThis.Event;
  const prevCustomEvent = globalThis.CustomEvent;
  const AllowedMethods = new Set(['eth_requestAccounts', 'eth_accounts', 'eth_chainId']);

  try {
    globalThis.Event = class { constructor(type) { this.type = type; } };
    globalThis.CustomEvent = class { constructor(type, init = {}) { this.type = type; this.detail = init.detail; } };

    // Session 1: User connects via EIP-6963 MetaMask mock, switches chain, then manually disconnects
    const env1 = createFakeDomEnv();
    globalThis.window = env1.win;
    globalThis.document = env1.doc;

    const mm1 = makeProvider({ accounts: [ACCT_A], chainId: '0x4c18' });
    env1.win.addEventListener('eip6963:requestProvider', () => {
      env1.win.dispatchEvent(new CustomEvent('eip6963:announceProvider', {
        detail: { info: { name: 'MetaMask', rdns: 'io.metamask', uuid: 'u1' }, provider: mm1 },
      }));
    });

    const updateProof1 = mountWallet();
    updateProof1({ sender: ACCT_A, to: ACCT_B });
    // Before user connects, ZERO RPC calls are issued
    assert.deepEqual(mm1.calls, []);

    env1.elements.get('walletButton').onclick();
    assert.equal(env1.elements.get('providers').children.length, 1);
    env1.elements.get('providers').children[0].onclick();
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(env1.elements.get('walletButton').dataset.status, 'ok');
    assert.equal(env1.elements.get('account').textContent, ACCT_A);
    assert.match(env1.elements.get('match').textContent, /matches the transaction sender/);

    // Network switch clears green status immediately
    mm1.emit('chainChanged', '0x1');
    assert.equal(env1.elements.get('walletButton').dataset.status, 'wrong');
    assert.match(env1.elements.get('walletLabel').textContent, /Wrong net/);
    assert.match(env1.elements.get('match').textContent, /Wrong network/);

    // Switch back to QMS Testnet 2
    mm1.emit('chainChanged', '0x4c18');
    assert.equal(env1.elements.get('walletButton').dataset.status, 'ok');

    // Session 2: Simulate page reload WITH authorized preference (new UUID, same RDNS like real MetaMask!)
    const persistedAfterConnect = Object.fromEntries(env1.mem.entries());
    const env2 = createFakeDomEnv(persistedAfterConnect);
    globalThis.window = env2.win;
    globalThis.document = env2.doc;

    const mm2 = makeProvider({ accounts: [ACCT_B], chainId: '0x4c18' });
    env2.win.addEventListener('eip6963:requestProvider', () => {
      env2.win.dispatchEvent(new CustomEvent('eip6963:announceProvider', {
        detail: { info: { name: 'MetaMask', rdns: 'io.metamask', uuid: 'u2-new-on-reload' }, provider: mm2 },
      }));
    });
    mountWallet();
    await new Promise((r) => setTimeout(r, 20));

    // Restored passively WITHOUT eth_requestAccounts!
    assert.deepEqual(mm2.calls, ['eth_accounts', 'eth_chainId']);
    assert.equal(env2.elements.get('account').textContent, ACCT_B);
    assert.equal(env2.elements.get('walletButton').dataset.status, 'ok');

    // Focus sync detects missed chain switch to Ethereum Mainnet
    mm2.setChainId('0x1');
    env2.win.dispatchEvent(new Event('focus'));
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(env2.elements.get('walletButton').dataset.status, 'wrong');

    // Manual disconnect prevents automatic reconnection on reload
    env2.elements.get('detach').onclick();
    assert.equal(env2.elements.get('walletButton').dataset.status, '');
    assert.equal(env2.elements.get('account').textContent, '');

    // Session 3: Reload after manual disconnect -> ZERO RPC calls, stays disconnected
    const persistedAfterDisconnect = Object.fromEntries(env2.mem.entries());
    const env3 = createFakeDomEnv(persistedAfterDisconnect);
    globalThis.window = env3.win;
    globalThis.document = env3.doc;

    const mm3 = makeProvider({ accounts: [ACCT_B], chainId: '0x4c18' });
    env3.win.addEventListener('eip6963:requestProvider', () => {
      env3.win.dispatchEvent(new CustomEvent('eip6963:announceProvider', {
        detail: { info: { name: 'MetaMask', rdns: 'io.metamask', uuid: 'u3' }, provider: mm3 },
      }));
    });
    mountWallet();
    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual(mm3.calls, []);
    assert.equal(env3.elements.get('walletButton').dataset.status, '');

    // Strict read-only allowlist across all mocked sessions
    for (const m of [...mm1.calls, ...mm2.calls, ...mm3.calls]) {
      assert.ok(AllowedMethods.has(m), `Disallowed RPC method invoked: ${m}`);
    }
    // No address stored in localStorage
    for (const raw of [...env1.mem.values(), ...env2.mem.values()]) {
      assert.doesNotMatch(raw, /0x[0-9a-f]{40}/i);
    }
  } finally {
    globalThis.window = prevWin;
    globalThis.document = prevDoc;
    globalThis.Event = prevEvent;
    globalThis.CustomEvent = prevCustomEvent;
  }
});

test('RC10-08: release metadata bumped to v0.4.0-rc.11 with private Apache-2.0 and clear wrong-network CSS', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const lock = JSON.parse(fs.readFileSync(path.join(ROOT, 'package-lock.json'), 'utf8'));
  const html = fs.readFileSync(path.join(ROOT, 'home', 'index.html'), 'utf8');
  assert.equal(pkg.version, '0.4.0-rc.11');
  assert.equal(pkg.private, true);
  assert.equal(pkg.license, 'Apache-2.0');
  assert.equal(lock.version, '0.4.0-rc.11');
  assert.equal(lock.packages[''].version, '0.4.0-rc.11');
  assert.match(html, /RC11/);
  assert.match(html, /#walletButton\[data-status=wrong\]\{box-shadow:inset 0 0 0 2px #ff9157\}/);
});
