import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { fileURLToPath } from 'node:url';
import { walletSession, compare } from '../home/wallet.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ACCT_A = '0x' + 'aa'.repeat(20);
const ACCT_B = '0x' + 'bb'.repeat(20);

function makeFixture() {
  let state = null;
  let msg = '';
  let busy = false;
  const session = walletSession((s, m = '', b = false) => {
    state = s;
    msg = m;
    busy = b;
  });
  return {
    session,
    get state() { return state; },
    get msg() { return msg; },
    get busy() { return busy; },
  };
}

test('RC11-01: sync() fails closed on 4900, 4901, 4100, and inconclusive RPC errors, clearing green QMS status and listeners', async () => {
  const cases = [
    { err: { code: 4900, message: 'Disconnected' }, pattern: /disconnected/i },
    { err: { code: 4901, message: 'Chain disconnected' }, pattern: /disconnected from the current network/i },
    { err: { code: 4100, message: 'Unauthorized' }, pattern: /not authorized/i },
    { err: { code: -32603, message: 'Internal JSON-RPC error' }, pattern: /Could not verify wallet connection/i },
    { err: new Error('RPC timeout'), pattern: /Could not verify wallet connection/i },
  ];

  for (const { err, pattern } of cases) {
    const f = makeFixture();
    const p = new EventEmitter();
    p.request = async ({ method }) => (method === 'eth_chainId' ? '0x4c18' : [ACCT_A]);
    assert.equal(await f.session.connect(p, 'MetaMask'), true);
    assert.equal(f.state.account, ACCT_A);
    assert.equal(f.state.chain, '19480');
    assert.equal(p.listenerCount('disconnect'), 1);

    p.request = async ({ method }) => {
      if (method === 'eth_chainId') throw err;
      return [ACCT_A];
    };
    assert.equal(await f.session.sync(), false);
    assert.equal(f.state, null);
    assert.match(f.msg, pattern);
    assert.equal(p.listenerCount('disconnect'), 0);
    assert.equal(p.listenerCount('accountsChanged'), 0);
    assert.equal(p.listenerCount('chainChanged'), 0);
  }
});

test('RC11-02: finishChain() cannot overwrite newer chain state obtained by sync() on connect() or restore()', async () => {
  // Case A: connect() — delayed initial eth_chainId ('0x4c18') arrives after sync() learned wrong network ('0x1')
  {
    const f = makeFixture();
    let resolveInitial;
    let firstChain = true;
    const calls = [];
    const p = new EventEmitter();
    p.request = async ({ method }) => {
      calls.push(method);
      if (method === 'eth_requestAccounts' || method === 'eth_accounts') return [ACCT_A];
      if (method === 'eth_chainId') {
        if (firstChain) {
          firstChain = false;
          return new Promise((r) => { resolveInitial = r; });
        }
        return '0x1';
      }
      throw new Error(`Disallowed RPC method: ${method}`);
    };

    const connecting = f.session.connect(p, 'MetaMask');
    await Promise.resolve();
    await Promise.resolve();

    assert.equal(await f.session.sync(), true);
    assert.equal(f.state.chain, '1');
    assert.match(compare(f.state, { sender: ACCT_A, to: ACCT_B }), /Wrong network/);

    resolveInitial('0x4c18');
    assert.equal(await connecting, true);
    assert.equal(f.state.chain, '1');
    assert.match(compare(f.state, { sender: ACCT_A, to: ACCT_B }), /Wrong network/);
    assert.deepEqual(calls, ['eth_requestAccounts', 'eth_chainId', 'eth_accounts', 'eth_chainId']);
    f.session.stop();
  }

  // Case B: restore() — delayed initial eth_chainId ('0x4c18') arrives after sync() learned wrong network ('0x1')
  {
    const f = makeFixture();
    let resolveInitial;
    let firstChain = true;
    const calls = [];
    const p = new EventEmitter();
    p.request = async ({ method }) => {
      calls.push(method);
      if (method === 'eth_accounts') return [ACCT_A];
      if (method === 'eth_chainId') {
        if (firstChain) {
          firstChain = false;
          return new Promise((r) => { resolveInitial = r; });
        }
        return '0x1';
      }
      throw new Error(`Disallowed RPC method: ${method}`);
    };

    const restoring = f.session.restore(p, 'MetaMask');
    await Promise.resolve();
    await Promise.resolve();

    assert.equal(await f.session.sync(), true);
    assert.equal(f.state.chain, '1');

    resolveInitial('0x4c18');
    assert.equal(await restoring, true);
    assert.equal(f.state.chain, '1');
    assert.equal(calls.includes('eth_requestAccounts'), false);
    f.session.stop();
  }

  // Case C: late rejection of initial eth_chainId must NOT wipe valid chain already obtained by sync()
  {
    const f = makeFixture();
    let rejectInitial;
    let firstChain = true;
    const p = new EventEmitter();
    p.request = async ({ method }) => {
      if (method === 'eth_requestAccounts' || method === 'eth_accounts') return [ACCT_A];
      if (method === 'eth_chainId') {
        if (firstChain) {
          firstChain = false;
          return new Promise((_, rej) => { rejectInitial = rej; });
        }
        return '0x1';
      }
    };

    const connecting = f.session.connect(p, 'MetaMask');
    await Promise.resolve();
    await Promise.resolve();

    assert.equal(await f.session.sync(), true);
    assert.equal(f.state.chain, '1');

    rejectInitial({ code: 4901, message: 'Old request failed' });
    assert.equal(await connecting, true);
    assert.equal(f.state.chain, '1');
    f.session.stop();
  }

  // Case D: sync() confirming same chain still advances chainSeq, blocking an even older stale finishChain()
  {
    const f = makeFixture();
    let resolveInitial;
    let firstChain = true;
    const p = new EventEmitter();
    p.request = async ({ method }) => {
      if (method === 'eth_requestAccounts' || method === 'eth_accounts') return [ACCT_A];
      if (method === 'eth_chainId') {
        if (firstChain) {
          firstChain = false;
          return new Promise((r) => { resolveInitial = r; });
        }
        return '0x1';
      }
    };

    const connecting = f.session.connect(p, 'MetaMask');
    await Promise.resolve();
    await Promise.resolve();

    // Chain event arrives first with '0x1', then sync() confirms '0x1', then stale initial resolves with '0x4c18'
    p.emit('chainChanged', '0x1');
    assert.equal(await f.session.sync(), false);
    resolveInitial('0x4c18');
    assert.equal(await connecting, true);
    assert.equal(f.state.chain, '1');
    f.session.stop();
  }
});

test('RC11-03: release metadata bumped to v0.4.0-rc.11 with private Apache-2.0 and matching lockfile', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const lock = JSON.parse(fs.readFileSync(path.join(ROOT, 'package-lock.json'), 'utf8'));
  const html = fs.readFileSync(path.join(ROOT, 'home', 'index.html'), 'utf8');
  assert.equal(pkg.version, '0.4.0-rc.11');
  assert.equal(pkg.private, true);
  assert.equal(pkg.license, 'Apache-2.0');
  assert.equal(lock.version, '0.4.0-rc.11');
  assert.equal(lock.packages[''].version, '0.4.0-rc.11');
  assert.match(html, /RC11/);
});
