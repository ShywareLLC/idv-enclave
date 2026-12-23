const test = require('node:test');
const assert = require('node:assert/strict');
const Database = require('better-sqlite3');
const { sweepDeletedPolls, pollDeleted } = require('./pollRetention.cjs');

function db() {
  const d = new Database(':memory:');
  d.exec(`CREATE TABLE consumed_sessions(session_id TEXT, voter_pub_key TEXT, poll_id TEXT, consumed_at TEXT);
    CREATE TABLE authorized_vote_devices(poll_id TEXT, identity_hash TEXT, voter_pub_key TEXT);
    CREATE TABLE recovered_vote_devices(poll_id TEXT, identity_hash TEXT, voter_pub_key TEXT, owner_hash TEXT, key_label TEXT);`);
  for (const p of ['open', 'closed', 'ended', 'deleted', 'unknown', 'down']) {
    d.prepare('INSERT INTO authorized_vote_devices VALUES (?,?,?)').run(p, 'id', 'key');
    d.prepare('INSERT INTO consumed_sessions VALUES (?,?,?,?)').run('s', 'key', p, 'now');
  }
  d.prepare('INSERT INTO recovered_vote_devices VALUES (?,?,?,?,?)').run('deleted', 'id', 'key', 'o', 'l');
  d.prepare('INSERT INTO recovered_vote_devices VALUES (?,?,?,?,?)').run('closed', 'id', 'key', 'o', 'l');
  return d;
}

const polls = {
  open: { status: 'open', end_time: 0 },
  closed: { status: 'closed', end_time: 1 },
  ended: { status: 'open', end_time: 1 },
  deleted: { status: 'deleted' },
};
const fetchImpl = async url => {
  const id = decodeURIComponent(url.split('/').pop());
  if (id === 'down') throw new Error('relay down');
  if (!polls[id]) return { ok: false, status: 404 };
  return { ok: true, json: async () => polls[id] };
};
const left = (d, t) => d.prepare(`SELECT DISTINCT poll_id FROM ${t} ORDER BY poll_id`).all().map(r => r.poll_id);

test('a close or a passed end time erases nothing; only a deleted poll is erased, all of it', async () => {
  const d = db();
  const result = await sweepDeletedPolls({ db: d, relayBaseURL: 'https://relay.test/', fetchImpl });
  assert.deepEqual(result.cleared, ['deleted']);
  assert.deepEqual(left(d, 'authorized_vote_devices'), ['closed', 'down', 'ended', 'open', 'unknown']);
  assert.deepEqual(left(d, 'consumed_sessions'), ['closed', 'down', 'ended', 'open', 'unknown']);
  assert.deepEqual(left(d, 'recovered_vote_devices'), ['closed']);
});

test('nothing is swept without a ledger to ask', async () => {
  const d = db();
  assert.deepEqual(await sweepDeletedPolls({ db: d, relayBaseURL: '' }), { checked: 0, cleared: [] });
  assert.equal(d.prepare('SELECT count(*) n FROM authorized_vote_devices').get().n, 6);
});

test('poll state', () => {
  assert.equal(pollDeleted(null), false);
  assert.equal(pollDeleted({ status: 'closed' }), false);
  assert.equal(pollDeleted({ status: 'deleted' }), true);
});

test('tenant polls are looked up on their ledger, not on Thumbprint relay', async () => {
  const d = new Database(':memory:');
  d.exec('CREATE TABLE authorized_vote_devices(poll_id TEXT, identity_hash TEXT, voter_pub_key TEXT)');
  for (const p of ['seda-haqq/voting/deleted', 'seda-haqq/voting/closed', 'seda-haqq/voting/unknown', 'seda-haqq/voting/down', 'bare'])
    d.prepare('INSERT INTO authorized_vote_devices VALUES (?,?,?)').run(p, 'id', 'key');
  const asked = [];
  const lookupTenantPoll = async scope => {
    asked.push(scope);
    const id = scope.split('/').pop();
    if (id === 'down') throw new Error('ledger down');
    return { deleted: { status: 'deleted' }, closed: { status: 'closed', end_time: 1 } }[id] || null;
  };
  const relayAsked = [];
  const relayFetch = async url => { relayAsked.push(url); return { ok: true, json: async () => ({ status: 'deleted' }) }; };
  const result = await sweepDeletedPolls({ db: d, relayBaseURL: 'https://relay.test', fetchImpl: relayFetch, lookupTenantPoll });
  assert.deepEqual(result.cleared.sort(), ['bare', 'seda-haqq/voting/deleted']);
  assert.ok(relayAsked.every(u => !u.includes('seda-haqq')), 'no tenant scope goes to Thumbprint relay');
  assert.equal(asked.length, 4);
  assert.deepEqual(left(d, 'authorized_vote_devices'), ['seda-haqq/voting/closed', 'seda-haqq/voting/down', 'seda-haqq/voting/unknown']);
});
