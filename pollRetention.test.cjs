const test = require('node:test');
const assert = require('node:assert/strict');
const Database = require('better-sqlite3');
const { sweepClosedPolls, pollClosed } = require('./pollRetention.cjs');

function db() {
  const d = new Database(':memory:');
  d.exec(`CREATE TABLE consumed_sessions(session_id TEXT, voter_pub_key TEXT, poll_id TEXT, consumed_at TEXT);
    CREATE TABLE authorized_vote_devices(poll_id TEXT, identity_hash TEXT, voter_pub_key TEXT);
    CREATE TABLE recovered_vote_devices(poll_id TEXT, identity_hash TEXT, voter_pub_key TEXT, owner_hash TEXT, key_label TEXT);`);
  for (const p of ['open', 'closed', 'ended', 'unknown', 'down']) {
    d.prepare('INSERT INTO authorized_vote_devices VALUES (?,?,?)').run(p, 'id', 'key');
    d.prepare('INSERT INTO consumed_sessions VALUES (?,?,?,?)').run('s', 'key', p, 'now');
  }
  d.prepare('INSERT INTO recovered_vote_devices VALUES (?,?,?,?,?)').run('closed', 'id', 'key', 'o', 'l');
  return d;
}

const NOW = 2_000_000_000_000;
const polls = {
  open: { status: 'open', end_time: NOW / 1000 + 60 },
  closed: { status: 'closed', end_time: NOW / 1000 + 60 },
  ended: { status: 'open', end_time: NOW / 1000 - 1 },
};
const fetchImpl = async url => {
  const id = decodeURIComponent(url.split('/').pop());
  if (id === 'down') throw new Error('relay down');
  if (!polls[id]) return { ok: false, status: 404 };
  return { ok: true, json: async () => polls[id] };
};

test('records pairing a person with a device key are forgotten once the poll closes', async () => {
  const d = db();
  const result = await sweepClosedPolls({ db: d, relayBaseURL: 'https://relay.test/', fetchImpl, now: () => NOW });
  assert.deepEqual(result.cleared.sort(), ['closed', 'ended']);
  const left = t => d.prepare(`SELECT DISTINCT poll_id FROM ${t} ORDER BY poll_id`).all().map(r => r.poll_id);
  assert.deepEqual(left('authorized_vote_devices'), ['down', 'open', 'unknown']);
  assert.deepEqual(left('consumed_sessions'), ['down', 'open', 'unknown']);
  assert.deepEqual(left('recovered_vote_devices'), []);
});

test('nothing is swept without a relay to ask', async () => {
  const d = db();
  assert.deepEqual(await sweepClosedPolls({ db: d, relayBaseURL: '' }), { checked: 0, cleared: [] });
  assert.equal(d.prepare('SELECT count(*) n FROM authorized_vote_devices').get().n, 5);
});

test('poll state', () => {
  assert.equal(pollClosed(null, NOW), false);
  assert.equal(pollClosed({ status: 'open', end_time: 0 }, NOW), false);
});

test('tenant polls are looked up on their ledger, not on Thumbprint relay, and forgotten once closed', async () => {
  const d = new Database(':memory:');
  d.exec('CREATE TABLE authorized_vote_devices(poll_id TEXT, identity_hash TEXT, voter_pub_key TEXT)');
  for (const p of ['seda-haqq/voting/ended', 'seda-haqq/voting/open', 'seda-haqq/voting/unknown', 'seda-haqq/voting/down', 'bare'])
    d.prepare('INSERT INTO authorized_vote_devices VALUES (?,?,?)').run(p, 'id', 'key');
  const asked = [];
  const lookupTenantPoll = async scope => {
    asked.push(scope);
    const id = scope.split('/').pop();
    if (id === 'down') throw new Error('ledger down');
    return { ended: { status: 'pending', end_time: NOW / 1000 - 1 }, open: { status: 'pending', end_time: NOW / 1000 + 60 } }[id] || null;
  };
  const relayAsked = [];
  const relayFetch = async url => { relayAsked.push(url); return { ok: true, json: async () => ({ status: 'closed', end_time: 1 }) }; };
  const result = await sweepClosedPolls({ db: d, relayBaseURL: 'https://relay.test', fetchImpl: relayFetch, now: () => NOW, lookupTenantPoll });
  assert.deepEqual(result.cleared.sort(), ['bare', 'seda-haqq/voting/ended']);
  assert.ok(relayAsked.every(u => !u.includes('seda-haqq')), 'no tenant scope goes to Thumbprint relay');
  assert.equal(asked.length, 4);
  const left = d.prepare('SELECT poll_id FROM authorized_vote_devices ORDER BY poll_id').all().map(r => r.poll_id);
  assert.deepEqual(left, ['seda-haqq/voting/down', 'seda-haqq/voting/open', 'seda-haqq/voting/unknown'], 'kept while open, unknown or unreachable');
  // Without a relay, tenant polls are still swept.
  const d2 = new Database(':memory:');
  d2.exec('CREATE TABLE authorized_vote_devices(poll_id TEXT, identity_hash TEXT, voter_pub_key TEXT)');
  d2.prepare('INSERT INTO authorized_vote_devices VALUES (?,?,?)').run('seda-haqq/voting/ended', 'id', 'key');
  assert.deepEqual((await sweepClosedPolls({ db: d2, relayBaseURL: '', now: () => NOW, lookupTenantPoll })).cleared, ['seda-haqq/voting/ended']);
});
