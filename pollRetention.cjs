// Per-poll records that pair a person with a device key are kept only while
// that poll's vote is open.
//
// While a poll is open the enclave needs them: authorized_vote_devices lets a
// fresh-scan recovery find the person's ballot, and the replay guard and
// recovery sessions keep one person to one key. Once the poll has closed (or
// its end time has passed) no change or recovery is possible, and keeping
// identity_hash next to voter_pub_key would only let whoever reads this
// database match a person to the ballot whose public voter_pub_key_hash
// derives from that key. So they are deleted.
//
// A poll the relay doesn't know (404) is left alone: polls are created on
// their first vote, and a retired chain's polls are cleared by
// retire-polls.cjs.

const POLL_TABLES = ["consumed_sessions", "vote_recovery_sessions", "recovered_vote_devices", "authorized_vote_devices"];

function pollClosed(poll, nowMs) {
  if (!poll || typeof poll !== "object") return false;
  if (poll.status === "closed") return true;
  return Number.isFinite(poll.end_time) && poll.end_time > 0 && poll.end_time * 1000 <= nowMs;
}

async function sweepClosedPolls({ db, relayBaseURL, fetchImpl = fetch, now = () => Date.now() }) {
  if (!relayBaseURL) return { checked: 0, cleared: [] };
  const present = new Set(db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map(r => r.name));
  const tables = POLL_TABLES.filter(t => present.has(t));
  const polls = new Set();
  for (const t of tables) for (const r of db.prepare(`SELECT DISTINCT poll_id FROM ${t}`).all()) polls.add(r.poll_id);
  const cleared = [];
  for (const poll of polls) {
    let record;
    try {
      const response = await fetchImpl(`${relayBaseURL.replace(/\/$/, "")}/polls/${encodeURIComponent(poll)}`, { signal: AbortSignal.timeout(10000) });
      if (!response.ok) continue;
      record = await response.json();
    } catch {
      continue;
    }
    if (!pollClosed(record, now())) continue;
    db.transaction(() => { for (const t of tables) db.prepare(`DELETE FROM ${t} WHERE poll_id = ?`).run(poll); })();
    cleared.push(poll);
  }
  return { checked: polls.size, cleared };
}

function startPollRetention({ db, relayBaseURL, intervalMs = 10 * 60 * 1000, log = console.log }) {
  const run = () => sweepClosedPolls({ db, relayBaseURL })
    .then(({ cleared }) => { if (cleared.length) log(`poll retention: forgot device records for ${cleared.length} closed poll(s)`); })
    .catch(err => log("poll retention error:", err.message));
  run();
  return setInterval(run, intervalMs).unref();
}

module.exports = { POLL_TABLES, pollClosed, sweepClosedPolls, startPollRetention };
