// Per-poll records that pair a person with a device key are kept for as
// long as the poll exists, and erased together with it when the poll is
// deleted (the chain then answers status "deleted").
//
// Closing a poll only pauses voting: its authority may reopen it, and the
// delete-only eligibility authority must still be able to remove an
// ineligible participant and their ballot after a close. That needs these
// records (and the RA's linkage), so a close or a passed end time erases
// nothing. The voter's own audit (finding their ballot without the key) uses
// them too. Before 2026-12-23 these records were erased at close; that was
// wrong (user decision 2026-12-23).
//
// A poll the ledger doesn't know (404) is left alone: polls are created on
// their first vote, and a retired chain's polls are cleared by
// retire-polls.cjs. Tenant polls ("<tenant>/voting/<poll>") are looked up on
// their own ledger (`lookupTenantPoll`), bare ids on Thumbprint's relay.

const POLL_TABLES = ["consumed_sessions", "vote_recovery_sessions", "recovered_vote_devices", "authorized_vote_devices"];

function pollDeleted(poll) {
  return !!poll && typeof poll === "object" && poll.status === "deleted";
}

async function relayPoll(relayBaseURL, fetchImpl, poll) {
  if (!relayBaseURL) return null;
  const response = await fetchImpl(`${relayBaseURL.replace(/\/$/, "")}/polls/${encodeURIComponent(poll)}`, { signal: AbortSignal.timeout(10000) });
  return response.ok ? response.json() : null;
}

// lookupPoll(poll): the poll's record ({status, end_time}), or null when
// unknown. Default: Thumbprint's relay for bare poll ids; a tenant scope with
// no ledger lookup is unknown (left alone).
async function sweepDeletedPolls({ db, relayBaseURL, fetchImpl = fetch, lookupTenantPoll = null }) {
  if (!relayBaseURL && !lookupTenantPoll) return { checked: 0, cleared: [] };
  const present = new Set(db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map(r => r.name));
  const tables = POLL_TABLES.filter(t => present.has(t));
  const polls = new Set();
  for (const t of tables) for (const r of db.prepare(`SELECT DISTINCT poll_id FROM ${t}`).all()) polls.add(r.poll_id);
  const cleared = [];
  for (const poll of polls) {
    let record;
    try {
      record = poll.includes("/")
        ? (lookupTenantPoll ? await lookupTenantPoll(poll) : null)
        : await relayPoll(relayBaseURL, fetchImpl, poll);
    } catch {
      continue;
    }
    if (!record) continue;
    if (!pollDeleted(record)) continue;
    db.transaction(() => { for (const t of tables) db.prepare(`DELETE FROM ${t} WHERE poll_id = ?`).run(poll); })();
    cleared.push(poll);
  }
  return { checked: polls.size, cleared };
}

function startPollRetention({ db, relayBaseURL, lookupTenantPoll = null, intervalMs = 10 * 60 * 1000, log = console.log }) {
  const run = () => sweepDeletedPolls({ db, relayBaseURL, lookupTenantPoll })
    .then(({ cleared }) => { if (cleared.length) log(`poll retention: erased device records for ${cleared.length} deleted poll(s)`); })
    .catch(err => log("poll retention error:", err.message));
  run();
  return setInterval(run, intervalMs).unref();
}

module.exports = { POLL_TABLES, pollDeleted, sweepDeletedPolls, startPollRetention };
