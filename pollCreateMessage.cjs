"use strict";
// What a poll's operator signs to create it (core protocol/pollrules
// OperatorMessage): poll_id[:display_name]:question:options:method:start:end,
// then ":sealed" for a sealed poll and ":zk" for a zk poll, so a relay can't
// open either one as an ordinary poll. Unsealed, non-zk messages are unchanged.
function pollCreateMessage({ poll_id, display_name, question, options, voting_method, start_time, end_time, sealed, zk }) {
  let msg = `${poll_id}:`;
  if (display_name) msg += `${display_name}:`;
  msg += `${question}:${options.join(",")}:${voting_method || "plurality"}:${start_time}:${end_time}`;
  if (sealed === true) msg += ":sealed";
  if (zk === true) msg += ":zk";
  return msg;
}
module.exports = { pollCreateMessage };
