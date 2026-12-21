# RUNBOOK — whatsmeow-gateway

## Pairing (PERISHABLE — read before minting anything)

- Pairing codes live ~2 minutes and are bound to the socket that minted
  them. **A minted code is the first line of the first message after
  minting, with nothing bundled behind it** — no status poll, no
  verification step in the same run.
- Mint **only** when the operator is standing by, phone in hand, on
  WhatsApp → Linked devices → Link with phone number.
- One mint per attempt: `POST /sessions/{id}/pair-code`. The endpoint is
  single-flight: the lock is held for the minted code's whole lifetime
  (~2 minutes, released early only on pair success or logout), and a
  second mint inside that window is refused rather than rotating and
  killing the code being typed.
  Never re-poll a connect/pair endpoint to "check" — that kills the code.
- Pair **in this gateway, in place**. Never pair in a probe client and
  transplant credentials: the transplant skips the one-time app-state
  bootstrap and freezes the collections.
- Each number has 4 linked-device slots. During acceptance testing this
  gateway can pair as an **additional** companion alongside another
  gateway — coordinate first; do not log the other gateway out.
- After pair-success the socket restarts (515) and the handset shares
  app-state keys. Leave the session alone until `appstate_health` shows
  all five collections at version > 0 before any app-state test.

## Acceptance gates — ALL must pass before production cutover

Keep your previous gateway live as fallback until every gate passes for
a number.

1. **Pairing stable across restarts.** Pair, restart the container twice,
   session returns to `open` both times with no re-pair and no
   `device_removed` / stream 401 in the following 15 minutes.
2. **Full app-state sync verified live.** `GET /sessions/{id}/appstate_health`
   shows all five collections (`critical_block`, `critical_unblock_low`,
   `regular_high`, `regular_low`, `regular`) present and **advancing**
   between two reads an hour apart (or after a phone-side archive).
3. **Archive test on a sacrificial chat.** Archive via API → response
   `verified: true` with a `verify_method` (see `VERIFICATION.md`) →
   chat shows archived on the phone → unarchive via API → verified
   again. Resolve the chat's canonical JID first
   (`GET /sessions/{id}/resolve/{jid}`) and address ops to it.
4. **DELETE test verified — including an `@lid` 1:1 chat** (the historically
   broken case). Delete a sacrificial `@s.whatsapp.net` chat and a
   sacrificial `@lid` chat: each returns `verified: true` with a
   `verify_method`, the chat is gone on the phone, and it does not
   reappear in `list_chats` after a restart/resync. A `sent: true,
   verified: false` result is a FAIL, not a pass.
5. **Read/send parity with your existing gateway.** Same window checked
   both ways: chat list matches (incl. `@lid` chats), message history
   matches, text + image + document + voice send and receive both
   directions, group message round-trip.
   Also exercise the newer surface on the test number: media download
   for an inbound image and voice note (bytes returned, mime correct),
   `check-numbers` on a known number, `messages/{mid}/status` advancing
   sent → delivered → read, and `contacts` returning named rows.

## Day-2 ops

- Health: `GET /healthz`, per-session `connection_state`. "Connected" is
  not app-state health — watch `appstate_health` and log lines
  `LTHash verification failed`, `Invalid patch mac`,
  `failed to sync state from version`.
- One socket per number, ever. Never run a second instance of this gateway
  (or any probe) against the same device row.
- Backups: back up `wm_device` and `wm_messages` with the rest of your
  deployment. Test-restore `wm_device` before cutover; a restore that
  re-serializes rows through anything but `pg_restore` is not a restore.
- Upgrades: pin whatsmeow in go.mod; upgrade deliberately, re-run gates
  1–4 on a secondary / test number first.
- Logout is per-session only (`POST /sessions/{id}/logout`). Shutdown of
  the service disconnects; it never logs out.
- Old media: rows stored before media persistence answer
  `409 media_fields_missing`. Recover with `media-backfill` (batched
  placeholder resends) and watch `media-stats`; answers are
  phone-dependent and asynchronous, so re-run until `requested` is 0
  or the field-less count stops moving. A row whose phone never
  answers, or whose server copy expired with no re-upload, stays
  unrecoverable — report it as such, not as pending forever.
- API key rotation is an environment change: set a new `GATEWAY_API_KEY`,
  restart, and update your consumer layer. Never commit the key.
