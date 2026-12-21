# VERIFICATION — proving a delete/archive/pin actually landed

## The problem: a cached chat list can neither confirm nor deny

Gateways built on a browser engine serve chat reads from the web
client's **local store, cached in the browser profile** — not from
account state — and typically expose no app-state surface at all. A
delete can succeed on the account (the chat is gone on the phone)
while the gateway's own chat list keeps showing it until the whole
store resyncs, and a per-chat read may not exist to fall back on. A
bare HTTP 200 from such a gateway is acceptance, not proof, and no
read it offers can upgrade it. The only trustworthy check is the
handset itself.

This gateway is built to not repeat that. Two rules follow:

1. **Verification reads account state, not our cache.** A nil error
   from sending an app-state patch is not proof, and neither is the
   collection version advancing — the version is collection-global, so
   *any* mutation (archiving a different chat on the phone) advances
   it. `verified=true` requires evidence about **the target chat's
   resulting state** in the account's app state.
2. **The local read model reconciles from inbound patches.** A chat
   deleted or archived on the phone (or by another linked device)
   must disappear/update here too, or the list grows ghost chats —
   the same symptom as a stale browser store, self-inflicted.

## How verification works

`sendAndVerify` (`appstate_ops.go`) reports `verified=true` only on
evidence decoded by whatsmeow's appstate processor, which decrypts
each patch and validates its LTHash chain against the stored
collection state before applying it — a mutation that is not really
in the account state cannot produce this evidence:

- **`mutation_echo`** — after `SendAppState` (which internally
  resyncs the collection and dispatches the decoded mutations as
  events), the patch stream produced *this op's mutation for this
  chat*: a delete-chat event for the JID, or an archive/pin event
  carrying the target flag value. Observed via the session's
  app-state tap (`appStateTap` in `session.go`), snapshotted before
  the send so only post-send observations count.
- **`chat_settings`** (archive/pin) — the processor-maintained
  `whatsmeow_chat_settings` row (`Store.ChatSettings.GetChatSettings`)
  reads back as the target state. `found` distinguishes an explicit
  false from never-touched.
- **`snapshot`** — if neither lands, verification escalates: one
  explicit incremental `FetchAppState`, then a **full-sync snapshot
  scan** (`FetchAppState(name, fullSync=true)`; the client is built
  with `EmitAppStateEventsOnFullSync=true`, without which whatsmeow
  silently swallows full-sync events). If the mutation is part of the
  account's current collection state, it surfaces here.

Version before/after are still returned — as auxiliary evidence only,
never the criterion. `verified=false` means *sent, state unconfirmed —
check the phone*, never success. Op results carry `verify_method`
and, for archive/pin, `state_after` (the chat-settings read-back).

## Read-model reconciliation

`handleEvent` (`session.go`) consumes the typed app-state events from
**any** source — phone, another linked device, our own echo, full
syncs:

- Delete-chat / clear-chat events → purge the chat's local rows
  (`RemoveChat`). No ghost chats.
- Archive / pin events → update the local flags overlay from the
  decoded action, not from our own bookkeeping.

Because app-state sync is state-based, patches made while the gateway
was offline arrive on the next connect's incremental sync and
reconcile then; a full sync reconciles everything.

## API surface

- `GET /sessions/{id}/chats/{jid}` returns both views, labeled and
  **never merged**: `local` (message-row cache, `local_source:
  "message_rows"`) and `account_state` (chat-settings read-back,
  `source: "app_state"`, with `account_state_error` when the store is
  unavailable, e.g. while unpaired). A checker never has to trust the
  list alone.
- `GET /sessions/{id}/resolve/{jid}` returns the canonical chat JID
  for a contact — the `@lid` form when the account knows one, else
  `@s.whatsapp.net`. On LID-migrated accounts the account's app state
  keys 1:1 chats by LID, so app-state ops must be addressed to the
  canonical form; the phone-number form is a different (empty) chat
  there.
- Op results (`DELETE` / archive / pin) carry `verified`,
  `verify_method`, and `state_after` as above.
- `GET /sessions/{id}/appstate_health` reports the five collection
  versions — the bootstrap/advancement signal.
- `POST /sessions/{id}/send/text` records the sent message in the
  read model itself (whatsmeow does not dispatch a message event for
  a client's own sends) and returns `stored_chat_id`, the canonical
  JID the row was keyed by.

## Hardened evidence rules (red-team hardening)

- **Ops are canonicalized first.** The HTTP layer resolves a
  phone-number JID to the account's canonical `@lid` form before any
  app-state op acts or verifies — on LID-migrated accounts the PN form
  is a different, empty chat, and verifying against it proves nothing
  about the real one.
- **Incremental phases reject full-sync observations.** A full sync
  replays HISTORICAL mutations; the incremental phases accept only
  incremental observations recorded after the send (sequence +
  timestamp checked). The snapshot phase takes a fresh mark at its
  own start and accepts full-sync observations only from its own
  scan window.
- **The tap mark is a monotonic sequence number**, never a slice
  index: trimming the observation buffer cannot alias a mark onto
  pre-send observations.
- **No collection-global corroboration.** The false direction
  (unarchive/unpin) verifies via the mutation echo, or via the chat's
  own settings read-back (which proves the resulting STATE; the echo
  is what proves the OP) — never via collection version movement.

## Honest limits

- Deletion has no persistent settings row: the delete-chat mutation
  in `regular_high` *is* the state. Per-chat account-state reads can
  show archive/pin/mute, not "deleted"; delete verification lives in
  the op result (echo/snapshot), and the handset check in the
  RUNBOOK acceptance gates remains the standard at gate time —
  `verified=true` is strong machine evidence, not a substitute for
  the phone there.
- Verification adds latency: worst case ~12s echo window + fetch +
  snapshot scan (tens of seconds) before an op answers
  `verified=false`. That is the price of an answer tied to the truth.
- Media download and message status have their own, narrower proof
  standards. A media download returning bytes means whatsmeow fetched
  and decrypted the blob (hash-checked against the stored file hashes);
  a `409 media_fields_missing` or a failed media-retry is reported as
  exactly that, never as success, and old-media recovery is only
  proven by `media-stats` moving and the bytes downloading. Message
  status reflects only receipts observed while connected — it is a
  last-observed tier, not account state, and is labeled as such in the
  response.
- `list_chats` remains a cache (the consumer's working view); what
  changed is that it reconciles from account state and is never the
  verification source.
