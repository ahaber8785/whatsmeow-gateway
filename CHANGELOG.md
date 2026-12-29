# Changelog

## Unreleased — v0.1.0 scaffold

- Resolve no longer panics when a session's device was never saved
  (unpaired, or logged out and restarted). `GET /sessions/{id}/resolve/{jid}`
  with a phone-number JID returns 503 JSON when the LID store is not
  ready. The same nil LID and AppState store reads are guarded on
  app-state canonicalization, sent-message recording, LID recording,
  and `GET /sessions/{id}/appstate_health`.
- Reply linkage: `classifyMessage` now extracts the quoted message's
  ID and sender from the proto's `ContextInfo`, stored as additive
  `reply_to_id` / `reply_to_sender` columns and serialized as
  `reply_to` / `reply_to_sender` — fetched rows can name the message
  they answered. Rows stored earlier stay empty until a history
  re-request or resend re-flows their proto.
- Read-model flood guard: content-less rows from the Meta AI bot chat
  (`…@bot` — no type, no body, no media) are dropped at the store
  choke point in both store implementations; bot rows with content
  and all other chats are unaffected.
- Scoped API tokens replace the single global key: tokens are
  `wmgw_<id>_<secret>` with only the SHA-256 hash of the secret
  stored (`wm_api_tokens`); ordered roles (`read` < `write` <
  `admin`) enforced per route at registration — reads are GET-only,
  sends and archive/pin need `write`, chat delete, session lifecycle,
  pairing and token administration need `admin`; per-token session
  scoping filters session lists and the global event feed. Token
  administration via `/admin/tokens` (admin only) or the box-side
  `whatsmeow-gateway token issue|list|revoke` CLI. The legacy
  `GATEWAY_API_KEY` remains an implicit admin token until
  `GATEWAY_DISABLE_GLOBAL_KEY=1` retires it.

- Hardening release (external red-team review): auth fails closed
  (no API key = no start; constant-time compare); media
  `DownloadableMessage` fields are never serialized (`json:"-"`) —
  they stay in the DB only; verified app-state ops hardened
  (canonical PN→`@lid` resolution, incremental phases reject
  full-sync replays, monotonic tap sequence, no collection-global
  corroboration); pairing single-flight held for the code's whole
  lifetime; per-session rate gates + caps on resend/backfill/history
  and check-numbers; LID-mapping validation and conflict rejection;
  bare national numbers rejected by JID parsing; HTTP server
  timeouts, query-limit clamps, LIKE-wildcard escaping, bounded
  webhook pool with optional HMAC signing (`WEBHOOK_SECRET`); media
  endpoint serves attachments with `nosniff` + CSP sandbox, size
  caps and a download semaphore; split least-privilege Postgres
  roles for the device store vs the read model; container hardening
  in the compose example; unit tests for the above.
- Per-session events feed filters by session in the store query, before
  the limit, so a quiet session is never starved by a busier one.
- Multi-session whatsmeow gateway: one client per number, config-driven
  sessions, upstream sqlstore only for device/app-state/Signal keys.
- REST API: connection state, list chats (incl. `@lid`), fetch/search
  messages, events, send text/media.
- App-state operations wired from the library: delete chat, archive /
  unarchive, pin / unpin — each verified against the target chat's
  resulting account state (mutation echo / chat-settings read-back /
  full-sync snapshot scan; see `VERIFICATION.md`), never on send
  acceptance or collection-version movement alone.
- Inbound app-state reconciliation: delete/clear/archive/pin patches
  from any device update the local read model, so phone-side changes
  leave no ghost chats.
- `GET /sessions/{id}/chats/{jid}` (local cache vs account state,
  labeled, never merged) and `GET /sessions/{id}/resolve/{jid}`
  (canonical PN→`@lid` chat JID for addressing app-state ops).
- Sent texts are recorded in the read model (whatsmeow emits no
  message event for a client's own sends); the send response returns
  `stored_chat_id`.
- Startup device lookup matches stored devices by JID user part, so a
  paired session is found again after a restart.
- Media persistence and download: `DownloadableMessage` fields are
  captured at ingest (live, history-sync, resend, and gateway-sent
  media) and `GET .../messages/{mid}/media` returns the decrypted raw
  bytes, with a machine-readable error taxonomy
  (`message_not_found` / `not_media` / `media_fields_missing` /
  `download_failed`). Expired server copies trigger an automatic
  media-retry receipt and one retry after the phone re-uploads
  (`X-Media-Retry: reuploaded`).
- Old-media recovery for rows stored before media persistence:
  placeholder resend (`resend-request`), batched fan-out
  (`media-backfill`), and coverage reporting (`media-stats`), plus
  on-demand history re-requests. Recovery is phone-dependent and
  best-effort; see the README's "Old media" limits.
- `check-numbers` (is-on-WhatsApp lookup with canonical `@lid` JID and
  `phone_jid`), `messages/{mid}/status` (delivery tiers from receipts
  ingested while connected; no historical replay), and paged,
  searchable `contacts` from whatsmeow's contact store.
- History-sync payloads are expanded into read-model rows (idempotent
  upserts), so chat history predating pairing is readable; sent media
  is recorded in the read model like sent text.
- Pairing-code endpoint, single-flight.
- Dockerfile and standalone docker-compose example with its own Postgres.
- Acceptance gates and pairing runbook in `RUNBOOK.md`.

Not yet production-proven: see the gates in `RUNBOOK.md`.
