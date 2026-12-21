# whatsmeow-gateway

A custom multi-number WhatsApp gateway built directly on
[whatsmeow](https://pkg.go.dev/go.mau.fi/whatsmeow) — the Go library that
powers projects such as mautrix-whatsapp.

> **Disclaimer:** This is an unofficial project. It is not affiliated with,
> endorsed by, or sponsored by WhatsApp or Meta. WhatsApp is a trademark of
> its owner. Use at your own risk: unofficial linked-device clients can be
> logged out or restricted by WhatsApp at any time, and you are responsible
> for complying with WhatsApp's terms for your own accounts.

## What it is, in plain language

Think of it in layers:

1. **WhatsApp** — your phone and your numbers.
2. **The engine (whatsmeow)** — an existing, maintained library that knows
   how to talk to WhatsApp as a linked device. This project does not
   reinvent it.
3. **This gateway** — a small server built around that engine. It holds
   several numbers at once, stays logged in, stores chats and messages,
   and exposes a simple REST API: list chats, read messages, send text and
   media — and delete, archive, and pin chats.
4. **Your consumer layer** — whatever sits on top (an AI agent, an
   automation, your own app). Policy — who may send or delete, approvals,
   allowlists — belongs there, not in this gateway.

The reason this gateway exists: whatsmeow's `appstate` package already has
working builders for delete / archive / pin chat, but maintained servers
built on it do not expose them (for example, WAHA's whatsmeow engine
exposes no delete or archive, Evolution Go has no delete endpoint, and
mautrix-whatsapp has no outbound app-state operations). This project wires
the library's full surface up itself.

It is light: no headless Chromium per number.

## Architecture

```
Consumer API / agent  (your policy layer)
        |  REST (this API, bearer auth, localhost by default)
whatsmeow-gateway  (one Go process)
  |- Session "primary"    -> *whatsmeow.Client
  |- Session "secondary"  -> *whatsmeow.Client
  |- Session <third>      -> config entry only, no code change
  |- sqlstore (upstream, unmodified) -> Postgres db wm_device
  '- MsgStore (this project's tables) -> Postgres db wm_messages
                                          (or in-memory for dev)
```

- **One client per number, sessions independent.** Each session resolves
  its own stored device by the JID user part (the bare number — a paired
  device row is keyed by its full AD-JID with device slot, so exact-JID
  lookup misses it after a restart); one number's logout never touches
  another.
- **Pairing in place.** Each number pairs inside this process by pairing
  code (the operator uses an Android phone, no second screen). Credentials
  are never transplanted from another client — transplanting skips the
  one-time app-state bootstrap and freezes the app-state collections.
- **Backups:** back up both Postgres databases. Losing `wm_device` means
  re-pairing every number.

## Store choice

whatsmeow's upstream `store/sqlstore` is the **only** code that touches
device identity, Signal sessions, and app-state sync keys/versions. No
custom adapter, no re-serialization, no JSON round-trip of key material —
re-serializing key bytes is a known way to corrupt app-state sync (for
example, Evolution API PR #2595, where adapters rebuilt key data from
base64 text instead of the raw key bytes). This project's own Postgres
tables (`wm_messages`, `wm_events`, `wm_lid_map`, `wm_chat_flags`,
`wm_message_status`) hold the read model for chats/messages. Media
messages additionally store their `DownloadableMessage` fields in
`wm_messages` — the download path needs them — but those fields are
NEVER serialized: they carry `json:"-"`, so they appear in no API
response, no event payload, and no webhook post. Media bytes are
served only by the media endpoint. SQLite
(`DEVICE_DIALECT=sqlite3`) exists for local development only.

## API

| Operation | Gateway route |
|---|---|
| List sessions | `GET /sessions` |
| Connection state | `GET /sessions/{id}/connection_state` |
| List chats (incl. `@lid`) | `GET /sessions/{id}/chats` |
| Get one chat (local cache vs account state) | `GET /sessions/{id}/chats/{jid}` |
| Resolve canonical chat JID (PN → `@lid`) | `GET /sessions/{id}/resolve/{jid}` |
| Fetch messages | `GET /sessions/{id}/chats/{jid}/messages?limit=` |
| Download media | `GET /sessions/{id}/chats/{jid}/messages/{mid}/media` (raw bytes, stored mime; errors: `message_not_found` 404, `not_media` 422, `media_fields_missing` 409, `download_failed` 502) |
| History re-request | `POST /sessions/{id}/chats/{jid}/history-request` `{"message_id","from_me","timestamp_unix","count"}` (async; poll messages after) |
| Search messages | `GET /sessions/{id}/search?q=` |
| Events since | `GET /events_since?since=RFC3339` (+ per-session variant, + optional webhook push) |
| Send text | `POST /sessions/{id}/send/text` |
| Send media | `POST /sessions/{id}/send/media` (JSON base64: image/video/audio/document) |
| Delete chat | `DELETE /sessions/{id}/chats/{jid}` |
| Archive / unarchive | `POST /sessions/{id}/chats/{jid}/archive` `{"archive":bool}` |
| Pin / unpin | `POST /sessions/{id}/chats/{jid}/pin` `{"pin":bool}` |
| App-state health | `GET /sessions/{id}/appstate_health` |
| LID mappings | `GET /sessions/{id}/lids` |
| Check numbers on WhatsApp | `POST /sessions/{id}/check-numbers` `{"numbers":[digits]}` (or `GET ?numbers=a,b`) → per number `{number, exists, jid, phone_jid?, verified_name?}` |
| Message delivery status | `GET /sessions/{id}/messages/{mid}/status` → `{status, status_bridge, sent_at, delivered_at, read_at, played_at}` (see limit below) |
| Contacts | `GET /sessions/{id}/contacts?name_filter=&page=&page_size=` → `{count (store total), filtered, returned, contacts:[{jid, lid, name, ...}]}` |
| Old-media recovery | `POST /sessions/{id}/chats/{jid}/messages/{mid}/resend-request`, `POST /sessions/{id}/media-backfill`, `GET /sessions/{id}/media-stats` (see "Old media") |
| Connect / disconnect / logout | `POST /sessions/{id}/connect`, `POST /sessions/{id}/disconnect`, `POST /sessions/{id}/logout` |
| Pairing | `POST /sessions/{id}/pair-code` (single-flight, see RUNBOOK) |

App-state responses distinguish `sent` from `verified`, and carry a
`verify_method` (`mutation_echo`, `chat_settings`, or `snapshot`):
`verified=true` requires evidence about the target chat's resulting
state in the account's app state, decoded from the LTHash-validated
patch stream — not merely a nil send error or the collection version
advancing. A bare HTTP 200 is never reported as a completed
delete/archive/pin. See `VERIFICATION.md` for the design and its
limits. Address app-state ops to the canonical JID from
`GET /sessions/{id}/resolve/{jid}` (on LID-migrated accounts the
phone-number form is a different, empty chat).

**Message-status limit:** statuses exist only for receipts this gateway
observed while connected (receipts are ingested into
`wm_message_status`, seeded at `sent` on send). WhatsApp does not replay
historical receipts on reconnect, so a message read during a gateway
outage keeps the last tier seen before it. Tiers: `sent` (SERVER_ACK) <
`delivered` (DELIVERY_ACK) < `read` (READ) < `played` (PLAYED);
first-wins timestamps, never downgraded by out-of-order receipts. The
`status_bridge` field carries the ack vocabulary for consumers that use
those words.

Authentication: scoped tokens. A token is `wmgw_<id>_<secret>`; only
the SHA-256 hash of the secret is stored (`wm_api_tokens`). Roles are
ordered and enforced per route: `read` (GET routes), `write` (read +
sends, archive/pin, history/resend/backfill), `admin` (write + chat
delete, connect/disconnect/logout, pairing, token administration via
`POST/GET /admin/tokens` and `DELETE /admin/tokens/{id}`). Each token
is scoped to a list of session ids (`*` = all); session listings and
the global event feed are filtered to the token's scope. Tokens can
expire and are revocable with immediate effect. Box-side, with no HTTP
credential: `whatsmeow-gateway token issue|list|revoke`.

The legacy single key still works while enabled: set
`GATEWAY_API_KEY` in the environment (never read from a config file,
never committed). The gateway fails closed: with no key and no
retirement flag it refuses to start. Once every client runs on a
scoped token, set `GATEWAY_DISABLE_GLOBAL_KEY=1` to retire the global
key — it is then refused (401) and scoped tokens are the only way in.
The only auth bypass is the explicit dev flag
`GATEWAY_ALLOW_NO_AUTH=1` (loopback development only; loudly logged
at startup). All credential comparisons are constant-time.

## Media download and old media

Media messages are stored with the `DownloadableMessage` fields
(URL/direct path, media key, file hashes, length) captured at ingest —
live, history-sync, resend, and gateway-sent media alike — so the media
endpoint can fetch and decrypt the blob from WhatsApp's media servers
and return the raw bytes (images, video, audio/voice notes, documents,
stickers).

Rows stored before that persistence existed carry no download fields
and answer `409 media_fields_missing`. They are recoverable two ways:

1. **History re-request** — the phone's on-demand history payloads carry
   the full media fields; when a served slice actually contains the
   message, its row gains the fields. (Anchor and count decide the
   slice: a request can silently miss the target.)
2. **Placeholder resend** — `resend-request` asks the phone to re-send
   the original message; the re-sent message lands as a normal event
   and its fields merge into the stored row, after which the media
   endpoint downloads it. `media-backfill` fans this out over
   field-less rows (batched, newest first, optional `chat_id`/`limit`/
   `offset`); `media-stats` reports how many media rows have fields vs
   how many are still field-less. Responses are asynchronous — poll
   `media-stats` and call again until `requested` comes back 0.

If a download then fails because WhatsApp's server copy expired
(404/410), the endpoint automatically sends a media-retry receipt and,
on the phone's re-upload notification, retries once with the fresh
path (`X-Media-Retry: reuploaded` response header; a failed rescue
reports the retry outcome in the 502 body's `media_retry` object).

Honest limits: resend and re-upload are **phone-dependent and
best-effort** — the primary phone answers for some chats/messages and
silently ignores others, and a phone that never answers leaves the row
at `media_fields_missing`. Media also expires on WhatsApp's servers;
once the server copy is gone and the phone cannot or will not
re-upload, the bytes are unrecoverable through this gateway. Neither
path is a guarantee, and `media-stats` is the measure of what actually
recovered.

## Run (dev)

```sh
DEVICE_DIALECT=sqlite3 DEVICE_DB_URL='file:/tmp/wm.db?_foreign_keys=on' \
GATEWAY_LISTEN=:8091 go run .
curl localhost:8091/healthz
```

Copy `config.example.json` to `config.json` (git-ignored), replace the
clearly fake example numbers with your own, and point `GATEWAY_CONFIG` at
it for a real deployment. See `docker-compose.example.yml` for a
standalone Postgres-backed stack, and `RUNBOOK.md` for pairing and the
acceptance gates to pass before trusting a deployment.

## Status

Work in progress. Do not carry production traffic on a deployment until
every acceptance gate in `RUNBOOK.md` passes for that number.

## License

MIT — see `LICENSE`.
