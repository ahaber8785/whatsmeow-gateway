package main

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	_ "github.com/lib/pq"
)

// StoredMessage is our own read-model row. It is deliberately NOT whatsmeow's
// store: the device/app-state/Signal key material lives only in sqlstore and
// is never copied, re-serialized or round-tripped through this layer
// (Evolution PR #2595 lesson: re-serializing key bytes corrupts app-state).
type StoredMessage struct {
	SessionID string    `json:"session_id"`
	ChatJID   string    `json:"chat_id"` // full JID, incl. @lid and @g.us forms
	SenderJID string    `json:"sender_id"`
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	FromMe    bool      `json:"from_me"`
	Type      string    `json:"type"` // text|image|video|audio|document|sticker|other
	Body      string    `json:"body,omitempty"`
	MediaMIME string    `json:"media_mimetype,omitempty"`
	// Reply linkage: the quoted message's ID and sender, from the
	// proto's ContextInfo (StanzaID / Participant), extracted by
	// classifyMessage at ingest. Without it a fetched row cannot name
	// the message it answered. Additive: rows stored before this field
	// existed simply have both empty; a history re-request or resend
	// re-flow fills them like the media fields.
	ReplyToID     string `json:"reply_to,omitempty"`
	ReplyToSender string `json:"reply_to_sender,omitempty"`
	// DownloadableMessage fields, persisted at ingest.
	// whatsmeow's client.Download needs exactly these to fetch and
	// decrypt a media blob from WhatsApp's servers; if the waE2E proto
	// is discarded at ingest they exist nowhere and NO media download
	// is possible.
	// H-2 (red-team hardening): these fields are KEY MATERIAL and CDN
	// locators. They live in the DB (the download path needs them) but
	// are NEVER serialized: json:"-" keeps them out of message/search
	// responses, wm_events payloads (events embed StoredMessage) and
	// webhook posts. Media bytes are served only by the media endpoint.
	MediaURL           string `json:"-"`
	MediaDirectPath    string `json:"-"`
	MediaKey           []byte `json:"-"`
	MediaFileSHA256    []byte `json:"-"`
	MediaFileEncSHA256 []byte `json:"-"`
	MediaFileLength    uint64 `json:"media_file_length,omitempty"`
}

type StoredChat struct {
	SessionID string    `json:"session_id"`
	ChatJID   string    `json:"chat_id"`
	LastTS    time.Time `json:"last_timestamp"`
	LastBody  string    `json:"last_body,omitempty"`
	Count     int       `json:"message_count"`
	Archived  bool      `json:"archived"` // local bookkeeping only; phone state is authoritative
	Pinned    bool      `json:"pinned"`
}

type StoredEvent struct {
	SessionID string    `json:"session_id"`
	Kind      string    `json:"kind"` // message|history_sync|appstate|connection|receipt
	ChatJID   string    `json:"chat_id,omitempty"`
	Payload   string    `json:"payload"`
	Timestamp time.Time `json:"timestamp"`
}

// StoredMessageStatus is the delivery-state record for ONE outgoing
// message, built from events.Receipt observed while this gateway is
// connected. The tier
// timestamps are the source of truth; Status is derived from them
// (played > read > delivered > sent), so a late or out-of-order receipt
// can never downgrade a message. A tier timestamp is set the FIRST time
// a receipt of that tier (or higher) is seen.
//
// LIMIT: receipts are only ingested
// while the gateway is connected. A message read while the gateway was
// down keeps the last tier observed before the outage — WhatsApp does
// not replay historical receipts on reconnect.
type StoredMessageStatus struct {
	SessionID       string     `json:"session_id"`
	MessageID       string     `json:"message_id"`
	ChatJID         string     `json:"chat_id"`
	SentAt          *time.Time `json:"sent_at,omitempty"`
	DeliveredAt     *time.Time `json:"delivered_at,omitempty"`
	ReadAt          *time.Time `json:"read_at,omitempty"`
	PlayedAt        *time.Time `json:"played_at,omitempty"`
	UpdatedAt       time.Time  `json:"updated_at"`
	LastReceiptType string     `json:"last_receipt_type,omitempty"`
}

// Status is the gateway vocabulary: sent|delivered|read|played.
func (st *StoredMessageStatus) Status() string {
	switch {
	case st == nil:
		return ""
	case st.PlayedAt != nil:
		return "played"
	case st.ReadAt != nil:
		return "read"
	case st.DeliveredAt != nil:
		return "delivered"
	case st.SentAt != nil:
		return "sent"
	}
	return ""
}

// StatusBridge maps Status onto the ack vocabulary
// (PENDING / SERVER_ACK / DELIVERY_ACK / READ / PLAYED), returned as
// the status_bridge field for consumers that use those words.
func (st *StoredMessageStatus) StatusBridge() string {
	switch st.Status() {
	case "sent":
		return "SERVER_ACK"
	case "delivered":
		return "DELIVERY_ACK"
	case "read":
		return "READ"
	case "played":
		return "PLAYED"
	}
	return "PENDING"
}

// MsgStore is the read/event surface the API handlers consume.
type MsgStore interface {
	PutMessage(ctx context.Context, m StoredMessage) error
	PutMessages(ctx context.Context, msgs []StoredMessage) error
	PutEvent(ctx context.Context, e StoredEvent) error
	PutLIDMapping(ctx context.Context, sessionID, lid, pn string) error
	LIDMappings(ctx context.Context, sessionID string) (map[string]string, error)
	ListChats(ctx context.Context, sessionID string) ([]StoredChat, error)
	FetchMessages(ctx context.Context, sessionID, chatJID string, limit int) ([]StoredMessage, error)
	GetMessage(ctx context.Context, sessionID, chatJID, id string) (*StoredMessage, error)
	MessageByID(ctx context.Context, sessionID, id string) (*StoredMessage, error)
	PutMessageStatus(ctx context.Context, st StoredMessageStatus) error
	MessageStatus(ctx context.Context, sessionID, messageID string) (*StoredMessageStatus, error)
	FieldlessMedia(ctx context.Context, sessionID, chatJID string, limit, offset int) ([]StoredMessage, error)
	MediaStats(ctx context.Context, sessionID string) (withFields, withoutFields int, err error)
	LastMessage(ctx context.Context, sessionID, chatJID string) (*StoredMessage, error)
	Search(ctx context.Context, sessionID, q string, limit int) ([]StoredMessage, error)
	EventsSince(ctx context.Context, since time.Time, limit int) ([]StoredEvent, error)
	EventsSinceSession(ctx context.Context, sessionID string, since time.Time, limit int) ([]StoredEvent, error)
	SetChatFlags(ctx context.Context, sessionID, chatJID string, archived, pinned *bool) error
	RemoveChat(ctx context.Context, sessionID, chatJID string) error
	Close() error
}

// skipReadModelRow guards the read model against the Meta AI bot
// chat's content-less event stream: the …@bot chat emits a continuous
// stream of unclassifiable protos with no body and no media, which the
// ingest paths would otherwise store as type "other" rows — thousands
// of empty rows that carry nothing a reader can use and bury the
// chat's real rows. The guard drops exactly that shape at the store
// choke point (both implementations, live + history paths): a
// @bot-chat row with no type, no body and no media fields. Bot rows
// WITH content (text replies, media) still store, and no other chat
// is affected.
func skipReadModelRow(m StoredMessage) bool {
	if m.Type != "other" || m.Body != "" || m.MediaURL != "" || len(m.MediaKey) > 0 {
		return false
	}
	return strings.HasSuffix(m.ChatJID, "@bot")
}

// ---------- in-memory implementation (dev / tests / no MSG_DB_URL) ----------

type memStore struct {
	mu     sync.RWMutex
	msgs   []StoredMessage
	events []StoredEvent
	lids   map[string]map[string]string    // session -> lid -> pn
	flags  map[string]StoredChat           // session|chat -> flags
	status map[string]*StoredMessageStatus // session|messageID -> status
}

func newMemStore() *memStore {
	return &memStore{lids: map[string]map[string]string{}, flags: map[string]StoredChat{},
		status: map[string]*StoredMessageStatus{}}
}

func (s *memStore) PutMessage(_ context.Context, m StoredMessage) error {
	if skipReadModelRow(m) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.msgs {
		if s.msgs[i].SessionID == m.SessionID && s.msgs[i].ChatJID == m.ChatJID && s.msgs[i].ID == m.ID {
			s.msgs[i] = m
			return nil
		}
	}
	s.msgs = append(s.msgs, m)
	return nil
}

func (s *memStore) PutMessages(_ context.Context, msgs []StoredMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range msgs {
		if skipReadModelRow(m) {
			continue
		}
		replaced := false
		for i := range s.msgs {
			if s.msgs[i].SessionID == m.SessionID && s.msgs[i].ChatJID == m.ChatJID && s.msgs[i].ID == m.ID {
				s.msgs[i] = m
				replaced = true
				break
			}
		}
		if !replaced {
			s.msgs = append(s.msgs, m)
		}
	}
	return nil
}

func (s *memStore) PutEvent(_ context.Context, e StoredEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
	return nil
}

func (s *memStore) PutLIDMapping(_ context.Context, sessionID, lid, pn string) error {
	if err := validateLIDMapping(lid, pn); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lids[sessionID] == nil {
		s.lids[sessionID] = map[string]string{}
	}
	if cur, ok := s.lids[sessionID][lid]; ok && cur != pn {
		return fmt.Errorf("lid mapping conflict for %s: stored %s, refusing overwrite with %s", lid, cur, pn)
	}
	if holder, conflict := lidPNConflict(s.lids[sessionID], lid, pn); conflict {
		return fmt.Errorf("lid mapping conflict: pn %s already claimed by %s, refusing to also map %s", pn, holder, lid)
	}
	s.lids[sessionID][lid] = pn
	return nil
}

func (s *memStore) LIDMappings(_ context.Context, sessionID string) (map[string]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]string{}
	for k, v := range s.lids[sessionID] {
		out[k] = v
	}
	return out, nil
}

func (s *memStore) ListChats(_ context.Context, sessionID string) ([]StoredChat, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	byChat := map[string]*StoredChat{}
	for _, m := range s.msgs {
		if m.SessionID != sessionID {
			continue
		}
		c := byChat[m.ChatJID]
		if c == nil {
			c = &StoredChat{SessionID: sessionID, ChatJID: m.ChatJID}
			byChat[m.ChatJID] = c
		}
		c.Count++
		if m.Timestamp.After(c.LastTS) {
			c.LastTS, c.LastBody = m.Timestamp, m.Body
		}
	}
	out := make([]StoredChat, 0, len(byChat))
	for _, c := range byChat {
		if f, ok := s.flags[sessionID+"|"+c.ChatJID]; ok {
			c.Archived, c.Pinned = f.Archived, f.Pinned
		}
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastTS.After(out[j].LastTS) })
	return out, nil
}

func (s *memStore) FetchMessages(_ context.Context, sessionID, chatJID string, limit int) ([]StoredMessage, error) {
	limit = clampLimit(limit, 100)
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []StoredMessage
	for _, m := range s.msgs {
		if m.SessionID == sessionID && m.ChatJID == chatJID {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Timestamp.Before(out[j].Timestamp) })
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}

func (s *memStore) LastMessage(ctx context.Context, sessionID, chatJID string) (*StoredMessage, error) {
	msgs, err := s.FetchMessages(ctx, sessionID, chatJID, 1)
	if err != nil || len(msgs) == 0 {
		return nil, err
	}
	return &msgs[0], nil
}

func (s *memStore) GetMessage(_ context.Context, sessionID, chatJID, id string) (*StoredMessage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, m := range s.msgs {
		if m.SessionID == sessionID && m.ChatJID == chatJID && m.ID == id {
			cp := m
			return &cp, nil
		}
	}
	return nil, nil
}

func (s *memStore) MessageByID(_ context.Context, sessionID, id string) (*StoredMessage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var best *StoredMessage
	for i := range s.msgs {
		m := &s.msgs[i]
		if m.SessionID == sessionID && m.ID == id && (best == nil || m.Timestamp.After(best.Timestamp)) {
			cp := *m
			best = &cp
		}
	}
	return best, nil
}

// mergeStatus applies the first-wins tier merge shared by both store
// implementations: a tier timestamp, once set, is never overwritten or
// cleared by a later update.
func mergeStatus(dst *StoredMessageStatus, src StoredMessageStatus) {
	if dst.SentAt == nil {
		dst.SentAt = src.SentAt
	}
	if dst.DeliveredAt == nil {
		dst.DeliveredAt = src.DeliveredAt
	}
	if dst.ReadAt == nil {
		dst.ReadAt = src.ReadAt
	}
	if dst.PlayedAt == nil {
		dst.PlayedAt = src.PlayedAt
	}
	if src.ChatJID != "" {
		dst.ChatJID = src.ChatJID
	}
	if src.UpdatedAt.After(dst.UpdatedAt) {
		dst.UpdatedAt = src.UpdatedAt
	}
	if src.LastReceiptType != "" {
		dst.LastReceiptType = src.LastReceiptType
	}
}

func (s *memStore) PutMessageStatus(_ context.Context, st StoredMessageStatus) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := st.SessionID + "|" + st.MessageID
	cur, ok := s.status[k]
	if !ok {
		cp := st
		s.status[k] = &cp
		return nil
	}
	mergeStatus(cur, st)
	return nil
}

func (s *memStore) MessageStatus(_ context.Context, sessionID, messageID string) (*StoredMessageStatus, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.status[sessionID+"|"+messageID]
	if !ok {
		return nil, nil
	}
	cp := *st
	return &cp, nil
}

func isMediaType(t string) bool {
	switch t {
	case "image", "video", "audio", "document", "sticker":
		return true
	}
	return false
}

func hasMediaFields(m StoredMessage) bool {
	return len(m.MediaKey) > 0 && m.MediaDirectPath != "" && len(m.MediaFileEncSHA256) > 0
}

// FieldlessMedia returns media rows that carry no DownloadableMessage
// material (stored before media persistence, or their proto never
// yielded fields), newest first. These are the old-media recovery
// population for the placeholder-resend backfill.
func (s *memStore) FieldlessMedia(_ context.Context, sessionID, chatJID string, limit, offset int) ([]StoredMessage, error) {
	if offset < 0 {
		offset = 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []StoredMessage
	for _, m := range s.msgs {
		if m.SessionID == sessionID && isMediaType(m.Type) && !hasMediaFields(m) &&
			(chatJID == "" || m.ChatJID == chatJID) {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Timestamp.After(out[j].Timestamp) })
	if offset > 0 {
		if offset >= len(out) {
			return nil, nil
		}
		out = out[offset:]
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *memStore) MediaStats(_ context.Context, sessionID string) (int, int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var with, without int
	for _, m := range s.msgs {
		if m.SessionID != sessionID || !isMediaType(m.Type) {
			continue
		}
		if hasMediaFields(m) {
			with++
		} else {
			without++
		}
	}
	return with, without, nil
}

func (s *memStore) Search(_ context.Context, sessionID, q string, limit int) ([]StoredMessage, error) {
	limit = clampLimit(limit, 100)
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []StoredMessage
	for _, m := range s.msgs {
		if m.SessionID == sessionID && strings.Contains(strings.ToLower(m.Body), strings.ToLower(q)) {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Timestamp.After(out[j].Timestamp) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *memStore) EventsSince(_ context.Context, since time.Time, limit int) ([]StoredEvent, error) {
	limit = clampLimit(limit, 500)
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []StoredEvent
	for _, e := range s.events {
		if e.Timestamp.After(since) {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Timestamp.Before(out[j].Timestamp) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *memStore) EventsSinceSession(_ context.Context, sessionID string, since time.Time, limit int) ([]StoredEvent, error) {
	limit = clampLimit(limit, 500)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []StoredEvent{}
	for _, e := range s.events {
		if e.SessionID == sessionID && e.Timestamp.After(since) {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Timestamp.Before(out[j].Timestamp) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *memStore) SetChatFlags(_ context.Context, sessionID, chatJID string, archived, pinned *bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := sessionID + "|" + chatJID
	f := s.flags[k]
	f.SessionID, f.ChatJID = sessionID, chatJID
	if archived != nil {
		f.Archived = *archived
	}
	if pinned != nil {
		f.Pinned = *pinned
	}
	s.flags[k] = f
	return nil
}

func (s *memStore) RemoveChat(_ context.Context, sessionID, chatJID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.msgs[:0]
	for _, m := range s.msgs {
		if !(m.SessionID == sessionID && m.ChatJID == chatJID) {
			kept = append(kept, m)
		}
	}
	s.msgs = kept
	delete(s.flags, sessionID+"|"+chatJID)
	return nil
}

func (s *memStore) Close() error { return nil }

// maxQueryLimit hard-caps every caller-supplied page limit (M-4): a
// missing or non-positive limit falls back to the caller's default, an
// oversized one is clamped — no query may page unboundedly.
const maxQueryLimit = 500

func clampLimit(limit, def int) int {
	if limit <= 0 {
		return def
	}
	if limit > maxQueryLimit {
		return maxQueryLimit
	}
	return limit
}

// escapeLike neutralizes LIKE/ILIKE wildcards in a user search term
// (M-4): without it, "%" or "_" in q becomes a pattern operator.
func escapeLike(q string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(q)
}

// validateLIDMapping enforces the shape of a LID<->PN pair (M-2): the
// LID side must be a @lid JID and the PN side a @s.whatsapp.net JID.
// Anything else is a programming error or poisoned input and is
// rejected rather than silently stored.
// lidPNConflict is the pure reverse-direction conflict decision
// (M-2 residual): given a session's existing lid->pn set, assigning
// lid -> pn conflicts when a DIFFERENT lid already claims that pn.
// A PN is one person's number; two distinct @lid entries must never
// map to the same (session, pn), or PN->LID resolution is ambiguous.
// Re-putting the same lid->pn pair is idempotent, not a conflict.
func lidPNConflict(existing map[string]string, lid, pn string) (string, bool) {
	for otherLID, otherPN := range existing {
		if otherPN == pn && otherLID != lid {
			return otherLID, true
		}
	}
	return "", false
}

func validateLIDMapping(lid, pn string) error {
	if !strings.HasSuffix(lid, "@lid") {
		return fmt.Errorf("lid mapping: %q is not a @lid JID", lid)
	}
	if !strings.HasSuffix(pn, "@s.whatsapp.net") {
		return fmt.Errorf("lid mapping: %q is not a @s.whatsapp.net JID", pn)
	}
	return nil
}

// ---------- Postgres implementation ----------

const msgSchema = `
CREATE TABLE IF NOT EXISTS wm_messages (
  session_id text NOT NULL, chat_jid text NOT NULL, sender_jid text NOT NULL,
  id text NOT NULL, ts timestamptz NOT NULL, from_me boolean NOT NULL,
  type text NOT NULL, body text NOT NULL DEFAULT '', media_mime text NOT NULL DEFAULT '',
  PRIMARY KEY (session_id, chat_jid, id));
-- Media persistence: additive only. Rows stored before it keep
-- NULL/empty media fields; they become downloadable only if a history
-- re-request or a placeholder resend re-flows their proto (see README,
-- "Old media").
ALTER TABLE wm_messages ADD COLUMN IF NOT EXISTS media_url text NOT NULL DEFAULT '';
ALTER TABLE wm_messages ADD COLUMN IF NOT EXISTS media_direct_path text NOT NULL DEFAULT '';
ALTER TABLE wm_messages ADD COLUMN IF NOT EXISTS media_key bytea;
ALTER TABLE wm_messages ADD COLUMN IF NOT EXISTS media_file_sha256 bytea;
ALTER TABLE wm_messages ADD COLUMN IF NOT EXISTS media_file_enc_sha256 bytea;
ALTER TABLE wm_messages ADD COLUMN IF NOT EXISTS media_file_length bigint NOT NULL DEFAULT 0;
-- Reply linkage: additive only, same pattern as media.
ALTER TABLE wm_messages ADD COLUMN IF NOT EXISTS reply_to_id text NOT NULL DEFAULT '';
ALTER TABLE wm_messages ADD COLUMN IF NOT EXISTS reply_to_sender text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS wm_messages_chat_ts ON wm_messages (session_id, chat_jid, ts);
CREATE TABLE IF NOT EXISTS wm_events (
  id bigserial PRIMARY KEY, session_id text NOT NULL, kind text NOT NULL,
  chat_jid text NOT NULL DEFAULT '', payload text NOT NULL, ts timestamptz NOT NULL);
CREATE INDEX IF NOT EXISTS wm_events_ts ON wm_events (ts);
CREATE TABLE IF NOT EXISTS wm_lid_map (
  session_id text NOT NULL, lid text NOT NULL, pn text NOT NULL,
  PRIMARY KEY (session_id, lid));
CREATE TABLE IF NOT EXISTS wm_chat_flags (
  session_id text NOT NULL, chat_jid text NOT NULL,
  archived boolean NOT NULL DEFAULT false, pinned boolean NOT NULL DEFAULT false,
  PRIMARY KEY (session_id, chat_jid));
-- Message delivery status: one row per
-- outgoing message, tier timestamps filled first-wins from receipts
-- ingested while connected (see StoredMessageStatus).
CREATE TABLE IF NOT EXISTS wm_message_status (
  session_id text NOT NULL, message_id text NOT NULL, chat_jid text NOT NULL DEFAULT '',
  sent_at timestamptz, delivered_at timestamptz, read_at timestamptz, played_at timestamptz,
  updated_at timestamptz NOT NULL, last_receipt_type text NOT NULL DEFAULT '',
  PRIMARY KEY (session_id, message_id));`

type pgStore struct{ db *sql.DB }

func newPGStore(url string) (*pgStore, error) {
	db, err := sql.Open("postgres", url)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(msgSchema); err != nil {
		return nil, fmt.Errorf("msg schema: %w", err)
	}
	return &pgStore{db: db}, nil
}

// Media columns merge on conflict: a field-carrying row fills them, a
// field-less row (e.g. an older in-flight payload) never erases them.
const putMessageSQL = `INSERT INTO wm_messages
	(session_id,chat_jid,sender_jid,id,ts,from_me,type,body,media_mime,
	 media_url,media_direct_path,media_key,media_file_sha256,media_file_enc_sha256,media_file_length,
	 reply_to_id,reply_to_sender)
	VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
	ON CONFLICT (session_id,chat_jid,id) DO UPDATE SET
		sender_jid=EXCLUDED.sender_jid, ts=EXCLUDED.ts, from_me=EXCLUDED.from_me,
		type=EXCLUDED.type, body=EXCLUDED.body, media_mime=EXCLUDED.media_mime,
		media_url=CASE WHEN EXCLUDED.media_url<>'' THEN EXCLUDED.media_url ELSE wm_messages.media_url END,
		media_direct_path=CASE WHEN EXCLUDED.media_direct_path<>'' THEN EXCLUDED.media_direct_path ELSE wm_messages.media_direct_path END,
		media_key=COALESCE(EXCLUDED.media_key, wm_messages.media_key),
		media_file_sha256=COALESCE(EXCLUDED.media_file_sha256, wm_messages.media_file_sha256),
		media_file_enc_sha256=COALESCE(EXCLUDED.media_file_enc_sha256, wm_messages.media_file_enc_sha256),
		media_file_length=CASE WHEN EXCLUDED.media_file_length>0 THEN EXCLUDED.media_file_length ELSE wm_messages.media_file_length END,
		reply_to_id=CASE WHEN EXCLUDED.reply_to_id<>'' THEN EXCLUDED.reply_to_id ELSE wm_messages.reply_to_id END,
		reply_to_sender=CASE WHEN EXCLUDED.reply_to_sender<>'' THEN EXCLUDED.reply_to_sender ELSE wm_messages.reply_to_sender END`

func (s *pgStore) PutMessage(ctx context.Context, m StoredMessage) error {
	if skipReadModelRow(m) {
		return nil
	}
	_, err := s.db.ExecContext(ctx, putMessageSQL,
		m.SessionID, m.ChatJID, m.SenderJID, m.ID, m.Timestamp, m.FromMe, m.Type, m.Body, m.MediaMIME,
		m.MediaURL, m.MediaDirectPath, nullBytes(m.MediaKey), nullBytes(m.MediaFileSHA256),
		nullBytes(m.MediaFileEncSHA256), int64(m.MediaFileLength), m.ReplyToID, m.ReplyToSender)
	return err
}

// nullBytes keeps empty byte slices as SQL NULL so the merge-on-conflict
// COALESCE above can tell "no fields" apart from real key material.
func nullBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

func (s *pgStore) PutMessages(ctx context.Context, msgs []StoredMessage) error {
	if len(msgs) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, putMessageSQL)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, m := range msgs {
		if skipReadModelRow(m) {
			continue
		}
		if _, err := stmt.ExecContext(ctx, m.SessionID, m.ChatJID, m.SenderJID, m.ID,
			m.Timestamp, m.FromMe, m.Type, m.Body, m.MediaMIME,
			m.MediaURL, m.MediaDirectPath, nullBytes(m.MediaKey), nullBytes(m.MediaFileSHA256),
			nullBytes(m.MediaFileEncSHA256), int64(m.MediaFileLength), m.ReplyToID, m.ReplyToSender); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *pgStore) PutEvent(ctx context.Context, e StoredEvent) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO wm_events (session_id,kind,chat_jid,payload,ts) VALUES ($1,$2,$3,$4,$5)`,
		e.SessionID, e.Kind, e.ChatJID, e.Payload, e.Timestamp)
	return err
}

func (s *pgStore) PutLIDMapping(ctx context.Context, sessionID, lid, pn string) error {
	if err := validateLIDMapping(lid, pn); err != nil {
		return err
	}
	// Conflict rejection (M-2): a LID's PN, once learned, is never
	// silently overwritten by a different value — a conflicting write
	// is surfaced as an error for the caller to log, not stored.
	var cur string
	err := s.db.QueryRowContext(ctx, `SELECT pn FROM wm_lid_map WHERE session_id=$1 AND lid=$2`, sessionID, lid).Scan(&cur)
	if err == nil && cur != pn {
		return fmt.Errorf("lid mapping conflict for %s: stored %s, refusing overwrite with %s", lid, cur, pn)
	}
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	// Reverse direction (M-2 residual): the PN must not already be
	// claimed by a DIFFERENT lid in this session — one number belongs
	// to one person, so two @lid entries resolving to it would make
	// PN->LID resolution ambiguous. Same decision as lidPNConflict,
	// taken against the table.
	var holder string
	err = s.db.QueryRowContext(ctx, `SELECT lid FROM wm_lid_map WHERE session_id=$1 AND pn=$2`, sessionID, pn).Scan(&holder)
	if err == nil && holder != lid {
		return fmt.Errorf("lid mapping conflict: pn %s already claimed by %s, refusing to also map %s", pn, holder, lid)
	}
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO wm_lid_map (session_id,lid,pn) VALUES ($1,$2,$3)
		ON CONFLICT (session_id,lid) DO UPDATE SET pn=EXCLUDED.pn`, sessionID, lid, pn)
	return err
}

func (s *pgStore) LIDMappings(ctx context.Context, sessionID string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT lid,pn FROM wm_lid_map WHERE session_id=$1`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var lid, pn string
		if err := rows.Scan(&lid, &pn); err != nil {
			return nil, err
		}
		out[lid] = pn
	}
	return out, rows.Err()
}

func scanMsgs(rows *sql.Rows) ([]StoredMessage, error) {
	var out []StoredMessage
	for rows.Next() {
		var m StoredMessage
		var fileLen int64
		if err := rows.Scan(&m.SessionID, &m.ChatJID, &m.SenderJID, &m.ID, &m.Timestamp, &m.FromMe, &m.Type, &m.Body, &m.MediaMIME,
			&m.MediaURL, &m.MediaDirectPath, &m.MediaKey, &m.MediaFileSHA256, &m.MediaFileEncSHA256, &fileLen,
			&m.ReplyToID, &m.ReplyToSender); err != nil {
			return nil, err
		}
		m.MediaFileLength = uint64(fileLen)
		out = append(out, m)
	}
	return out, rows.Err()
}

const msgCols = `session_id,chat_jid,sender_jid,id,ts,from_me,type,body,media_mime,media_url,media_direct_path,media_key,media_file_sha256,media_file_enc_sha256,media_file_length,reply_to_id,reply_to_sender`

func (s *pgStore) FetchMessages(ctx context.Context, sessionID, chatJID string, limit int) ([]StoredMessage, error) {
	limit = clampLimit(limit, 100)
	rows, err := s.db.QueryContext(ctx, `SELECT `+msgCols+` FROM (
		SELECT `+msgCols+` FROM wm_messages WHERE session_id=$1 AND chat_jid=$2 ORDER BY ts DESC LIMIT $3
	) t ORDER BY ts ASC`, sessionID, chatJID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMsgs(rows)
}

func (s *pgStore) LastMessage(ctx context.Context, sessionID, chatJID string) (*StoredMessage, error) {
	msgs, err := s.FetchMessages(ctx, sessionID, chatJID, 1)
	if err != nil || len(msgs) == 0 {
		return nil, err
	}
	return &msgs[0], nil
}

func (s *pgStore) GetMessage(ctx context.Context, sessionID, chatJID, id string) (*StoredMessage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+msgCols+` FROM wm_messages
		WHERE session_id=$1 AND chat_jid=$2 AND id=$3`, sessionID, chatJID, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	msgs, err := scanMsgs(rows)
	if err != nil || len(msgs) == 0 {
		return nil, err
	}
	return &msgs[0], nil
}

func (s *pgStore) MessageByID(ctx context.Context, sessionID, id string) (*StoredMessage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+msgCols+` FROM wm_messages
		WHERE session_id=$1 AND id=$2 ORDER BY ts DESC LIMIT 1`, sessionID, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	msgs, err := scanMsgs(rows)
	if err != nil || len(msgs) == 0 {
		return nil, err
	}
	return &msgs[0], nil
}

// PutMessageStatus upserts one status update with the first-wins tier
// merge: COALESCE keeps the earliest timestamp per tier, so out-of-order
// receipts can never downgrade or rewrite a message's history.
func (s *pgStore) PutMessageStatus(ctx context.Context, st StoredMessageStatus) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO wm_message_status
		(session_id,message_id,chat_jid,sent_at,delivered_at,read_at,played_at,updated_at,last_receipt_type)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (session_id,message_id) DO UPDATE SET
		  chat_jid=CASE WHEN EXCLUDED.chat_jid<>'' THEN EXCLUDED.chat_jid ELSE wm_message_status.chat_jid END,
		  sent_at=COALESCE(wm_message_status.sent_at, EXCLUDED.sent_at),
		  delivered_at=COALESCE(wm_message_status.delivered_at, EXCLUDED.delivered_at),
		  read_at=COALESCE(wm_message_status.read_at, EXCLUDED.read_at),
		  played_at=COALESCE(wm_message_status.played_at, EXCLUDED.played_at),
		  updated_at=GREATEST(wm_message_status.updated_at, EXCLUDED.updated_at),
		  last_receipt_type=CASE WHEN EXCLUDED.last_receipt_type<>'' THEN EXCLUDED.last_receipt_type ELSE wm_message_status.last_receipt_type END`,
		st.SessionID, st.MessageID, st.ChatJID, st.SentAt, st.DeliveredAt, st.ReadAt, st.PlayedAt,
		st.UpdatedAt, st.LastReceiptType)
	return err
}

func (s *pgStore) MessageStatus(ctx context.Context, sessionID, messageID string) (*StoredMessageStatus, error) {
	row := s.db.QueryRowContext(ctx, `SELECT session_id,message_id,chat_jid,sent_at,delivered_at,read_at,played_at,updated_at,last_receipt_type
		FROM wm_message_status WHERE session_id=$1 AND message_id=$2`, sessionID, messageID)
	var st StoredMessageStatus
	if err := row.Scan(&st.SessionID, &st.MessageID, &st.ChatJID, &st.SentAt, &st.DeliveredAt,
		&st.ReadAt, &st.PlayedAt, &st.UpdatedAt, &st.LastReceiptType); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return &st, nil
}

const fieldlessMediaWhere = `type IN ('image','video','audio','document','sticker')
	AND (media_key IS NULL OR media_direct_path='' OR media_file_enc_sha256 IS NULL)`

func (s *pgStore) FieldlessMedia(ctx context.Context, sessionID, chatJID string, limit, offset int) ([]StoredMessage, error) {
	if limit <= 0 {
		limit = 50
	}
	if offset < 0 {
		offset = 0 // M-1: a negative OFFSET is a Postgres error (was a 502)
	}
	q := `SELECT ` + msgCols + ` FROM wm_messages WHERE session_id=$1 AND ` + fieldlessMediaWhere
	args := []any{sessionID}
	if chatJID != "" {
		q += ` AND chat_jid=$2`
		args = append(args, chatJID)
	}
	q += fmt.Sprintf(` ORDER BY ts DESC LIMIT $%d OFFSET $%d`, len(args)+1, len(args)+2)
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMsgs(rows)
}

func (s *pgStore) MediaStats(ctx context.Context, sessionID string) (int, int, error) {
	var with, without int
	err := s.db.QueryRowContext(ctx, `SELECT
		count(*) FILTER (WHERE NOT (`+fieldlessMediaWhere+`)),
		count(*) FILTER (WHERE (`+fieldlessMediaWhere+`))
		FROM wm_messages WHERE session_id=$1
		AND type IN ('image','video','audio','document','sticker')`, sessionID).Scan(&with, &without)
	return with, without, err
}

func (s *pgStore) Search(ctx context.Context, sessionID, q string, limit int) ([]StoredMessage, error) {
	limit = clampLimit(limit, 100)
	rows, err := s.db.QueryContext(ctx, `SELECT `+msgCols+` FROM wm_messages
		WHERE session_id=$1 AND body ILIKE $2 ESCAPE '\' ORDER BY ts DESC LIMIT $3`, sessionID, "%"+escapeLike(q)+"%", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMsgs(rows)
}

func (s *pgStore) ListChats(ctx context.Context, sessionID string) ([]StoredChat, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT m.chat_jid, max(m.ts), (array_agg(m.body ORDER BY m.ts DESC))[1], count(*),
		       coalesce(f.archived,false), coalesce(f.pinned,false)
		FROM wm_messages m LEFT JOIN wm_chat_flags f
		  ON f.session_id=m.session_id AND f.chat_jid=m.chat_jid
		WHERE m.session_id=$1 GROUP BY m.chat_jid, f.archived, f.pinned ORDER BY max(m.ts) DESC`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredChat
	for rows.Next() {
		c := StoredChat{SessionID: sessionID}
		if err := rows.Scan(&c.ChatJID, &c.LastTS, &c.LastBody, &c.Count, &c.Archived, &c.Pinned); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *pgStore) EventsSince(ctx context.Context, since time.Time, limit int) ([]StoredEvent, error) {
	limit = clampLimit(limit, 500)
	rows, err := s.db.QueryContext(ctx, `SELECT session_id,kind,chat_jid,payload,ts FROM wm_events WHERE ts>$1 ORDER BY ts ASC LIMIT $2`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredEvent
	for rows.Next() {
		var e StoredEvent
		if err := rows.Scan(&e.SessionID, &e.Kind, &e.ChatJID, &e.Payload, &e.Timestamp); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// EventsSinceSession is the per-session feed. The session predicate is
// part of the query, BEFORE the limit: filtering a globally-limited
// page in memory starves the quieter session whenever the busier
// session fills the whole first page by itself.
func (s *pgStore) EventsSinceSession(ctx context.Context, sessionID string, since time.Time, limit int) ([]StoredEvent, error) {
	limit = clampLimit(limit, 500)
	rows, err := s.db.QueryContext(ctx, `SELECT session_id,kind,chat_jid,payload,ts FROM wm_events WHERE session_id=$1 AND ts>$2 ORDER BY ts ASC LIMIT $3`, sessionID, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StoredEvent{}
	for rows.Next() {
		var e StoredEvent
		if err := rows.Scan(&e.SessionID, &e.Kind, &e.ChatJID, &e.Payload, &e.Timestamp); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *pgStore) SetChatFlags(ctx context.Context, sessionID, chatJID string, archived, pinned *bool) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO wm_chat_flags (session_id,chat_jid,archived,pinned)
		VALUES ($1,$2,coalesce($3,false),coalesce($4,false))
		ON CONFLICT (session_id,chat_jid) DO UPDATE SET
		  archived=coalesce($3,wm_chat_flags.archived), pinned=coalesce($4,wm_chat_flags.pinned)`,
		sessionID, chatJID, archived, pinned)
	return err
}

func (s *pgStore) RemoveChat(ctx context.Context, sessionID, chatJID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM wm_messages WHERE session_id=$1 AND chat_jid=$2`, sessionID, chatJID); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM wm_chat_flags WHERE session_id=$1 AND chat_jid=$2`, sessionID, chatJID)
	return err
}

func (s *pgStore) Close() error { return s.db.Close() }
