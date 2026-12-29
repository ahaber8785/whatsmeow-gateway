package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/types"
)

// REST surface for a consumer layer above this gateway: policy (who may
// send or delete, approvals, allowlists) belongs in that consumer; this
// gateway is the transport underneath it. All routes are per-session;
// sessions never cross.

type server struct {
	cfg      *Config
	sessions map[string]*Session
	store    MsgStore
	tokens   TokenStore

	tokenTouchMu sync.Mutex
	tokenTouch   map[string]time.Time

	gateMu sync.Mutex
	gates  map[string]*sessionGate
}

// sessionGate serializes and spaces the phone-bothering operations of
// one session (M-1): placeholder resends + media backfill share the
// "resend" family (they drive the same phone mechanism), history
// requests get their own. One call in flight per family, plus a
// minimum interval between calls — the unthrottled versions could be
// looped into a resend storm against the owner's own phone.
type sessionGate struct {
	resendMu   sync.Mutex
	historyMu  sync.Mutex
	lastResend time.Time
	lastHist   time.Time
}

// acquireOp takes the family lock for a session if it is free and the
// minimum interval since the last call has elapsed. ok=false means the
// caller must back off (the handler answers 429 with the retry hint).
func (srv *server) acquireOp(sessionID, family string, minInterval time.Duration) (release func(), retryAfter time.Duration, ok bool) {
	srv.gateMu.Lock()
	if srv.gates == nil {
		srv.gates = map[string]*sessionGate{}
	}
	g := srv.gates[sessionID]
	if g == nil {
		g = &sessionGate{}
		srv.gates[sessionID] = g
	}
	srv.gateMu.Unlock()
	var mu *sync.Mutex
	var last *time.Time
	if family == "history" {
		mu, last = &g.historyMu, &g.lastHist
	} else {
		mu, last = &g.resendMu, &g.lastResend
	}
	if !mu.TryLock() {
		return nil, time.Second, false
	}
	if !last.IsZero() {
		if wait := minInterval - time.Since(*last); wait > 0 {
			mu.Unlock()
			return nil, wait, false
		}
	}
	*last = time.Now()
	return mu.Unlock, 0, true
}

func writeTooMany(w http.ResponseWriter, retryAfter time.Duration) {
	ms := retryAfter.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	writeJSON(w, 429, map[string]any{
		"error":          "operation already in flight or cooling down for this session (M-1 rate gate)",
		"retry_after_ms": ms,
	})
}

func (srv *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	// Scoped-token administration: admin role only (auth.go).
	mux.HandleFunc("POST /admin/tokens", srv.require(RoleAdmin)(srv.issueToken))
	mux.HandleFunc("GET /admin/tokens", srv.require(RoleAdmin)(srv.listTokens))
	mux.HandleFunc("DELETE /admin/tokens/{id}", srv.require(RoleAdmin)(srv.revokeToken))
	// Reads: read role (write/admin include it by role order).
	mux.HandleFunc("GET /sessions", srv.require(RoleRead)(srv.listSessions))
	mux.HandleFunc("GET /sessions/{id}/connection_state", srv.require(RoleRead)(srv.connState))
	mux.HandleFunc("GET /sessions/{id}/appstate_health", srv.require(RoleRead)(srv.appStateHealth))
	mux.HandleFunc("GET /sessions/{id}/chats", srv.require(RoleRead)(srv.listChats))
	mux.HandleFunc("GET /sessions/{id}/chats/{jid}", srv.require(RoleRead)(srv.getChat))
	mux.HandleFunc("GET /sessions/{id}/chats/{jid}/messages", srv.require(RoleRead)(srv.fetchMessages))
	mux.HandleFunc("GET /sessions/{id}/chats/{jid}/messages/{mid}/media", srv.require(RoleRead)(srv.getMessageMedia))
	mux.HandleFunc("GET /sessions/{id}/search", srv.require(RoleRead)(srv.search))
	mux.HandleFunc("GET /sessions/{id}/events_since", srv.require(RoleRead)(srv.eventsSince))
	mux.HandleFunc("GET /events_since", srv.require(RoleRead)(srv.eventsSinceAll))
	mux.HandleFunc("GET /sessions/{id}/lids", srv.require(RoleRead)(srv.lids))
	mux.HandleFunc("GET /sessions/{id}/resolve/{jid}", srv.require(RoleRead)(srv.resolve))
	mux.HandleFunc("GET /sessions/{id}/messages/{mid}/status", srv.require(RoleRead)(srv.messageStatus))
	mux.HandleFunc("GET /sessions/{id}/contacts", srv.require(RoleRead)(srv.contacts))
	mux.HandleFunc("GET /sessions/{id}/media-stats", srv.require(RoleRead)(srv.mediaStats))
	mux.HandleFunc("GET /sessions/{id}/check-numbers", srv.require(RoleRead)(srv.checkNumbers))
	// Writes: sends + app-state archive/pin + phone-bothering requests.
	mux.HandleFunc("POST /sessions/{id}/send/text", srv.require(RoleWrite)(srv.sendText))
	mux.HandleFunc("POST /sessions/{id}/send/media", srv.require(RoleWrite)(srv.sendMedia))
	mux.HandleFunc("POST /sessions/{id}/chats/{jid}/archive", srv.require(RoleWrite)(srv.archive))
	mux.HandleFunc("POST /sessions/{id}/chats/{jid}/pin", srv.require(RoleWrite)(srv.pin))
	mux.HandleFunc("POST /sessions/{id}/chats/{jid}/history-request", srv.require(RoleWrite)(srv.historyRequest))
	mux.HandleFunc("POST /sessions/{id}/check-numbers", srv.require(RoleWrite)(srv.checkNumbers))
	mux.HandleFunc("POST /sessions/{id}/chats/{jid}/messages/{mid}/resend-request", srv.require(RoleWrite)(srv.resendRequest))
	mux.HandleFunc("POST /sessions/{id}/media-backfill", srv.require(RoleWrite)(srv.mediaBackfill))
	// Admin: destructive + session lifecycle + pairing.
	mux.HandleFunc("DELETE /sessions/{id}/chats/{jid}", srv.require(RoleAdmin)(srv.deleteChat))
	mux.HandleFunc("POST /sessions/{id}/connect", srv.require(RoleAdmin)(srv.connect))
	mux.HandleFunc("POST /sessions/{id}/disconnect", srv.require(RoleAdmin)(srv.disconnect))
	mux.HandleFunc("POST /sessions/{id}/logout", srv.require(RoleAdmin)(srv.logout))
	// PERISHABLE: mint once, surface immediately, never re-poll. See RUNBOOK.
	mux.HandleFunc("POST /sessions/{id}/pair-code", srv.require(RoleAdmin)(srv.pairCode))
	return mux
}

func (srv *server) session(w http.ResponseWriter, r *http.Request) *Session {
	s, ok := srv.sessions[r.PathValue("id")]
	if !ok {
		writeJSON(w, 404, map[string]any{"error": "unknown session"})
		return nil
	}
	return s
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]any{"error": err.Error()})
}

// decodeJSON decodes a request body under a hard size cap (H-6):
// the old bare decoder let any caller stream an unbounded body into
// memory (sendMedia above all — its payload is base64 media).
const maxJSONBodyBytes = 1 << 20 // 1 MiB for ordinary JSON bodies

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	return decodeJSONLimit(w, r, v, maxJSONBodyBytes)
}

func decodeJSONLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) error {
	defer r.Body.Close()
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	return json.NewDecoder(r.Body).Decode(v)
}

func (srv *server) listSessions(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	out := []connState{}
	for _, s := range srv.sessions {
		if p != nil && !p.allowsSession(s.cfg.ID) {
			continue // scoped tokens see only their own sessions
		}
		out = append(out, s.state())
	}
	writeJSON(w, 200, out)
}

func (srv *server) connState(w http.ResponseWriter, r *http.Request) {
	if s := srv.session(w, r); s != nil {
		writeJSON(w, 200, s.state())
	}
}

func (srv *server) appStateHealth(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	h, err := s.appStateHealth(r.Context())
	if err != nil {
		// Same never-saved-device gap as resolve: AppState is nil until
		// sqlstore initializes the device. Answer 503, not a panic.
		if s.deviceStore() == nil || s.deviceStore().AppState == nil {
			writeErr(w, 503, err)
			return
		}
		writeErr(w, 502, err)
		return
	}
	writeJSON(w, 200, h)
}

func (srv *server) connect(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	if err := s.connect(); err != nil {
		writeErr(w, 502, err)
		return
	}
	writeJSON(w, 200, s.state())
}

func (srv *server) disconnect(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	s.disconnect()
	writeJSON(w, 200, s.state())
}

func (srv *server) logout(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	if err := s.logout(r.Context()); err != nil {
		writeErr(w, 502, err)
		return
	}
	writeJSON(w, 200, s.state())
}

func (srv *server) pairCode(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	code, err := s.pairCode(r.Context())
	if err != nil {
		writeErr(w, 409, err)
		return
	}
	// The caller MUST print this code as the first line of its first
	// message and bundle nothing behind it (perishable, ~2 min TTL).
	writeJSON(w, 200, map[string]any{"session": s.cfg.ID, "pairing_code": code})
}

func (srv *server) listChats(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	chats, err := srv.store.ListChats(r.Context(), s.cfg.ID)
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	writeJSON(w, 200, chats)
}

// getChat is the authoritative per-chat read (see VERIFICATION.md). It
// deliberately keeps the two views separate instead of merging them:
//   - "local": our message-row cache — what list_chats shows. It can lag
//     or miss chats entirely (no stored messages yet) and is NEVER proof
//     of account state. A cached list still
//     showing a chat does not mean the delete failed, and its absence
//     would not prove one worked.
//   - "account_state": the chat's flags as decoded from the account's
//     app state by whatsmeow's processor (whatsmeow_chat_settings) —
//     written only by LTHash-validated patches, from any device.
//
// Deletion has no settings row: a deleted chat is proven by the delete
// op's own verified field (mutation echo / snapshot scan), not here.
func (srv *server) getChat(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	chat, err := parseChatJID(r.PathValue("jid"))
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	ctx := r.Context()
	var local *StoredChat
	if chats, err := srv.store.ListChats(ctx, s.cfg.ID); err == nil {
		for i := range chats {
			if chats[i].ChatJID == chat.String() {
				local = &chats[i]
				break
			}
		}
	}
	out := map[string]any{
		"session":            s.cfg.ID,
		"chat_id":            chat.String(),
		"local":              local,
		"local_source":       "message_rows",
		"account_state":      nil,
		"account_state_note": "deletion is not a settings row; verify deletes via the delete op result (verified + verify_method)",
	}
	if cs, err := s.chatSettings(ctx, chat); err == nil {
		out["account_state"] = cs
	} else {
		// Expected while unpaired (a fresh device has no sub-stores
		// wired until it is saved/loaded); surface it instead of a
		// silent null so a paired session failing here is diagnosable.
		out["account_state_error"] = err.Error()
	}
	writeJSON(w, 200, out)
}

func (srv *server) fetchMessages(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	msgs, err := srv.store.FetchMessages(r.Context(), s.cfg.ID, r.PathValue("jid"), limit)
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	writeJSON(w, 200, msgs)
}

// Media transfer bounds (H-6): downloads run through a small
// semaphore and a hard byte cap so a caller cannot fan out unbounded
// in-memory downloads (each download is bytes-in-RAM end to end);
// uploads cap both the JSON envelope and the decoded media.
const (
	maxMediaJSONBytes     = 48 << 20 // sendMedia envelope (base64 inflates ~4/3)
	maxMediaUploadBytes   = 32 << 20
	maxMediaDownloadBytes = 64 << 20
)

var mediaDownloadSem = make(chan struct{}, 4)

// sanitizeFilename keeps only filename-safe characters for the
// Content-Disposition header (the value is a stored message ID —
// sender-influenced — and must never break out of the quoted string).
func sanitizeFilename(id string) string {
	b := []byte(id)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			b[i] = '_'
		}
	}
	if len(b) == 0 {
		return "media"
	}
	return string(b)
}

// getMessageMedia downloads one stored media message's bytes: it
// rebuilds the waE2E media proto from the DownloadableMessage fields
// persisted at ingest and calls whatsmeow's client.Download (fetch +
// decrypt from WhatsApp's media servers).
//
// When the media servers answer 404/410 (blob expired server-side),
// the download automatically asks the phone to re-upload the media
// (media retry, see Session.downloadWithRetry) and retries once with
// the fresh path; a successful rescue carries the response header
// X-Media-Retry: reuploaded, and a failed one reports the retry
// outcome in the 502 body's "media_retry" object.
//
// Error taxonomy (machine-readable "code", distinct HTTP statuses):
//   - 404 message_not_found   — no row for (session, chat, message id)
//   - 422 not_media           — the row exists but is not a media type
//   - 409 media_fields_missing — media row stored before media
//     persistence existed (or its proto never carried the fields);
//     recovery paths: a history re-request for the chat, or a
//     placeholder resend for the message (resend-request endpoint)
//   - 502 download_failed     — WhatsApp-side failure (media expired
//     on the server and the phone could not re-upload it, network,
//     hash mismatch); error text carries why
func (srv *server) getMessageMedia(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	chat, err := parseChatJID(r.PathValue("jid"))
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	ctx := r.Context()
	row, err := srv.store.GetMessage(ctx, s.cfg.ID, chat.String(), r.PathValue("mid"))
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	if row == nil {
		writeJSON(w, 404, map[string]any{"error": "message not found", "code": "message_not_found"})
		return
	}
	mf := mediaFields{URL: row.MediaURL, DirectPath: row.MediaDirectPath, MediaKey: row.MediaKey,
		FileSHA256: row.MediaFileSHA256, FileEncSHA256: row.MediaFileEncSHA256, FileLength: row.MediaFileLength}
	var dm whatsmeow.DownloadableMessage
	var setPath func(string)
	switch row.Type {
	case "image":
		m := &waE2E.ImageMessage{URL: new(mf.URL), DirectPath: new(mf.DirectPath), MediaKey: mf.MediaKey,
			FileSHA256: mf.FileSHA256, FileEncSHA256: mf.FileEncSHA256, FileLength: new(mf.FileLength), Mimetype: new(row.MediaMIME)}
		dm, setPath = m, func(p string) { m.DirectPath = new(p) }
	case "video":
		m := &waE2E.VideoMessage{URL: new(mf.URL), DirectPath: new(mf.DirectPath), MediaKey: mf.MediaKey,
			FileSHA256: mf.FileSHA256, FileEncSHA256: mf.FileEncSHA256, FileLength: new(mf.FileLength), Mimetype: new(row.MediaMIME)}
		dm, setPath = m, func(p string) { m.DirectPath = new(p) }
	case "audio":
		m := &waE2E.AudioMessage{URL: new(mf.URL), DirectPath: new(mf.DirectPath), MediaKey: mf.MediaKey,
			FileSHA256: mf.FileSHA256, FileEncSHA256: mf.FileEncSHA256, FileLength: new(mf.FileLength), Mimetype: new(row.MediaMIME)}
		dm, setPath = m, func(p string) { m.DirectPath = new(p) }
	case "document":
		m := &waE2E.DocumentMessage{URL: new(mf.URL), DirectPath: new(mf.DirectPath), MediaKey: mf.MediaKey,
			FileSHA256: mf.FileSHA256, FileEncSHA256: mf.FileEncSHA256, FileLength: new(mf.FileLength), Mimetype: new(row.MediaMIME)}
		dm, setPath = m, func(p string) { m.DirectPath = new(p) }
	case "sticker":
		m := &waE2E.StickerMessage{URL: new(mf.URL), DirectPath: new(mf.DirectPath), MediaKey: mf.MediaKey,
			FileSHA256: mf.FileSHA256, FileEncSHA256: mf.FileEncSHA256, FileLength: new(mf.FileLength), Mimetype: new(row.MediaMIME)}
		dm, setPath = m, func(p string) { m.DirectPath = new(p) }
	default:
		writeJSON(w, 422, map[string]any{"error": "message is not media (type " + row.Type + ")", "code": "not_media"})
		return
	}
	if len(mf.MediaKey) == 0 || mf.DirectPath == "" || len(mf.FileEncSHA256) == 0 {
		writeJSON(w, 409, map[string]any{
			"error": "media fields missing for this message (stored before media persistence, or proto carried none); recover via the resend-request endpoint (phone re-sends the original proto) or a history re-request for the chat",
			"code":  "media_fields_missing"})
		return
	}
	// H-6 residual (red-team re-audit, 2026-12-21): reject on the
	// STORED length before downloading — the post-download cap below
	// only fires after the whole blob is already in RAM.
	if row.MediaFileLength > maxMediaDownloadBytes {
		writeJSON(w, 502, map[string]any{"error": "stored media length exceeds size cap", "code": "download_too_large"})
		return
	}
	select {
	case mediaDownloadSem <- struct{}{}:
		defer func() { <-mediaDownloadSem }()
	case <-ctx.Done():
		writeJSON(w, 503, map[string]any{"error": "media download capacity busy or caller gone", "code": "download_busy"})
		return
	}
	data, retryOut, err := s.downloadWithRetry(ctx, row, dm, setPath)
	if err != nil {
		body := map[string]any{"error": "download from WhatsApp failed: " + err.Error(), "code": "download_failed"}
		if retryOut != nil {
			body["media_retry"] = retryOut
		}
		writeJSON(w, 502, body)
		return
	}
	if len(data) > maxMediaDownloadBytes {
		writeJSON(w, 502, map[string]any{"error": "downloaded media exceeds size cap", "code": "download_too_large"})
		return
	}
	if retryOut != nil && retryOut.NewDirectPath {
		w.Header().Set("X-Media-Retry", "reuploaded")
	}
	mime := row.MediaMIME
	if mime == "" {
		mime = "application/octet-stream"
	}
	// H-6: the bytes and the stored MIME are both sender-controlled.
	// Serve as an attachment under a sanitized filename, with nosniff
	// and a null CSP sandbox, so a media URL opened in a browser can
	// never execute as active content on this origin.
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(row.ID)+"\"")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.WriteHeader(200)
	_, _ = w.Write(data)
}

// historyRequest triggers an on-demand history-sync request for one
// chat (see Session.requestHistory). The anchor is a message the caller
// already knows (from this gateway's rows or from another client's read
// of the same account): id, from_me flag and unix timestamp. The
// payload returns asynchronously; poll the chat's messages after.
func (srv *server) historyRequest(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	chat, err := parseChatJID(r.PathValue("jid"))
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	var body struct {
		MessageID     string `json:"message_id"`
		FromMe        bool   `json:"from_me"`
		TimestampUnix int64  `json:"timestamp_unix"`
		Count         int    `json:"count"`
	}
	if err := decodeJSON(w, r, &body); err != nil || body.MessageID == "" || body.TimestampUnix == 0 {
		writeErr(w, 400, fmt.Errorf("need message_id and timestamp_unix"))
		return
	}
	// M-1: one history request in flight per session, spaced out, and
	// the count is hard-capped (the session layer caps too).
	release, retryAfter, ok := srv.acquireOp(s.cfg.ID, "history", 5*time.Second)
	if !ok {
		writeTooMany(w, retryAfter)
		return
	}
	defer release()
	count := body.Count
	if count > 100 {
		count = 100
	}
	reqID, err := s.requestHistory(r.Context(), chat, body.MessageID, body.FromMe,
		time.Unix(body.TimestampUnix, 0), count)
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	writeJSON(w, 200, map[string]any{"request_id": reqID, "chat_id": chat.String(), "count": count})
}

// resendRequest asks the phone to re-send ONE stored message's full
// original proto (placeholder resend, see Session.requestResend). The
// response arrives asynchronously as a message event and upserts the
// row — for a pre-media-persistence media row, that is how its
// DownloadableMessage fields get a second chance to be captured.
// Poll the message row (or the resend_response events) afterwards.
func (srv *server) resendRequest(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	chat, err := parseChatJID(r.PathValue("jid"))
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	release, retryAfter, ok := srv.acquireOp(s.cfg.ID, "resend", 2*time.Second)
	if !ok {
		writeTooMany(w, retryAfter)
		return
	}
	defer release()
	ctx := r.Context()
	row, err := srv.store.GetMessage(ctx, s.cfg.ID, chat.String(), r.PathValue("mid"))
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	if row == nil {
		writeJSON(w, 404, map[string]any{"error": "message not found", "code": "message_not_found"})
		return
	}
	sender, err := parseChatJID(row.SenderJID)
	if err != nil {
		writeErr(w, 502, fmt.Errorf("stored sender %q unparseable: %w", row.SenderJID, err))
		return
	}
	reqID, err := s.requestResend(ctx, []resendKey{{Chat: chat, Sender: sender, ID: row.ID}})
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	writeJSON(w, 200, map[string]any{"request_id": reqID, "message_id": row.ID,
		"chat_id": chat.String(), "type": row.Type,
		"note": "response arrives asynchronously; watch resend_response events or re-read the row"})
}

// mediaBackfill drives the old-media recovery over the field-less
// media population: it takes the next `limit` field-less media rows
// (newest first, optionally scoped to one chat) and sends placeholder
// resend requests for them, batched 10 keys per peer message. It is a
// pure request fan-out — responses land asynchronously as message
// events and merge their fields into the rows; callers poll
// media-stats / the rows to measure progress and call again until
// "requested" comes back 0.
func (srv *server) mediaBackfill(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	var body struct {
		ChatID string `json:"chat_id"`
		Limit  int    `json:"limit"`
		Offset int    `json:"offset"`
	}
	// NEW-2 pattern (red-team re-audit follow-up, 2026-12-21): a
	// malformed body must not silently decode to the defaults and
	// drive resend requests. An empty body (io.EOF) keeps the
	// default behavior; any other decode error is a 400 and no
	// resend is sent.
	if err := decodeJSON(w, r, &body); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, err)
		return
	}
	limit := body.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 50 {
		limit = 50
	}
	chatID := ""
	if body.ChatID != "" {
		chat, err := parseChatJID(body.ChatID)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		chatID = chat.String()
	}
	offset := body.Offset
	if offset < 0 {
		offset = 0 // M-1: negative OFFSET was a Postgres error → 502
	}
	release, retryAfter, ok := srv.acquireOp(s.cfg.ID, "resend", 5*time.Second)
	if !ok {
		writeTooMany(w, retryAfter)
		return
	}
	defer release()
	ctx := r.Context()
	rows, err := srv.store.FieldlessMedia(ctx, s.cfg.ID, chatID, limit, offset)
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	var reqIDs []string
	var ids []string
	for start := 0; start < len(rows); start += 10 {
		end := start + 10
		if end > len(rows) {
			end = len(rows)
		}
		keys := make([]resendKey, 0, end-start)
		for _, row := range rows[start:end] {
			chat, err := parseChatJID(row.ChatJID)
			if err != nil {
				continue
			}
			sender, err := parseChatJID(row.SenderJID)
			if err != nil {
				continue
			}
			keys = append(keys, resendKey{Chat: chat, Sender: sender, ID: row.ID})
			ids = append(ids, row.ID)
		}
		if len(keys) == 0 {
			continue
		}
		reqID, err := s.requestResend(ctx, keys)
		if err != nil {
			writeErr(w, 502, fmt.Errorf("resend batch at %d: %w", start, err))
			return
		}
		reqIDs = append(reqIDs, reqID)
	}
	writeJSON(w, 200, map[string]any{"session": s.cfg.ID, "requested": len(ids),
		"request_ids": reqIDs, "message_ids": ids,
		"note": "responses arrive asynchronously; poll media-stats for the field-less remainder"})
}

// mediaStats reports the media-field coverage of the read model: how
// many media rows are downloadable (fields present) vs still
// field-less (the old-media recovery population).
func (srv *server) mediaStats(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	with, without, err := srv.store.MediaStats(r.Context(), s.cfg.ID)
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	writeJSON(w, 200, map[string]any{"session": s.cfg.ID,
		"media_with_fields": with, "media_without_fields": without})
}

func (srv *server) search(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	msgs, err := srv.store.Search(r.Context(), s.cfg.ID, r.URL.Query().Get("q"), limit)
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	writeJSON(w, 200, msgs)
}

func (srv *server) eventsSince(w http.ResponseWriter, r *http.Request) {
	since, err := parseSince(r)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	var evts []StoredEvent
	if id := r.PathValue("id"); id != "" {
		// Per-session variant: the session filter is applied in the
		// store query, before the limit. The previous shape — take the
		// first N events globally, then filter in memory — returned
		// empty for the quieter session whenever the busier session
		// filled the page (a quiet session starved by a busier one's
		// volume; see msgstore EventsSinceSession).
		evts, err = srv.store.EventsSinceSession(r.Context(), id, since, limit)
	} else {
		evts, err = srv.store.EventsSince(r.Context(), since, limit)
	}
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	if p := principalFrom(r); p != nil && r.PathValue("id") == "" {
		// Global feed: a scoped token only ever sees its own
		// sessions' events, even on the combined route.
		filtered := evts[:0]
		for _, e := range evts {
			if p.allowsSession(e.SessionID) {
				filtered = append(filtered, e)
			}
		}
		evts = filtered
	}
	writeJSON(w, 200, evts)
}

func (srv *server) eventsSinceAll(w http.ResponseWriter, r *http.Request) {
	srv.eventsSince(w, r)
}

func parseSince(r *http.Request) (time.Time, error) {
	v := r.URL.Query().Get("since")
	if v == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, v)
}

func (srv *server) sendText(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	var body struct {
		ChatID string `json:"chat_id"`
		Text   string `json:"text"`
	}
	if err := decodeJSON(w, r, &body); err != nil || body.Text == "" {
		writeErr(w, 400, fmt.Errorf("need chat_id and text"))
		return
	}
	chat, err := parseChatJID(body.ChatID)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	resp, err := s.client.SendMessage(r.Context(), chat, &waE2E.Message{Conversation: new(body.Text)})
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	storedChat := s.recordSentText(r.Context(), chat, resp.ID, resp.Timestamp, body.Text)
	writeJSON(w, 200, map[string]any{"id": string(resp.ID), "timestamp": resp.Timestamp, "chat_id": chat.String(), "stored_chat_id": storedChat})
}

func (srv *server) sendMedia(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	var body struct {
		ChatID   string `json:"chat_id"`
		Kind     string `json:"kind"` // image|video|audio|document
		FileName string `json:"filename"`
		MIME     string `json:"mimetype"`
		Caption  string `json:"caption"`
		DataB64  string `json:"data_base64"`
	}
	// sendMedia bodies carry base64 media: a larger JSON cap than the
	// default, and a hard cap on the DECODED bytes (H-6).
	if err := decodeJSONLimit(w, r, &body, maxMediaJSONBytes); err != nil || body.DataB64 == "" {
		writeErr(w, 400, fmt.Errorf("need chat_id, kind and data_base64"))
		return
	}
	data, err := base64.StdEncoding.DecodeString(body.DataB64)
	if err != nil {
		writeErr(w, 400, fmt.Errorf("data_base64: %w", err))
		return
	}
	if len(data) > maxMediaUploadBytes {
		writeErr(w, 413, fmt.Errorf("media too large: %d bytes (max %d)", len(data), maxMediaUploadBytes))
		return
	}
	chat, err := parseChatJID(body.ChatID)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	ctx := r.Context()
	var msg *waE2E.Message
	var up whatsmeow.UploadResponse
	switch body.Kind {
	case "image":
		up, err = s.client.Upload(ctx, data, whatsmeow.MediaImage)
		if err != nil {
			writeErr(w, 502, err)
			return
		}
		msg = &waE2E.Message{ImageMessage: uploadImage(up, body)}
	case "video":
		up, err = s.client.Upload(ctx, data, whatsmeow.MediaVideo)
		if err != nil {
			writeErr(w, 502, err)
			return
		}
		msg = &waE2E.Message{VideoMessage: uploadVideo(up, body)}
	case "audio":
		up, err = s.client.Upload(ctx, data, whatsmeow.MediaAudio)
		if err != nil {
			writeErr(w, 502, err)
			return
		}
		msg = &waE2E.Message{AudioMessage: uploadAudio(up, body)}
	case "document":
		up, err = s.client.Upload(ctx, data, whatsmeow.MediaDocument)
		if err != nil {
			writeErr(w, 502, err)
			return
		}
		msg = &waE2E.Message{DocumentMessage: uploadDocument(up, body)}
	default:
		writeErr(w, 400, fmt.Errorf("kind must be image|video|audio|document"))
		return
	}
	resp, err := s.client.SendMessage(ctx, chat, msg)
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	bodyText := body.Caption
	if body.Kind == "document" && bodyText == "" {
		bodyText = body.FileName
	}
	mf := mediaFields{URL: up.URL, DirectPath: up.DirectPath, MediaKey: up.MediaKey,
		FileSHA256: up.FileSHA256, FileEncSHA256: up.FileEncSHA256, FileLength: up.FileLength}
	storedChat := s.recordSentMedia(ctx, chat, resp.ID, resp.Timestamp, body.Kind, bodyText, body.MIME, mf)
	writeJSON(w, 200, map[string]any{"id": string(resp.ID), "timestamp": resp.Timestamp, "chat_id": chat.String(), "stored_chat_id": storedChat})
}

type mediaBody = struct {
	ChatID   string `json:"chat_id"`
	Kind     string `json:"kind"`
	FileName string `json:"filename"`
	MIME     string `json:"mimetype"`
	Caption  string `json:"caption"`
	DataB64  string `json:"data_base64"`
}

func uploadImage(up whatsmeow.UploadResponse, b mediaBody) *waE2E.ImageMessage {
	return &waE2E.ImageMessage{
		Caption: new(b.Caption), Mimetype: new(b.MIME),
		URL: new(up.URL), DirectPath: new(up.DirectPath), MediaKey: up.MediaKey,
		FileEncSHA256: up.FileEncSHA256, FileSHA256: up.FileSHA256, FileLength: new(up.FileLength),
	}
}

func uploadVideo(up whatsmeow.UploadResponse, b mediaBody) *waE2E.VideoMessage {
	return &waE2E.VideoMessage{
		Caption: new(b.Caption), Mimetype: new(b.MIME),
		URL: new(up.URL), DirectPath: new(up.DirectPath), MediaKey: up.MediaKey,
		FileEncSHA256: up.FileEncSHA256, FileSHA256: up.FileSHA256, FileLength: new(up.FileLength),
	}
}

func uploadAudio(up whatsmeow.UploadResponse, b mediaBody) *waE2E.AudioMessage {
	return &waE2E.AudioMessage{
		Mimetype: new(b.MIME),
		URL:      new(up.URL), DirectPath: new(up.DirectPath), MediaKey: up.MediaKey,
		FileEncSHA256: up.FileEncSHA256, FileSHA256: up.FileSHA256, FileLength: new(up.FileLength),
	}
}

func uploadDocument(up whatsmeow.UploadResponse, b mediaBody) *waE2E.DocumentMessage {
	return &waE2E.DocumentMessage{
		Caption: new(b.Caption), Mimetype: new(b.MIME), FileName: new(b.FileName),
		URL: new(up.URL), DirectPath: new(up.DirectPath), MediaKey: up.MediaKey,
		FileEncSHA256: up.FileEncSHA256, FileSHA256: up.FileSHA256, FileLength: new(up.FileLength),
	}
}

func (srv *server) archive(w http.ResponseWriter, r *http.Request) {
	// NEW-2 (red-team re-audit, 2026-12-21): a malformed body must not
	// silently decode to archive=false and send an unarchive mutation.
	// An empty body (io.EOF) keeps the default-false behavior; any
	// other decode error is a 400 and no op is sent. The body is
	// decoded here, before appStateOp, so the 400 is not masked by
	// appStateOp's generic 502 error path.
	var body struct {
		Archive bool `json:"archive"`
	}
	if err := decodeJSON(w, r, &body); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, err)
		return
	}
	srv.appStateOp(w, r, func(ctx context.Context, s *Session, chat types.JID) (*appStateResult, error) {
		return s.archiveChat(ctx, chat, body.Archive)
	})
}

func (srv *server) pin(w http.ResponseWriter, r *http.Request) {
	// NEW-2: same rule as archive — malformed JSON is a 400, never a
	// silent default-false unpin.
	var body struct {
		Pin bool `json:"pin"`
	}
	if err := decodeJSON(w, r, &body); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, err)
		return
	}
	srv.appStateOp(w, r, func(ctx context.Context, s *Session, chat types.JID) (*appStateResult, error) {
		return s.pinChat(ctx, chat, body.Pin)
	})
}

func (srv *server) deleteChat(w http.ResponseWriter, r *http.Request) {
	srv.appStateOp(w, r, func(ctx context.Context, s *Session, chat types.JID) (*appStateResult, error) {
		return s.deleteChat(ctx, chat)
	})
}

func (srv *server) appStateOp(w http.ResponseWriter, r *http.Request,
	op func(context.Context, *Session, types.JID) (*appStateResult, error)) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	chat, err := parseChatJID(r.PathValue("jid"))
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	// H-3c: canonicalize BEFORE acting or verifying. On LID-migrated
	// accounts the account's app state keys 1:1 chats by @lid; an op
	// addressed to the PN form targets a different (empty) chat and
	// could "verify" against it while the real chat sits untouched.
	if chat.Server == types.DefaultUserServer {
		if err := s.resolveReady(); err != nil {
			writeErr(w, 503, err)
			return
		}
	}
	chat = s.resolveChatJID(r.Context(), chat)
	res, err := op(r.Context(), s, chat)
	if err != nil {
		if res != nil {
			writeJSON(w, 502, res)
			return
		}
		writeErr(w, 502, err)
		return
	}
	// 200 = patch sent; truth is in res.Verified. Never collapse the two.
	writeJSON(w, 200, res)
}

// resolve returns the canonical chat JID for a contact: the @lid form
// when the account knows one for that number, else the @s.whatsapp.net
// form. App-state ops (archive/delete) must be addressed to this form.
func (srv *server) resolve(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	chat, err := parseChatJID(r.PathValue("jid"))
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	// PN-form resolve reads Store.LIDs. That field is nil until
	// sqlstore initializes the device.
	if chat.Server == types.DefaultUserServer {
		if err := s.resolveReady(); err != nil {
			writeErr(w, 503, err)
			return
		}
	}
	canonical := s.resolveChatJID(r.Context(), chat)
	writeJSON(w, 200, map[string]any{
		"session": s.cfg.ID,
		"input":   chat.String(),
		"chat_id": canonical.String(),
		"is_lid":  canonical.Server == types.HiddenUserServer,
	})
}

func (srv *server) lids(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	m, err := srv.store.LIDMappings(r.Context(), s.cfg.ID)
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	writeJSON(w, 200, m)
}

// checkNumbers is the bridge's check_numbers: numbers in (E.164 digits,
// no '+'), per-number exists/JID out, backed by whatsmeow's IsOnWhatsApp
// usync query. The canonical jid on these LID-addressed accounts is the
// @lid form; phone_jid carries the @s.whatsapp.net form when WhatsApp
// returns it, and the learned mapping is mirrored into the gateway LID
// table (whatsmeow itself also persists it in its own LID store).
func (srv *server) checkNumbers(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	var numbers []string
	if r.Method == http.MethodPost {
		var body struct {
			Numbers []string `json:"numbers"`
		}
		if err := decodeJSON(w, r, &body); err != nil {
			writeErr(w, 400, err)
			return
		}
		numbers = body.Numbers
	} else if q := r.URL.Query().Get("numbers"); q != "" {
		numbers = strings.Split(q, ",")
	}
	if len(numbers) == 0 {
		writeErr(w, 400, fmt.Errorf("need numbers"))
		return
	}
	queries := make([]string, 0, len(numbers))
	for _, n := range numbers {
		n = strings.TrimSpace(n)
		n = strings.TrimPrefix(n, "+")
		n = strings.ReplaceAll(n, " ", "")
		if n != "" {
			queries = append(queries, n)
		}
	}
	if len(queries) == 0 {
		writeErr(w, 400, fmt.Errorf("need numbers"))
		return
	}
	if len(queries) > 50 {
		writeErr(w, 400, fmt.Errorf("batch too large: %d numbers (max 50)", len(queries)))
		return
	}
	// whatsmeow's IsOnWhatsApp expects the international format WITH
	// the '+' prefix.
	plus := make([]string, len(queries))
	for i, n := range queries {
		plus[i] = "+" + n
	}
	ctx := r.Context()
	resp, err := s.client.IsOnWhatsApp(ctx, plus)
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	// Response matching is by DIGITS ONLY on both sides: whatsmeow's
	// Query echoes the number as sent ("+15557654321"), while callers
	// here use bare digits — matching on the raw string misses every
	// row and reports real numbers as not on WhatsApp.
	digitsOnly := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, s)
	}
	byQuery := map[string]int{}
	for i := range resp {
		byQuery[digitsOnly(resp[i].Query)] = i
	}
	out := make([]map[string]any, 0, len(queries))
	for _, n := range queries {
		row := map[string]any{"number": n, "exists": false, "jid": nil}
		if i, ok := byQuery[digitsOnly(n)]; ok {
			info := resp[i]
			row["exists"] = info.IsIn
			if info.IsIn && !info.JID.IsEmpty() {
				row["jid"] = info.JID.String()
				s.recordLIDs(ctx, info.JID)
			}
			if !info.PhoneNumber.IsEmpty() {
				row["phone_jid"] = info.PhoneNumber.String()
			}
			if info.VerifiedName != nil && info.VerifiedName.Details.GetVerifiedName() != "" {
				row["verified_name"] = info.VerifiedName.Details.GetVerifiedName()
			}
		}
		out = append(out, row)
	}
	writeJSON(w, 200, map[string]any{"session": s.cfg.ID, "results": out})
}

// messageStatus is the bridge's message_status: the delivery state of
// one outgoing message, from receipts ingested by THIS gateway while
// connected (see StoredMessageStatus for the model and its limits —
// a message read while the gateway was down keeps the last tier seen
// before the outage; WhatsApp does not replay historical receipts).
// The response carries both vocabularies: "status" (sent|delivered|
// read|played) and "status_bridge" (SERVER_ACK|DELIVERY_ACK|READ|
// PLAYED, the bridge's words). A message the gateway sent that has no
// receipt yet reports sent/SERVER_ACK from its send record; an id with
// no record at all is a 404 with found=false.
func (srv *server) messageStatus(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	mid := r.PathValue("mid")
	ctx := r.Context()
	st, err := srv.store.MessageStatus(ctx, s.cfg.ID, mid)
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	msg, merr := srv.store.MessageByID(ctx, s.cfg.ID, mid)
	if merr != nil {
		writeErr(w, 502, merr)
		return
	}
	if st == nil && msg == nil {
		writeJSON(w, 404, map[string]any{"session": s.cfg.ID, "message_id": mid, "found": false,
			"note": "no message or status record for this id on this session"})
		return
	}
	out := map[string]any{
		"session":    s.cfg.ID,
		"message_id": mid,
		"found":      true,
		"note":       "status reflects receipts observed while this gateway is connected; WhatsApp does not replay receipts missed during an outage",
	}
	if msg != nil {
		out["chat_id"] = msg.ChatJID
		out["from_me"] = msg.FromMe
	}
	if st != nil {
		out["chat_id"] = st.ChatJID
		out["status"] = st.Status()
		out["status_bridge"] = st.StatusBridge()
		out["sent_at"] = st.SentAt
		out["delivered_at"] = st.DeliveredAt
		out["read_at"] = st.ReadAt
		out["played_at"] = st.PlayedAt
		out["updated_at"] = st.UpdatedAt
		out["last_receipt_type"] = st.LastReceiptType
	} else {
		// Known message, no status record: an outgoing message in that
		// state was accepted by the server (it is in the read model) but
		// no receipt has been ingested for it.
		out["status"] = "sent"
		out["status_bridge"] = "SERVER_ACK"
		if msg != nil && !msg.FromMe {
			out["status"] = nil
			out["status_bridge"] = nil
			out["note"] = "incoming message: delivery status applies to outgoing messages"
		}
	}
	writeJSON(w, 200, out)
}

// contactRow is one find_contacts row: a named contact from whatsmeow's
// contact store with both JID forms when the account knows them.
type contactRow struct {
	JID         string `json:"jid"` // phone-number form (@s.whatsapp.net) when known
	LID         string `json:"lid,omitempty"`
	Name        string `json:"name"`
	FirstName   string `json:"first_name,omitempty"`
	PushName    string `json:"push_name,omitempty"`
	Business    string `json:"business_name,omitempty"`
	RedactedTel string `json:"redacted_phone,omitempty"`
}

// contacts is the bridge's find_contacts: the whatsmeow contact store
// (names synced from the account's address book), searchable and paged
// so no single response can balloon the way the bridge's unbounded
// version did. Query params mirror the bridge: name_filter (alias q),
// page (default 1), page_size (default 100, max 500); limit/offset are
// accepted as aliases. "count" is the TOTAL contact count in the store
// (the bridge's backward-compatible meaning); "filtered" is the count
// after name_filter; "returned" is this page's size.
func (srv *server) contacts(w http.ResponseWriter, r *http.Request) {
	s := srv.session(w, r)
	if s == nil {
		return
	}
	ctx := r.Context()
	if s.deviceStore() == nil || s.deviceStore().Contacts == nil {
		// A never-saved device has no contact sub-store wired yet
		// (sqlstore assigns it when the device is persisted/loaded).
		writeErr(w, 502, fmt.Errorf("contact store not available for this session (not paired yet?)"))
		return
	}
	all, err := s.client.Store.Contacts.GetAllContacts(ctx)
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	q := r.URL.Query()
	filter := strings.ToLower(strings.TrimSpace(q.Get("name_filter")))
	if filter == "" {
		filter = strings.ToLower(strings.TrimSpace(q.Get("q")))
	}
	lidStore := s.client.Store.LIDs // may be nil on a never-saved device
	rows := make([]contactRow, 0, len(all))
	for jid, info := range all {
		row := contactRow{FirstName: info.FirstName, PushName: info.PushName,
			Business: info.BusinessName, RedactedTel: info.RedactedPhone}
		switch name := info.FullName; {
		case name != "":
			row.Name = name
		case info.PushName != "":
			row.Name = info.PushName
		default:
			row.Name = info.BusinessName
		}
		switch jid.Server {
		case types.HiddenUserServer:
			row.LID = jid.String()
			if lidStore != nil {
				if pn, err := lidStore.GetPNForLID(ctx, jid); err == nil && !pn.IsEmpty() {
					row.JID = pn.String()
				}
			}
		default:
			row.JID = jid.String()
			if lidStore != nil {
				if lid, err := lidStore.GetLIDForPN(ctx, jid); err == nil && !lid.IsEmpty() {
					row.LID = lid.String()
				}
			}
		}
		if filter != "" && !strings.Contains(strings.ToLower(row.Name), filter) &&
			!strings.Contains(strings.ToLower(row.JID), filter) &&
			!strings.Contains(strings.ToLower(row.LID), filter) {
			continue
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		ni, nj := strings.ToLower(rows[i].Name), strings.ToLower(rows[j].Name)
		if ni != nj {
			return ni < nj
		}
		return rows[i].JID < rows[j].JID
	})
	filtered := len(rows)
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	if pageSize <= 0 {
		pageSize, _ = strconv.Atoi(q.Get("limit"))
	}
	if pageSize <= 0 {
		pageSize = 100
	}
	if pageSize > 500 {
		pageSize = 500
	}
	page, _ := strconv.Atoi(q.Get("page"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	if page <= 0 && offset > 0 {
		page = offset/pageSize + 1
	}
	if page <= 0 {
		page = 1
	}
	start := (page - 1) * pageSize
	if offset > 0 {
		start = offset
	}
	if start > filtered {
		start = filtered
	}
	end := start + pageSize
	if end > filtered {
		end = filtered
	}
	pageRows := rows[start:end]
	writeJSON(w, 200, map[string]any{
		"session": s.cfg.ID, "count": len(all), "filtered": filtered,
		"returned": len(pageRows), "page": page, "page_size": pageSize,
		"contacts": pageRows,
	})
}

// webhookPoster mirrors every persisted event to an optional HTTP endpoint
// (the bridge sweep can consume either the webhook or events_since polling).
//
// M-4: delivery runs on a BOUNDED worker pool fed by a buffered queue —
// the old shape spawned one goroutine per event, so a burst plus a slow
// receiver grew goroutines without limit. post() never blocks: a full
// queue drops the event (the events_since feed remains the source of
// truth; the webhook is a mirror). When WEBHOOK_SECRET is configured,
// each post is HMAC-SHA256 signed (X-Webhook-Signature: sha256=<hex>);
// with no secret configured the header is simply absent, so existing
// consumers are unaffected until the owner enables signing.
type webhookPoster struct {
	url    string
	secret string
	queue  chan StoredEvent
}

func newWebhookPoster(url, secret string) *webhookPoster {
	p := &webhookPoster{url: url, secret: secret}
	if url == "" {
		return p
	}
	p.queue = make(chan StoredEvent, 128)
	for i := 0; i < 4; i++ {
		go p.worker()
	}
	return p
}

func (p *webhookPoster) post(e StoredEvent) {
	if p == nil || p.url == "" || p.queue == nil {
		return
	}
	select {
	case p.queue <- e:
	default: // queue full: drop, never block the event path
	}
}

func (p *webhookPoster) worker() {
	client := &http.Client{Timeout: 10 * time.Second}
	for e := range p.queue {
		b, _ := json.Marshal(e)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(b))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			if p.secret != "" {
				mac := hmac.New(sha256.New, []byte(p.secret))
				mac.Write(b)
				req.Header.Set("X-Webhook-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
			}
			resp, err := client.Do(req)
			if err == nil {
				resp.Body.Close()
			}
		}
		cancel()
	}
}
