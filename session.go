package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strings"
	"sync"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/proto/waMmsRetry"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	waLog "go.mau.fi/whatsmeow/util/log"
)

// Session owns exactly ONE whatsmeow client for ONE number.
// Sessions are fully independent: logout/disconnect of one never touches
// another (each has its own *store.Device row in the shared sqlstore
// container, selected by JID — never GetFirstDevice in multi-session code).
type Session struct {
	cfg    SessionConfig
	client *whatsmeow.Client
	store  MsgStore
	hook   *webhookPoster

	pairMu        sync.Mutex
	pairInFlight  bool
	pairExpiresAt time.Time

	tap *appStateTap

	// Media-retry waiters: a media download that hits a server-expired
	// blob (404/410) sends a retry receipt and parks here for the
	// phone's *events.MediaRetry response, keyed by message ID.
	retryMu      sync.Mutex
	retryWaiters map[types.MessageID][]chan *events.MediaRetry
}

func newSession(cfg SessionConfig, device *store.Device, ms MsgStore, hook *webhookPoster, logger waLog.Logger) *Session {
	s := &Session{cfg: cfg, store: ms, hook: hook, tap: newAppStateTap(),
		retryWaiters: map[types.MessageID][]chan *events.MediaRetry{}}
	s.client = whatsmeow.NewClient(device, logger.Sub(cfg.ID))
	// Full syncs must dispatch their decoded mutations as events too:
	// the verification snapshot scan (appstate_ops.go) and read-model
	// reconciliation both consume them. Without this flag whatsmeow
	// silently swallows full-sync events (library default).
	s.client.EmitAppStateEventsOnFullSync = true
	s.client.AddEventHandler(s.handleEvent)
	return s
}

// appStateObservation is one decoded app-state mutation for a chat, seen on
// the inbound patch stream. whatsmeow's appstate processor only produces
// these after the patch has been decrypted AND its LTHash chain validated
// against the stored collection state — so an observation is evidence
// about the ACCOUNT's state, not about our local cache (see VERIFICATION.md).
type appStateObservation struct {
	Seq          uint64 // monotonic tap sequence (H-3b) — never a slice index
	Op           string // delete|archive|pin|clear
	ChatID       string
	Value        bool // archived/pinned state; true for delete/clear
	FromFullSync bool
	At           time.Time
	// MutationAt is WhatsApp's own timestamp for the mutation
	// (evt.Timestamp on the app-state event), as opposed to At, which
	// is when WE observed it. A full-sync snapshot replays mutations
	// with their ORIGINAL timestamps, so Phase C can tell a mutation
	// that predates our send apart from one our send produced
	// (NEW-3, H-3 Phase C residual). Zero when the event carried no
	// timestamp; verification then falls back to the At check alone.
	MutationAt time.Time
}

// appStateClockSkew bounds the accepted difference between WhatsApp's
// mutation timestamp and our local send time in Phase C verification
// (NEW-3): the two clocks are not synchronized, so a mutation stamped
// slightly before sentAt can still be ours — but not one stamped
// minutes or hours earlier.
const appStateClockSkew = 2 * time.Minute

// appStateTap is a bounded in-memory log of appStateObservations. It feeds
// two consumers: post-send verification (did OUR mutation land in the
// account state?) and read-model reconciliation happens directly in
// handleEvent, not via the tap.
type appStateTap struct {
	mu  sync.Mutex
	seq uint64
	obs []appStateObservation
}

func newAppStateTap() *appStateTap { return &appStateTap{} }

func (t *appStateTap) record(o appStateObservation) {
	t.mu.Lock()
	defer t.mu.Unlock()
	o.At = time.Now()
	t.seq++
	o.Seq = t.seq
	t.obs = append(t.obs, o)
	if len(t.obs) > 1024 {
		t.obs = t.obs[len(t.obs)-1024:]
	}
}

// mark returns the current tap SEQUENCE number. Verification snapshots
// a mark before sending and only trusts observations with a higher
// sequence. H-3b: the mark is a monotonic sequence, never a slice
// index — the old index-based mark reset to 0 when the 1024-entry
// buffer trimmed, which let verification scan PRE-send observations
// and "verify" an op with a mutation that predated it.
func (t *appStateTap) mark() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.seq
}

// findSince scans observations recorded after mark for one matching
// (op, chat, value). It rejects observations stamped before sentAt
// (they cannot be evidence of OUR send) and, unless allowFullSync is
// set, full-sync re-emissions (H-3a): a full sync replays HISTORICAL
// mutations, so an incremental-phase match on one would verify an op
// with a mutation that predates it. Phase C passes allowFullSync=true
// with a mark taken at its own start, so it only accepts full-sync
// observations its own snapshot scan produced. Even then, a full-sync
// observation is only evidence when WhatsApp's own mutation timestamp
// is fresh relative to the send (NEW-3): the snapshot carries the
// mutation's original timestamp, so a DeleteChat from long before
// this send — replayed because the chat's state still contains it —
// must not verify a delete that never landed. Observations with no
// mutation timestamp fall back to the local At check alone.
func (t *appStateTap) findSince(mark uint64, op, chatID string, value bool, allowFullSync bool, sentAt time.Time) (appStateObservation, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, o := range t.obs {
		if o.Seq <= mark {
			continue
		}
		if o.At.Before(sentAt) {
			continue
		}
		if o.FromFullSync && !allowFullSync {
			continue
		}
		if allowFullSync && !o.MutationAt.IsZero() && o.MutationAt.Before(sentAt.Add(-appStateClockSkew)) {
			continue
		}
		if o.Op == op && o.ChatID == chatID && o.Value == value {
			return o, true
		}
	}
	return appStateObservation{}, false
}

func (s *Session) ID() string { return s.cfg.ID }

// deviceStore returns the whatsmeow device store, or nil when the
// session or client was never wired. Production sessions always get a
// client from newSession; the nil checks keep HTTP handlers from
// panicking if a Session is only partly constructed.
func (s *Session) deviceStore() *store.Device {
	if s == nil || s.client == nil {
		return nil
	}
	return s.client.Store
}

// lidStore returns the device LID map. sqlstore leaves Device.LIDs nil
// on a never-saved device (NewDevice) and only assigns the container
// map in initializeDevice, which runs when the device is persisted or
// loaded. A logged-out session whose device row was deleted comes back
// after restart as a fresh NewDevice, so LIDs is nil even though the
// client and Store pointers are not.
func (s *Session) lidStore() store.LIDStore {
	dev := s.deviceStore()
	if dev == nil {
		return nil
	}
	return dev.LIDs
}

// resolveReady reports why PN-to-LID resolution cannot run. The resolve
// handler turns this into HTTP 503 instead of touching a nil LID store.
func (s *Session) resolveReady() error {
	if s.deviceStore() == nil {
		return fmt.Errorf("session client is not ready")
	}
	if s.lidStore() == nil {
		return fmt.Errorf("session LID store is not ready (device not paired or not loaded)")
	}
	return nil
}

type connState struct {
	Session   string `json:"session"`
	Phone     string `json:"phone"`
	Connected bool   `json:"connected"`
	LoggedIn  bool   `json:"logged_in"`
	JID       string `json:"jid,omitempty"`
	State     string `json:"state"` // open|connecting|logged_out
}

func (s *Session) state() connState {
	st := connState{Session: s.cfg.ID, Phone: s.cfg.Phone, State: "logged_out"}
	if s.client == nil {
		return st
	}
	st.Connected = s.client.IsConnected()
	st.LoggedIn = s.client.IsLoggedIn()
	if s.client.Store != nil && s.client.Store.ID != nil {
		st.JID = s.client.Store.ID.String()
	}
	switch {
	case st.Connected && st.LoggedIn:
		st.State = "open"
	case st.LoggedIn:
		st.State = "connecting"
	default:
		st.State = "logged_out"
	}
	return st
}

func (s *Session) connect() error { return s.client.Connect() }
func (s *Session) disconnect()    { s.client.Disconnect() }

func (s *Session) logout(ctx context.Context) error {
	// Per-session only: Logout acts on this client's device row.
	err := s.client.Logout(ctx)
	s.clearPairLock()
	return err
}

// clearPairLock releases the pairing single-flight early (H-4): the
// lock is otherwise held for the minted code's whole TTL.
func (s *Session) clearPairLock() {
	s.pairMu.Lock()
	s.pairInFlight = false
	s.pairMu.Unlock()
}

// pairCode mints a pairing code exactly once on the live, unregistered
// socket. PERISHABLE: the code lives ~2 minutes and is bound to this socket;
// re-polling / re-calling PairPhone rotates the ref and kills the code the
// operator is typing. Single-flight: a second call while one is in flight
// is refused, never re-minted. Callers must surface the returned code as the
// first line of their first message — see RUNBOOK.md.
// pairCodeTTL is how long a minted code stays enterable; the
// single-flight lock is held for exactly this window (H-4).
const pairCodeTTL = 2 * time.Minute

func (s *Session) pairCode(ctx context.Context) (string, error) {
	s.pairMu.Lock()
	if s.pairInFlight && time.Now().Before(s.pairExpiresAt) {
		s.pairMu.Unlock()
		return "", fmt.Errorf("pairing already in flight for %s: refusing to rotate the code", s.cfg.ID)
	}
	if s.client.IsLoggedIn() {
		s.pairMu.Unlock()
		return "", fmt.Errorf("session %s is already logged in", s.cfg.ID)
	}
	// H-4: the single-flight is held for the code's whole TTL, NOT
	// released when PairPhone returns — the old defer released it at
	// mint time, so a retry one second later rotated the ref and
	// killed the code the operator was typing. Early release happens
	// only on PairSuccess (handleEvent) or logout; a FAILED mint
	// releases immediately (clearPairLock on the error paths below)
	// so the operator can retry.
	s.pairInFlight = true
	s.pairExpiresAt = time.Now().Add(pairCodeTTL)
	s.pairMu.Unlock()
	if !s.client.IsConnected() {
		// DO NOT use WaitForConnection here: it waits for IsLoggedIn(),
		// which an unregistered device can never satisfy, so it always
		// times out: Connect() succeeds, then WaitForConnection spins the
		// full timeout and PairPhone is never reached. PairPhone's own contract
		// is: Connect, wait for the first *events.QR (here: the first
		// GetQRChannel item), then call PairPhone exactly once.
		// GetQRChannel must be registered BEFORE Connect and only works
		// while the store has no device ID — true here, pairing is the
		// only path that creates one. Its context is detached from the
		// HTTP request so the channel survives the mint response and can
		// observe PairSuccess when the operator enters the code.
		qrCh, qrErr := s.client.GetQRChannel(context.WithoutCancel(ctx))
		if err := s.client.Connect(); err != nil {
			s.clearPairLock()
			return "", fmt.Errorf("connect for pairing: %w", err)
		}
		log.Printf("[%s] pair: socket connecting, waiting for first QR event", s.cfg.ID)
		if qrErr == nil {
			select {
			case item, ok := <-qrCh:
				if !ok {
					s.clearPairLock()
					return "", fmt.Errorf("pairing channel closed before the socket was ready")
				}
				if item.Event == whatsmeow.QRChannelEventError {
					s.clearPairLock()
					return "", fmt.Errorf("pairing socket error: %w", item.Error)
				}
				if item.Event != whatsmeow.QRChannelEventCode {
					s.clearPairLock()
					return "", fmt.Errorf("pairing socket closed before it was ready (event %q)", item.Event)
				}
				log.Printf("[%s] pair: QR event received, socket is up for pairing", s.cfg.ID)
				// Drain the QR channel until whatsmeow closes it
				// (pair success / socket teardown) so its producer
				// never blocks on an unread channel (H-4).
				go func() {
					for range qrCh {
					}
				}()
			case <-time.After(30 * time.Second):
				s.clearPairLock()
				return "", fmt.Errorf("timed out waiting for the pairing socket (no QR event in 30s)")
			case <-ctx.Done():
				s.clearPairLock()
				return "", ctx.Err()
			}
		} else {
			// QR channel unavailable (e.g. the store already carries a
			// device ID from a half-finished pairing): fall back to a
			// bounded TRANSPORT-LEVEL wait — IsConnected only, never
			// IsLoggedIn.
			log.Printf("[%s] pair: QR channel unavailable (%v), waiting on transport only", s.cfg.ID, qrErr)
			for i := 0; i < 60 && !s.client.IsConnected(); i++ {
				time.Sleep(500 * time.Millisecond)
			}
			if !s.client.IsConnected() {
				s.clearPairLock()
				return "", fmt.Errorf("socket did not come up for pairing (transport level, 30s)")
			}
		}
	}
	// PairPhone's display-name argument is NOT free-form: whatsmeow's own
	// doc states it "must be formatted as `Browser (OS)`, and only common
	// browsers/OSes are allowed (the server will validate it and return
	// 400 if it's wrong)". Passing a free-form cfg.DisplayName
	// (e.g. "Example Primary") here kills the mint: the
	// link_code_companion_reg IQ comes back "info query returned status
	// 400: bad-request" in under a second, before any code exists.
	// cfg.DisplayName stays a local human label; the wire value paired
	// with PairClientChrome is the canonical "Chrome (Linux)".
	const pairDisplayName = "Chrome (Linux)"
	code, err := s.client.PairPhone(ctx, s.cfg.Phone, true, whatsmeow.PairClientChrome, pairDisplayName)
	if err != nil {
		s.clearPairLock()
		log.Printf("[%s] pair: PairPhone failed: %v", s.cfg.ID, err)
		return "", err
	}
	log.Printf("[%s] pair: PairPhone succeeded, code minted (value not logged)", s.cfg.ID)
	return code, nil
}

// handleEvent persists messages (incl. history sync), records LID<->PN
// mappings whenever a message carries both forms, and mirrors events to the
// optional webhook. It never touches the device store beyond what whatsmeow
// itself does internally.
func (s *Session) handleEvent(raw any) {
	ctx := context.Background()
	switch evt := raw.(type) {
	case *events.PairSuccess:
		// The operator entered the code: release the pairing
		// single-flight early (H-4; otherwise it expires with the TTL).
		s.clearPairLock()
		log.Printf("[%s] pair success: %s", s.cfg.ID, evt.ID)
	case *events.Message:
		m := extractMessage(s.cfg.ID, evt)
		if err := s.store.PutMessage(ctx, m); err != nil {
			log.Printf("[%s] store message: %v", s.cfg.ID, err)
		}
		s.recordLIDs(ctx, evt.Info.Sender, evt.Info.Chat)
		s.emit(ctx, StoredEvent{SessionID: s.cfg.ID, Kind: "message", ChatJID: m.ChatJID,
			Payload: mustJSON(m), Timestamp: m.Timestamp})
		if evt.UnavailableRequestID != "" {
			// The phone answered a placeholder-resend (unavailable
			// message) request: this event IS the original message,
			// re-served in full. Its row was upserted above; the media
			// merge fills any DownloadableMessage fields the re-served
			// proto carried. This event is the evidence trail for the
			// old-media recovery path.
			log.Printf("[%s] resend response for %s (request %s): type=%s media_key=%t direct_path=%t",
				s.cfg.ID, m.ID, evt.UnavailableRequestID, m.Type, len(m.MediaKey) > 0, m.MediaDirectPath != "")
			s.emit(ctx, StoredEvent{SessionID: s.cfg.ID, Kind: "resend_response", ChatJID: m.ChatJID,
				Payload: mustJSON(map[string]any{
					"request_id": string(evt.UnavailableRequestID), "message_id": m.ID,
					"type": m.Type, "has_media_key": len(m.MediaKey) > 0,
					"has_direct_path": m.MediaDirectPath != "", "has_file_enc_sha256": len(m.MediaFileEncSHA256) > 0,
				}), Timestamp: m.Timestamp})
		}
	case *events.MediaRetry:
		// The phone answered a media-retry receipt (see
		// downloadWithRetry): mirror it to the feed and hand it to any
		// parked download waiter for this message.
		errCode := -1
		if evt.Error != nil {
			errCode = evt.Error.Code
		}
		s.emit(ctx, StoredEvent{SessionID: s.cfg.ID, Kind: "media_retry", ChatJID: evt.ChatID.String(),
			Payload: mustJSON(map[string]any{
				"message_id": string(evt.MessageID), "from_me": evt.FromMe, "error_code": errCode,
			}), Timestamp: evt.Timestamp})
		s.deliverMediaRetry(evt)
	case *events.HistorySync:
		stored, err := s.storeHistorySync(ctx, evt)
		if err != nil {
			log.Printf("[%s] store history sync: %v", s.cfg.ID, err)
		}
		s.emit(ctx, StoredEvent{SessionID: s.cfg.ID, Kind: "history_sync",
			Payload: mustJSON(map[string]any{
				"conversations":   len(evt.Data.GetConversations()),
				"messages_stored": stored,
				"sync_type":       evt.Data.GetSyncType().String(),
				"chunk_order":     evt.Data.GetChunkOrder(),
				"progress":        evt.Data.GetProgress(),
			}), Timestamp: time.Now()})
	case *events.AppStateSyncComplete:
		payload := mustJSON(map[string]any{"name": string(evt.Name), "version": evt.Version})
		s.emit(ctx, StoredEvent{SessionID: s.cfg.ID, Kind: "appstate", Payload: payload, Timestamp: time.Now()})
	// --- Inbound app-state reconciliation ---------------------------------
	// These events are whatsmeow's appstate processor decoding patches
	// from the ACCOUNT (sent by the phone, by another linked device, or echoed back from
	// our own SendAppState), LTHash-validated against the stored
	// collection state. They are the authoritative signal that a chat's
	// state changed; the local read model follows them so a chat deleted
	// or archived ANYWHERE disappears/updates here too. Without these
	// cases the read model only ever learned about our own ops and a
	// phone-side delete left a ghost chat in list_chats forever — the
	// same disease as a stale cached chat list, self-inflicted
	// (see VERIFICATION.md).
	case *events.DeleteChat:
		s.tap.record(appStateObservation{Op: "delete", ChatID: evt.JID.String(), Value: true, FromFullSync: evt.FromFullSync, MutationAt: evt.Timestamp})
		if err := s.store.RemoveChat(ctx, s.cfg.ID, evt.JID.String()); err != nil {
			log.Printf("[%s] reconcile delete %s: %v", s.cfg.ID, evt.JID, err)
		}
		s.emit(ctx, StoredEvent{SessionID: s.cfg.ID, Kind: "appstate", ChatJID: evt.JID.String(),
			Payload: mustJSON(map[string]any{"op": "delete", "from_full_sync": evt.FromFullSync}), Timestamp: time.Now()})
	case *events.ClearChat:
		s.tap.record(appStateObservation{Op: "clear", ChatID: evt.JID.String(), Value: true, FromFullSync: evt.FromFullSync, MutationAt: evt.Timestamp})
		// The chat shell may still exist on the phone (empty); our list is
		// message-derived, so purging the messages is the faithful mirror.
		if err := s.store.RemoveChat(ctx, s.cfg.ID, evt.JID.String()); err != nil {
			log.Printf("[%s] reconcile clear %s: %v", s.cfg.ID, evt.JID, err)
		}
		s.emit(ctx, StoredEvent{SessionID: s.cfg.ID, Kind: "appstate", ChatJID: evt.JID.String(),
			Payload: mustJSON(map[string]any{"op": "clear", "from_full_sync": evt.FromFullSync}), Timestamp: time.Now()})
	case *events.Archive:
		archived := evt.Action.GetArchived()
		s.tap.record(appStateObservation{Op: "archive", ChatID: evt.JID.String(), Value: archived, FromFullSync: evt.FromFullSync, MutationAt: evt.Timestamp})
		if err := s.store.SetChatFlags(ctx, s.cfg.ID, evt.JID.String(), &archived, nil); err != nil {
			log.Printf("[%s] reconcile archive %s: %v", s.cfg.ID, evt.JID, err)
		}
		s.emit(ctx, StoredEvent{SessionID: s.cfg.ID, Kind: "appstate", ChatJID: evt.JID.String(),
			Payload: mustJSON(map[string]any{"op": "archive", "archived": archived, "from_full_sync": evt.FromFullSync}), Timestamp: time.Now()})
	case *events.Pin:
		pinned := evt.Action.GetPinned()
		s.tap.record(appStateObservation{Op: "pin", ChatID: evt.JID.String(), Value: pinned, FromFullSync: evt.FromFullSync, MutationAt: evt.Timestamp})
		if err := s.store.SetChatFlags(ctx, s.cfg.ID, evt.JID.String(), nil, &pinned); err != nil {
			log.Printf("[%s] reconcile pin %s: %v", s.cfg.ID, evt.JID, err)
		}
		s.emit(ctx, StoredEvent{SessionID: s.cfg.ID, Kind: "appstate", ChatJID: evt.JID.String(),
			Payload: mustJSON(map[string]any{"op": "pin", "pinned": pinned, "from_full_sync": evt.FromFullSync}), Timestamp: time.Now()})
	case *events.Receipt:
		s.handleReceipt(ctx, evt)
	case *events.Connected, *events.Disconnected, *events.LoggedOut:
		s.emit(ctx, StoredEvent{SessionID: s.cfg.ID, Kind: "connection",
			Payload: mustJSON(s.state()), Timestamp: time.Now()})
	}
}

// handleReceipt ingests delivery receipts into the per-message status
// store. Every receipt
// is mirrored to the event feed (kind "receipt"); the status store is
// updated only for messages THIS account sent (from_me rows in the read
// model), which is the population message_status answers for. Receipt
// types map to tiers: delivered ("" and "sender") < read ("read",
// "read-self") < played ("played", "played-self"); a higher tier also
// stamps the lower tiers' timestamps (read implies delivered). "retry"
// and "server-error" are feed-only: they carry no delivery progress.
func (s *Session) handleReceipt(ctx context.Context, evt *events.Receipt) {
	var tier int
	switch evt.Type {
	case types.ReceiptTypeDelivered, types.ReceiptTypeSender:
		tier = 1
	case types.ReceiptTypeRead, types.ReceiptTypeReadSelf:
		tier = 2
	case types.ReceiptTypePlayed, types.ReceiptTypePlayedSelf:
		tier = 3
	}
	ids := make([]string, len(evt.MessageIDs))
	for i, id := range evt.MessageIDs {
		ids[i] = string(id)
	}
	s.emit(ctx, StoredEvent{SessionID: s.cfg.ID, Kind: "receipt", ChatJID: evt.Chat.String(),
		Payload: mustJSON(map[string]any{
			"type": string(evt.Type), "message_ids": ids,
			"sender": evt.Sender.String(), "is_from_me": evt.IsFromMe,
		}), Timestamp: evt.Timestamp})
	if tier == 0 {
		return
	}
	ts := evt.Timestamp
	for _, id := range ids {
		msg, err := s.store.MessageByID(ctx, s.cfg.ID, id)
		if err != nil {
			log.Printf("[%s] receipt status lookup %s: %v", s.cfg.ID, id, err)
			continue
		}
		if msg == nil || !msg.FromMe {
			continue
		}
		up := StoredMessageStatus{SessionID: s.cfg.ID, MessageID: id, ChatJID: msg.ChatJID,
			UpdatedAt: time.Now(), LastReceiptType: string(evt.Type)}
		if tier >= 1 {
			up.DeliveredAt = &ts
		}
		if tier >= 2 {
			up.ReadAt = &ts
		}
		if tier >= 3 {
			up.PlayedAt = &ts
		}
		if err := s.store.PutMessageStatus(ctx, up); err != nil {
			log.Printf("[%s] store message status %s: %v", s.cfg.ID, id, err)
		}
	}
}

func (s *Session) recordLIDs(ctx context.Context, jids ...types.JID) {
	lids := s.lidStore()
	if lids == nil || s.store == nil {
		return
	}
	for _, j := range jids {
		if j.Server != types.HiddenUserServer {
			continue
		}
		pn, err := lids.GetPNForLID(ctx, j)
		if err == nil && !pn.IsEmpty() {
			_ = s.store.PutLIDMapping(ctx, s.cfg.ID, j.String(), pn.String())
		}
	}
}

// storeHistorySync expands one already-downloaded history-sync payload
// into read-model message rows. whatsmeow dispatches these payloads once
// (initial bootstrap and on-demand responses); before this expansion the
// gateway counted the conversations and discarded every message, so
// list_chats only reflected live traffic received after pairing. The
// store keys rows by (session, full chat JID, message ID) and upserts,
// so re-processing an overlapping payload or chunk never duplicates a
// row. Conversation PN/LID pairs and payload-wide PN->LID mappings are
// mirrored into the gateway LID table while the payload is at hand.
func (s *Session) storeHistorySync(ctx context.Context, evt *events.HistorySync) (int, error) {
	if evt == nil || evt.Data == nil {
		return 0, nil
	}
	data := evt.Data
	for _, mapping := range data.GetPhoneNumberToLidMappings() {
		if mapping.GetLidJID() != "" && mapping.GetPnJID() != "" {
			// A rejected mapping (invalid shape / conflict, M-2) is
			// logged and skipped — it must not abort the payload's
			// messages with it.
			if err := s.store.PutLIDMapping(ctx, s.cfg.ID, mapping.GetLidJID(), mapping.GetPnJID()); err != nil {
				log.Printf("[%s] history sync lid mapping skipped: %v", s.cfg.ID, err)
			}
		}
	}

	var msgs []StoredMessage
	for _, conv := range data.GetConversations() {
		chat, err := parseChatJID(conv.GetID())
		if err != nil {
			continue
		}
		chatID := chat.String()
		if conv.GetPnJID() != "" && conv.GetLidJID() != "" {
			if err := s.store.PutLIDMapping(ctx, s.cfg.ID, conv.GetLidJID(), conv.GetPnJID()); err != nil {
				log.Printf("[%s] history sync conv lid mapping skipped: %v", s.cfg.ID, err)
			}
		}
		var archived, pinned *bool
		if conv.Archived != nil {
			v := conv.GetArchived()
			archived = &v
		}
		if conv.Pinned != nil {
			v := conv.GetPinned() != 0
			pinned = &v
		}
		if archived != nil || pinned != nil {
			if err := s.store.SetChatFlags(ctx, s.cfg.ID, chatID, archived, pinned); err != nil {
				return 0, err
			}
		}
		var autopsy []map[string]any
		for _, hmsg := range conv.GetMessages() {
			wmi := hmsg.GetMessage()
			if wmi == nil || wmi.GetKey() == nil || wmi.GetKey().GetID() == "" {
				continue
			}
			key := wmi.GetKey()
			msgChatID := chatID
			if remote := key.GetRemoteJID(); remote != "" {
				if remoteJID, err := parseChatJID(remote); err == nil {
					msgChatID = remoteJID.String()
				}
			}
			senderID := key.GetParticipant()
			if senderID == "" {
				senderID = wmi.GetParticipant()
			}
			if senderID == "" && key.GetFromMe() {
				if dev := s.deviceStore(); dev != nil && dev.ID != nil {
					senderID = dev.ID.ToNonAD().String()
				}
			}
			if senderID == "" {
				senderID = msgChatID
			}
			typ, body, mime, mf, rt := classifyMessage(wmi.GetMessage())
			sm := StoredMessage{
				SessionID: s.cfg.ID,
				ChatJID:   msgChatID,
				SenderJID: senderID,
				ID:        key.GetID(),
				Timestamp: time.Unix(int64(wmi.GetMessageTimestamp()), 0),
				FromMe:    key.GetFromMe(),
				Type:      typ,
				Body:      body,
				MediaMIME: mime,
			}
			// History-sync protos carry the full DownloadableMessage
			// fields — persisting them here is also the recovery path
			// for media stored before the media-persistence build.
			mf.applyTo(&sm)
			rt.applyTo(&sm)
			if isMediaType(typ) {
				// Record exactly which downloadable fields the SERVED
				// proto carried for this message — presence and lengths
				// only, never key material — so a recovery failure can
				// be attributed to the served proto vs our pipeline
				// with evidence instead of inference. Capped per
				// conversation to bound event size on bootstrap syncs.
				if len(autopsy) < 500 {
					host := ""
					if u, perr := url.Parse(mf.URL); perr == nil {
						host = u.Host
					}
					autopsy = append(autopsy, map[string]any{
						"id": key.GetID(), "type": typ,
						"has_url": mf.URL != "", "url_host": host,
						"has_direct_path":     mf.DirectPath != "",
						"media_key_len":       len(mf.MediaKey),
						"file_sha256_len":     len(mf.FileSHA256),
						"file_enc_sha256_len": len(mf.FileEncSHA256),
						"file_length":         mf.FileLength,
					})
				}
			}
			msgs = append(msgs, sm)
			if senderJID, err := parseChatJID(senderID); err == nil && senderJID.Server == types.HiddenUserServer {
				s.recordLIDs(ctx, senderJID)
			}
		}
		if len(autopsy) > 0 {
			s.emit(ctx, StoredEvent{SessionID: s.cfg.ID, Kind: "media_autopsy", ChatJID: chatID,
				Payload: mustJSON(map[string]any{
					"sync_type": data.GetSyncType().String(), "entries": autopsy,
				}), Timestamp: time.Now()})
		}
	}
	if err := s.store.PutMessages(ctx, msgs); err != nil {
		return 0, err
	}
	return len(msgs), nil
}

// requestHistory asks the primary device for an on-demand history-sync
// payload: up to count messages immediately before the anchor message.
// The response arrives asynchronously as an *events.HistorySync with
// sync type ON_DEMAND and is expanded into the read model by
// storeHistorySync. This is the backfill path for chats whose initial
// bootstrap payloads were received before the expansion existed (they
// were counted and discarded by the v1 handler) and for any chat whose
// stored rows start later than the account's real history.
func (s *Session) requestHistory(ctx context.Context, chat types.JID, anchorID string, anchorFromMe bool, anchorTS time.Time, count int) (string, error) {
	if count <= 0 {
		count = 50
	}
	if count > 100 {
		count = 100 // M-1: hard cap — an unbounded history request spams the phone
	}
	info := &types.MessageInfo{
		MessageSource: types.MessageSource{Chat: chat, Sender: chat, IsFromMe: anchorFromMe},
		ID:            types.MessageID(anchorID),
		Timestamp:     anchorTS,
	}
	msg := s.client.BuildHistorySyncRequest(info, count)
	resp, err := s.client.SendPeerMessage(ctx, msg)
	if err != nil {
		return "", err
	}
	return string(resp.ID), nil
}

// resendKey identifies one stored message for a placeholder-resend
// (unavailable message) request.
type resendKey struct {
	Chat   types.JID
	Sender types.JID
	ID     string
}

// requestResend asks the primary device to re-send the FULL original
// protos of the given messages (whatsmeow's placeholder-resend peer
// data operation — the same mechanism the library itself uses when a
// message can't be decrypted, retry.go). Each response comes back as a
// normal *events.Message with UnavailableRequestID set to the returned
// request ID, and handleEvent upserts it into the read model — for a
// media message whose original ingest discarded the downloadable
// fields, the re-served proto is a second chance to capture them.
// This is the old-media recovery path for rows whose fields are
// missing: unlike an on-demand history slice (which only serves
// messages BEFORE an anchor and may not include the target at all),
// a resend names the exact message.
func (s *Session) requestResend(ctx context.Context, keys []resendKey) (string, error) {
	if len(keys) == 0 {
		return "", fmt.Errorf("no messages to resend")
	}
	entries := make([]*waE2E.PeerDataOperationRequestMessage_PlaceholderMessageResendRequest, 0, len(keys))
	for _, k := range keys {
		entries = append(entries, &waE2E.PeerDataOperationRequestMessage_PlaceholderMessageResendRequest{
			MessageKey: s.client.BuildMessageKey(k.Chat, k.Sender, types.MessageID(k.ID)),
		})
	}
	msg := &waE2E.Message{ProtocolMessage: &waE2E.ProtocolMessage{
		Type: waE2E.ProtocolMessage_PEER_DATA_OPERATION_REQUEST_MESSAGE.Enum(),
		PeerDataOperationRequestMessage: &waE2E.PeerDataOperationRequestMessage{
			PeerDataOperationRequestType:    waE2E.PeerDataOperationRequestType_PLACEHOLDER_MESSAGE_RESEND.Enum(),
			PlaceholderMessageResendRequest: entries,
		},
	}}
	resp, err := s.client.SendPeerMessage(ctx, msg)
	if err != nil {
		return "", err
	}
	return string(resp.ID), nil
}

// deliverMediaRetry hands a media-retry notification to every parked
// download waiter for that message (non-blocking: a waiter that went
// away must never stall the event loop).
func (s *Session) deliverMediaRetry(evt *events.MediaRetry) {
	s.retryMu.Lock()
	defer s.retryMu.Unlock()
	for _, ch := range s.retryWaiters[evt.MessageID] {
		select {
		case ch <- evt:
		default:
		}
	}
}

func (s *Session) waitMediaRetry(ctx context.Context, id types.MessageID, timeout time.Duration) (*events.MediaRetry, bool) {
	ch := make(chan *events.MediaRetry, 1)
	s.retryMu.Lock()
	s.retryWaiters[id] = append(s.retryWaiters[id], ch)
	s.retryMu.Unlock()
	defer func() {
		s.retryMu.Lock()
		defer s.retryMu.Unlock()
		ws := s.retryWaiters[id]
		for i, c := range ws {
			if c == ch {
				s.retryWaiters[id] = append(ws[:i:i], ws[i+1:]...)
				break
			}
		}
		if len(s.retryWaiters[id]) == 0 {
			delete(s.retryWaiters, id)
		}
	}()
	select {
	case evt := <-ch:
		return evt, true
	case <-ctx.Done():
		return nil, false // H-6: a gone caller must not park this waiter
	case <-time.After(timeout):
		return nil, false
	}
}

// mediaRetryOutcome reports what the media-retry leg of a download did,
// so a caller can tell "server copy gone and the phone says it no
// longer has it either" apart from a plain network failure.
type mediaRetryOutcome struct {
	Attempted        bool   `json:"attempted"`
	InitialError     string `json:"initial_error,omitempty"`
	ReceiptSent      bool   `json:"receipt_sent"`
	NotificationSeen bool   `json:"notification_received"`
	Result           string `json:"result,omitempty"`
	NewDirectPath    bool   `json:"new_direct_path"`
	RetryError       string `json:"retry_download_error,omitempty"`
}

// downloadWithRetry downloads a media message's bytes, and when
// WhatsApp's media servers answer 404/410 (the blob expired server-
// side — the documented history-sync case, see whatsmeow's
// SendMediaRetryReceipt doc) it asks the phone to re-upload the media:
// the retry receipt goes out, the phone's MediaRetry notification
// carries a fresh direct path, the new path is persisted on the row
// (so later downloads skip the retry), and the download is retried
// once with it. Any other download error is returned untouched.
func (s *Session) downloadWithRetry(ctx context.Context, row *StoredMessage, dm whatsmeow.DownloadableMessage, setPath func(string)) ([]byte, *mediaRetryOutcome, error) {
	data, err := s.client.Download(ctx, dm)
	if err == nil {
		return data, nil, nil
	}
	if !errors.Is(err, whatsmeow.ErrMediaDownloadFailedWith404) && !errors.Is(err, whatsmeow.ErrMediaDownloadFailedWith410) {
		return nil, nil, err
	}
	out := &mediaRetryOutcome{Attempted: true, InitialError: err.Error()}
	chat, perr := parseChatJID(row.ChatJID)
	if perr != nil {
		return nil, out, err
	}
	sender, _ := parseChatJID(row.SenderJID)
	info := &types.MessageInfo{
		MessageSource: types.MessageSource{
			Chat: chat, Sender: sender.ToNonAD(),
			IsFromMe: row.FromMe, IsGroup: chat.Server == types.GroupServer,
		},
		ID:        types.MessageID(row.ID),
		Timestamp: row.Timestamp,
	}
	if rerr := s.client.SendMediaRetryReceipt(ctx, info, row.MediaKey); rerr != nil {
		out.Result = "retry receipt send failed: " + rerr.Error()
		return nil, out, err
	}
	out.ReceiptSent = true
	evt, ok := s.waitMediaRetry(ctx, types.MessageID(row.ID), 75*time.Second)
	if !ok {
		out.Result = "no media retry notification within 75s"
		return nil, out, err
	}
	out.NotificationSeen = true
	notif, derr := whatsmeow.DecryptMediaRetryNotification(evt, row.MediaKey)
	if derr != nil {
		out.Result = "decrypt notification: " + derr.Error()
		return nil, out, err
	}
	out.Result = notif.GetResult().String()
	if notif.GetResult() != waMmsRetry.MediaRetryNotification_SUCCESS || notif.GetDirectPath() == "" {
		return nil, out, fmt.Errorf("media retry yielded no new path (result %s)", notif.GetResult().String())
	}
	out.NewDirectPath = true
	setPath(notif.GetDirectPath())
	updated := *row
	updated.MediaDirectPath = notif.GetDirectPath()
	if perr := s.store.PutMessage(ctx, updated); perr != nil {
		log.Printf("[%s] persist retried direct path for %s: %v", s.cfg.ID, row.ID, perr)
	}
	data, err = s.client.Download(ctx, dm)
	if err != nil {
		out.RetryError = err.Error()
		return nil, out, err
	}
	return data, out, nil
}

// resolveChatJID returns the canonical chat JID for a 1:1 contact: the
// LID form when the account knows one (local LID store first, then a
// usync GetUserInfo lookup — which also persists the mapping into
// whatsmeow's store), else the PN form. On LID-migrated accounts the
// account's app state keys 1:1 chats by LID, so app-state ops must be
// addressed to the LID form when it exists; the PN form is a different
// (empty) chat there. The learned mapping is mirrored into the
// gateway's own LID table so /lids can answer it too.
func (s *Session) resolveChatJID(ctx context.Context, pn types.JID) types.JID {
	if pn.Server != types.DefaultUserServer {
		return pn
	}
	// Never dereference a nil client, Store, or LIDs map. The HTTP
	// resolve handler already answers 503 in that state; this guard
	// keeps app-state canonicalization and any other caller from
	// panicking on the same path.
	if lids := s.lidStore(); lids != nil {
		if lid, err := lids.GetLIDForPN(ctx, pn); err == nil && !lid.IsEmpty() {
			if s.store != nil {
				_ = s.store.PutLIDMapping(ctx, s.cfg.ID, lid.String(), pn.String())
			}
			return lid
		}
	}
	if s.client != nil {
		if infos, err := s.client.GetUserInfo(ctx, []types.JID{pn}); err == nil {
			if info, ok := infos[pn]; ok && !info.LID.IsEmpty() {
				if s.store != nil {
					_ = s.store.PutLIDMapping(ctx, s.cfg.ID, info.LID.String(), pn.String())
				}
				return info.LID
			}
		}
	}
	return pn
}

// recordSentText stores a text this gateway itself sent. whatsmeow does
// NOT dispatch events.Message for a client's own SendMessage calls, so
// without this the read model never sees chats the gateway starts: a
// sent text would be delivered but invisible in list_chats. The row is
// keyed by the canonical
// (LID, when known) chat JID, matching how inbound events key it.
func (s *Session) recordSentText(ctx context.Context, chat types.JID, id types.MessageID, ts time.Time, text string) string {
	return s.recordSent(ctx, chat, id, ts, "text", text, "", mediaFields{})
}

// recordSentMedia is recordSentText for media sends: without it an
// image/document/voice note sent by the gateway would be delivered but
// invisible in the gateway's own read model. The
// upload response's downloadable fields ride along so gateway-sent
// media is downloadable through the media endpoint too.
func (s *Session) recordSentMedia(ctx context.Context, chat types.JID, id types.MessageID, ts time.Time, kind, caption, mime string, mf mediaFields) string {
	return s.recordSent(ctx, chat, id, ts, kind, caption, mime, mf)
}

func (s *Session) recordSent(ctx context.Context, chat types.JID, id types.MessageID, ts time.Time, typ, body, mime string, mf mediaFields) string {
	canonical := chat
	if chat.Server == types.DefaultUserServer {
		if lids := s.lidStore(); lids != nil {
			if lid, err := lids.GetLIDForPN(ctx, chat); err == nil && !lid.IsEmpty() {
				canonical = lid
			}
		}
	}
	m := StoredMessage{SessionID: s.cfg.ID, ChatJID: canonical.String(), ID: string(id),
		Timestamp: ts, FromMe: true, Type: typ, Body: body, MediaMIME: mime}
	mf.applyTo(&m)
	if dev := s.deviceStore(); dev != nil && dev.ID != nil {
		m.SenderJID = dev.ID.String()
	}
	if err := s.store.PutMessage(ctx, m); err != nil {
		log.Printf("[%s] store sent message: %v", s.cfg.ID, err)
		return canonical.String()
	}
	// Seed the delivery-status record at tier "sent" (SERVER_ACK);
	// receipts ingested by handleReceipt advance it.
	sentAt := ts
	if err := s.store.PutMessageStatus(ctx, StoredMessageStatus{
		SessionID: s.cfg.ID, MessageID: string(id), ChatJID: canonical.String(),
		SentAt: &sentAt, UpdatedAt: time.Now(), LastReceiptType: "sent",
	}); err != nil {
		log.Printf("[%s] store sent message status: %v", s.cfg.ID, err)
	}
	s.emit(ctx, StoredEvent{SessionID: s.cfg.ID, Kind: "message", ChatJID: m.ChatJID,
		Payload: mustJSON(m), Timestamp: m.Timestamp})
	return canonical.String()
}

func (s *Session) emit(ctx context.Context, e StoredEvent) {
	if err := s.store.PutEvent(ctx, e); err != nil {
		log.Printf("[%s] store event: %v", s.cfg.ID, err)
	}
	if s.hook != nil {
		s.hook.post(e)
	}
}

// mediaFields carries the DownloadableMessage material of a media
// message — everything whatsmeow's client.Download needs to fetch and
// decrypt the blob. Persisted on the StoredMessage row at ingest
// at ingest; without them no media download is possible.
type mediaFields struct {
	URL           string
	DirectPath    string
	MediaKey      []byte
	FileSHA256    []byte
	FileEncSHA256 []byte
	FileLength    uint64
}

func (f mediaFields) applyTo(m *StoredMessage) {
	m.MediaURL = f.URL
	m.MediaDirectPath = f.DirectPath
	m.MediaKey = f.MediaKey
	m.MediaFileSHA256 = f.FileSHA256
	m.MediaFileEncSHA256 = f.FileEncSHA256
	m.MediaFileLength = f.FileLength
}

func extractMessage(sessionID string, evt *events.Message) StoredMessage {
	info := evt.Info
	m := StoredMessage{
		SessionID: sessionID,
		ChatJID:   info.Chat.String(),
		SenderJID: info.Sender.String(),
		ID:        string(info.ID),
		Timestamp: info.Timestamp,
		FromMe:    info.IsFromMe,
		Type:      "other",
	}
	var mf mediaFields
	var rt replyToRef
	m.Type, m.Body, m.MediaMIME, mf, rt = classifyMessage(evt.Message)
	mf.applyTo(&m)
	rt.applyTo(&m)
	return m
}

// replyToRef is the quoted-message linkage of a message: the proto's
// ContextInfo carries the stanza ID of the message being replied to
// and (usually) its sender. classifyMessage extracts it so fetched
// rows can name the message they answered.
type replyToRef struct {
	ID     string
	Sender string
}

func (r replyToRef) applyTo(m *StoredMessage) {
	m.ReplyToID = r.ID
	m.ReplyToSender = r.Sender
}

// contextReplyTo reads the ContextInfo of whichever content type the
// (already unwrapped) message carries. Conversation (plain text) has
// no ContextInfo and can never be a reply.
func contextReplyTo(msg *waE2E.Message) replyToRef {
	var ci *waE2E.ContextInfo
	switch {
	case msg.GetExtendedTextMessage() != nil:
		ci = msg.GetExtendedTextMessage().GetContextInfo()
	case msg.GetImageMessage() != nil:
		ci = msg.GetImageMessage().GetContextInfo()
	case msg.GetVideoMessage() != nil:
		ci = msg.GetVideoMessage().GetContextInfo()
	case msg.GetAudioMessage() != nil:
		ci = msg.GetAudioMessage().GetContextInfo()
	case msg.GetDocumentMessage() != nil:
		ci = msg.GetDocumentMessage().GetContextInfo()
	case msg.GetStickerMessage() != nil:
		ci = msg.GetStickerMessage().GetContextInfo()
	}
	if ci == nil {
		return replyToRef{}
	}
	return replyToRef{ID: ci.GetStanzaID(), Sender: ci.GetParticipant()}
}

// classifyMessage reduces a waE2E message (live or history-sync) to the
// read model's type/body/mime triple plus, for media, the downloadable
// fields of the inner proto — unwrapping the container forms history
// sync uses for messages originally sent from another device or inside
// ephemeral/view-once chats.
func classifyMessage(msg *waE2E.Message) (typ, body, mime string, mf mediaFields, rt replyToRef) {
	for msg != nil {
		if sent := msg.GetDeviceSentMessage(); sent != nil {
			msg = sent.GetMessage()
			continue
		}
		if wrapped := msg.GetEphemeralMessage(); wrapped != nil {
			msg = wrapped.GetMessage()
			continue
		}
		if wrapped := msg.GetViewOnceMessage(); wrapped != nil {
			msg = wrapped.GetMessage()
			continue
		}
		if wrapped := msg.GetViewOnceMessageV2(); wrapped != nil {
			msg = wrapped.GetMessage()
			continue
		}
		if wrapped := msg.GetDocumentWithCaptionMessage(); wrapped != nil {
			msg = wrapped.GetMessage()
			continue
		}
		if wrapped := msg.GetEditedMessage(); wrapped != nil {
			msg = wrapped.GetMessage()
			continue
		}
		if wrapped := msg.GetBotInvokeMessage(); wrapped != nil {
			msg = wrapped.GetMessage()
			continue
		}
		break
	}
	if msg == nil {
		return "other", "", "", mediaFields{}, replyToRef{}
	}
	rt = contextReplyTo(msg)
	switch {
	case msg.GetConversation() != "":
		return "text", msg.GetConversation(), "", mediaFields{}, rt
	case msg.GetExtendedTextMessage() != nil:
		return "text", msg.GetExtendedTextMessage().GetText(), "", mediaFields{}, rt
	case msg.GetImageMessage() != nil:
		m := msg.GetImageMessage()
		return "image", m.GetCaption(), m.GetMimetype(), mediaFields{
			URL: m.GetURL(), DirectPath: m.GetDirectPath(), MediaKey: m.GetMediaKey(),
			FileSHA256: m.GetFileSHA256(), FileEncSHA256: m.GetFileEncSHA256(), FileLength: m.GetFileLength()}, rt
	case msg.GetVideoMessage() != nil:
		m := msg.GetVideoMessage()
		return "video", m.GetCaption(), m.GetMimetype(), mediaFields{
			URL: m.GetURL(), DirectPath: m.GetDirectPath(), MediaKey: m.GetMediaKey(),
			FileSHA256: m.GetFileSHA256(), FileEncSHA256: m.GetFileEncSHA256(), FileLength: m.GetFileLength()}, rt
	case msg.GetAudioMessage() != nil:
		m := msg.GetAudioMessage()
		return "audio", "", m.GetMimetype(), mediaFields{
			URL: m.GetURL(), DirectPath: m.GetDirectPath(), MediaKey: m.GetMediaKey(),
			FileSHA256: m.GetFileSHA256(), FileEncSHA256: m.GetFileEncSHA256(), FileLength: m.GetFileLength()}, rt
	case msg.GetDocumentMessage() != nil:
		m := msg.GetDocumentMessage()
		return "document", m.GetFileName(), m.GetMimetype(), mediaFields{
			URL: m.GetURL(), DirectPath: m.GetDirectPath(), MediaKey: m.GetMediaKey(),
			FileSHA256: m.GetFileSHA256(), FileEncSHA256: m.GetFileEncSHA256(), FileLength: m.GetFileLength()}, rt
	case msg.GetStickerMessage() != nil:
		m := msg.GetStickerMessage()
		return "sticker", "", m.GetMimetype(), mediaFields{
			URL: m.GetURL(), DirectPath: m.GetDirectPath(), MediaKey: m.GetMediaKey(),
			FileSHA256: m.GetFileSHA256(), FileEncSHA256: m.GetFileEncSHA256(), FileLength: m.GetFileLength()}, rt
	default:
		return "other", "", "", mediaFields{}, rt
	}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// parseChatJID accepts a full JID ("...@lid", "...@s.whatsapp.net",
// "...@g.us") or a bare number in full international format (country
// code included, e.g. "15551234567"), normalized to @s.whatsapp.net.
// A bare NATIONAL number (e.g. a 10-digit US number with no country
// code) is REJECTED (M-2): appending @s.whatsapp.net to it would
// silently address a plausible-but-wrong chat.
func parseChatJID(raw string) (types.JID, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return types.JID{}, fmt.Errorf("empty chat id")
	}
	if !strings.Contains(raw, "@") {
		raw = strings.TrimPrefix(raw, "+")
		for _, r := range raw {
			if r < '0' || r > '9' {
				return types.JID{}, fmt.Errorf("invalid chat id %q: not a JID and not a bare international number", raw)
			}
		}
		if len(raw) < 11 {
			return types.JID{}, fmt.Errorf("bare number %q carries no country code: pass a full JID or an international number (country code + number)", raw)
		}
		raw += "@s.whatsapp.net"
	}
	return types.ParseJID(raw)
}
