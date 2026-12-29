package main

// Unit tests for the hardening release. Each test names the finding
// it pins down (H-1, H-2, H-3, M-2, ...).

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	waLog "go.mau.fi/whatsmeow/util/log"
	"google.golang.org/protobuf/proto"
)

// H-1: the gateway refuses to start with an empty API key unless the
// explicit dev bypass is set.
func TestLoadConfigFailsClosedWithoutKey(t *testing.T) {
	t.Setenv("GATEWAY_CONFIG", "")
	t.Setenv("GATEWAY_API_KEY", "")
	t.Setenv("GATEWAY_ALLOW_NO_AUTH", "")
	if _, err := loadConfig(); err == nil {
		t.Fatal("loadConfig succeeded with an empty GATEWAY_API_KEY — auth would fail open")
	}
	t.Setenv("GATEWAY_ALLOW_NO_AUTH", "1")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig with dev bypass: %v", err)
	}
	if !cfg.AllowInsecureNoAuth {
		t.Fatal("dev bypass flag not recorded on the config")
	}
}

// H-1: the auth middleware itself fails closed and accepts only the
// exact bearer token (constant-time compare path).
func TestAuthMiddleware(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})
	run := func(srv *server, header string) int {
		req := httptest.NewRequest(http.MethodGet, "/sessions", nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		rec := httptest.NewRecorder()
		srv.require(RoleRead)(next)(rec, req)
		return rec.Code
	}
	srv := &server{cfg: &Config{APIKey: "test-key-123"}}
	if code := run(srv, ""); code != 401 {
		t.Fatalf("no header: got %d, want 401", code)
	}
	if code := run(srv, "Bearer wrong"); code != 401 {
		t.Fatalf("wrong key: got %d, want 401", code)
	}
	if code := run(srv, "Bearer test-key-1234"); code != 401 {
		t.Fatalf("longer key: got %d, want 401", code)
	}
	if code := run(srv, "Bearer test-key-123"); code != 200 {
		t.Fatalf("correct key: got %d, want 200", code)
	}
	// Empty configured key + no bypass: closed even to a presented key.
	closed := &server{cfg: &Config{}}
	if code := run(closed, "Bearer anything"); code != 401 {
		t.Fatalf("empty key, no bypass: got %d, want 401", code)
	}
	// Empty key + explicit bypass: open (dev only).
	open := &server{cfg: &Config{AllowInsecureNoAuth: true}}
	if code := run(open, ""); code != 200 {
		t.Fatalf("empty key, bypass: got %d, want 200", code)
	}
}

// H-2: no media key material or CDN locators in any serialized
// StoredMessage (message/search responses, event payloads, webhooks).
func TestStoredMessageJSONExcludesMediaFields(t *testing.T) {
	key := []byte("super-secret-media-key-32-bytes!")
	m := StoredMessage{
		SessionID: "s", ChatJID: "1@lid", ID: "ABC", Type: "image",
		MediaURL:           "https://mmg.whatsapp.net/secret-path",
		MediaDirectPath:    "/secret/direct/path",
		MediaKey:           key,
		MediaFileSHA256:    []byte("filehash"),
		MediaFileEncSHA256: []byte("enchash"),
		MediaFileLength:    1234,
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, bad := range []string{
		"media_key", "media_url", "media_direct_path",
		"media_file_sha256", "media_file_enc_sha256",
		"mmg.whatsapp.net", "/secret/direct/path",
		base64.StdEncoding.EncodeToString(key),
		base64.StdEncoding.EncodeToString([]byte("filehash")),
		base64.StdEncoding.EncodeToString([]byte("enchash")),
	} {
		if strings.Contains(s, bad) {
			t.Fatalf("serialized StoredMessage leaks %q: %s", bad, s)
		}
	}
	// The event envelope (StoredEvent payload) is built from the same
	// marshal — assert the payload shape too.
	ev := StoredEvent{SessionID: "s", Kind: "message", Payload: string(b)}
	eb, _ := json.Marshal(ev)
	if strings.Contains(string(eb), "media_key") {
		t.Fatalf("event payload leaks media_key: %s", eb)
	}
}

// H-3a/H-3b: findSince must not verify an op with (a) a full-sync
// re-emission in the incremental phases, (b) an observation stamped
// before the send, or (c) a pre-mark observation that survives a tap
// trim (the old index-mark reset-to-0 aliasing bug).
func TestFindSinceRejectsStaleEvidence(t *testing.T) {
	tap := newAppStateTap()
	chat := "123@lid"
	now := time.Now()

	// A full-sync observation recorded after the mark: rejected in
	// incremental mode, accepted in the phase-C snapshot mode.
	mark := tap.mark()
	tap.record(appStateObservation{Op: "delete", ChatID: chat, Value: true, FromFullSync: true})
	if _, ok := tap.findSince(mark, "delete", chat, true, false, now.Add(-time.Minute)); ok {
		t.Fatal("full-sync observation verified an incremental-phase check (H-3a)")
	}
	if _, ok := tap.findSince(mark, "delete", chat, true, true, now.Add(-time.Minute)); !ok {
		t.Fatal("full-sync observation not accepted in snapshot mode")
	}

	// An observation stamped before the send is not evidence of it.
	mark2 := tap.mark()
	tap.record(appStateObservation{Op: "archive", ChatID: chat, Value: true})
	if _, ok := tap.findSince(mark2, "archive", chat, true, false, now.Add(time.Hour)); ok {
		t.Fatal("pre-send observation verified the op (H-3a timestamp leg)")
	}
	if _, ok := tap.findSince(mark2, "archive", chat, true, false, now.Add(-time.Minute)); !ok {
		t.Fatal("post-send observation was not accepted")
	}

	// Trim aliasing: a matching observation recorded BEFORE the mark
	// must stay invisible after the buffer trims past it.
	tap2 := newAppStateTap()
	for i := 0; i < 1499; i++ {
		tap2.record(appStateObservation{Op: "pin", ChatID: "filler@lid", Value: true})
	}
	tap2.record(appStateObservation{Op: "delete", ChatID: chat, Value: true}) // seq 1500
	mark3 := tap2.mark()
	for i := 0; i < 600; i++ {
		tap2.record(appStateObservation{Op: "pin", ChatID: "filler@lid", Value: true})
	}
	if _, ok := tap2.findSince(mark3, "delete", chat, true, false, time.Time{}); ok {
		t.Fatal("pre-mark observation verified after tap trim (H-3b)")
	}
}

// NEW-3 (H-3 Phase C residual): in snapshot mode, an observation
// whose WhatsApp mutation timestamp predates the send — beyond the
// clock-skew allowance — must NOT verify the op: a full sync replays
// historical mutations with their original timestamps, so a
// DeleteChat from long before a failed new delete would otherwise
// falsely verify it. A fresh mutation timestamp verifies.
func TestFindSinceSnapshotRequiresFreshMutationTimestamp(t *testing.T) {
	tap := newAppStateTap()
	chat := "123@lid"
	sentAt := time.Now()
	mark := tap.mark()

	// Historical delete (an hour before the send), replayed by the
	// snapshot scan: rejected.
	tap.record(appStateObservation{Op: "delete", ChatID: chat, Value: true, FromFullSync: true,
		MutationAt: sentAt.Add(-time.Hour)})
	if _, ok := tap.findSince(mark, "delete", chat, true, true, sentAt); ok {
		t.Fatal("historical mutation timestamp verified a new delete in snapshot mode (NEW-3)")
	}

	// A mutation stamped within the skew window of the send: accepted.
	tap.record(appStateObservation{Op: "delete", ChatID: chat, Value: true, FromFullSync: true,
		MutationAt: sentAt.Add(-appStateClockSkew / 2)})
	if _, ok := tap.findSince(mark, "delete", chat, true, true, sentAt); !ok {
		t.Fatal("fresh mutation timestamp not accepted in snapshot mode (NEW-3)")
	}
}

// M-2: LID mapping validation and conflict rejection.
func TestPutLIDMappingValidation(t *testing.T) {
	ctx := context.Background()
	ms := newMemStore()
	if err := ms.PutLIDMapping(ctx, "s", "123@s.whatsapp.net", "123@s.whatsapp.net"); err == nil {
		t.Fatal("accepted a non-@lid LID value")
	}
	if err := ms.PutLIDMapping(ctx, "s", "123@lid", "123@lid"); err == nil {
		t.Fatal("accepted a non-PN value on the PN side")
	}
	if err := ms.PutLIDMapping(ctx, "s", "123@lid", "123@s.whatsapp.net"); err != nil {
		t.Fatalf("valid mapping rejected: %v", err)
	}
	if err := ms.PutLIDMapping(ctx, "s", "123@lid", "123@s.whatsapp.net"); err != nil {
		t.Fatalf("idempotent re-write rejected: %v", err)
	}
	if err := ms.PutLIDMapping(ctx, "s", "123@lid", "999@s.whatsapp.net"); err == nil {
		t.Fatal("conflicting PN overwrite accepted")
	}
}

// M-2 residual: two distinct @lid entries must never map to the same
// (session, pn) — PN->LID resolution would be ambiguous. The same
// pair re-put is idempotent, and the same PN in another session is a
// separate namespace.
func TestPutLIDMappingPNReuseConflict(t *testing.T) {
	ctx := context.Background()
	ms := newMemStore()
	if err := ms.PutLIDMapping(ctx, "s", "111@lid", "15550001111@s.whatsapp.net"); err != nil {
		t.Fatalf("first mapping rejected: %v", err)
	}
	if err := ms.PutLIDMapping(ctx, "s", "222@lid", "15550001111@s.whatsapp.net"); err == nil {
		t.Fatal("second lid claiming the same PN accepted (M-2 residual)")
	}
	if err := ms.PutLIDMapping(ctx, "s", "111@lid", "15550001111@s.whatsapp.net"); err != nil {
		t.Fatalf("idempotent re-put rejected: %v", err)
	}
	if err := ms.PutLIDMapping(ctx, "other", "222@lid", "15550001111@s.whatsapp.net"); err != nil {
		t.Fatalf("same PN in another session rejected: %v", err)
	}
	// The pure decision function the stores share agrees.
	if _, ok := lidPNConflict(map[string]string{"111@lid": "15550001111@s.whatsapp.net"}, "222@lid", "15550001111@s.whatsapp.net"); !ok {
		t.Fatal("lidPNConflict missed a PN-reuse conflict")
	}
	if _, ok := lidPNConflict(map[string]string{"111@lid": "15550001111@s.whatsapp.net"}, "111@lid", "15550001111@s.whatsapp.net"); ok {
		t.Fatal("lidPNConflict flagged an idempotent re-put")
	}
}

// M-2: bare national numbers are rejected; full international numbers
// and full JIDs pass.
func TestParseChatJID(t *testing.T) {
	if _, err := parseChatJID("2125550147"); err == nil {
		t.Fatal("bare 10-digit national number accepted")
	}
	if _, err := parseChatJID(""); err == nil {
		t.Fatal("empty chat id accepted")
	}
	if _, err := parseChatJID("not-a-number"); err == nil {
		t.Fatal("non-numeric bare id accepted")
	}
	j, err := parseChatJID("15551234567")
	if err != nil || j.String() != "15551234567@s.whatsapp.net" {
		t.Fatalf("international number: %v %v", j, err)
	}
	if j, err = parseChatJID("+15551234567"); err != nil || j.String() != "15551234567@s.whatsapp.net" {
		t.Fatalf("+prefixed number: %v %v", j, err)
	}
	if j, err = parseChatJID("123456789012345@lid"); err != nil || j.String() != "123456789012345@lid" {
		t.Fatalf("@lid JID: %v %v", j, err)
	}
	if j, err = parseChatJID("120363012345678901@g.us"); err != nil || j.String() != "120363012345678901@g.us" {
		t.Fatalf("group JID: %v %v", j, err)
	}
}

// M-4: limit clamping and LIKE escaping.
func TestClampLimitAndEscapeLike(t *testing.T) {
	if got := clampLimit(0, 100); got != 100 {
		t.Fatalf("clampLimit(0) = %d, want 100", got)
	}
	if got := clampLimit(-5, 100); got != 100 {
		t.Fatalf("clampLimit(-5) = %d, want 100", got)
	}
	if got := clampLimit(50, 100); got != 50 {
		t.Fatalf("clampLimit(50) = %d, want 50", got)
	}
	if got := clampLimit(1_000_000, 100); got != maxQueryLimit {
		t.Fatalf("clampLimit(1e6) = %d, want %d", got, maxQueryLimit)
	}
	if got := escapeLike(`50%_x\`); got != `50\%\_x\\` {
		t.Fatalf("escapeLike = %q", got)
	}
}

// M-1: the op gate allows one in-flight call per family, enforces the
// cooldown, and keeps families independent.
func TestAcquireOpGate(t *testing.T) {
	srv := &server{cfg: &Config{}}
	release, _, ok := srv.acquireOp("s1", "resend", time.Minute)
	if !ok {
		t.Fatal("first resend acquire refused")
	}
	if _, _, ok := srv.acquireOp("s1", "resend", time.Minute); ok {
		t.Fatal("second in-flight resend acquire allowed")
	}
	release()
	if _, retry, ok := srv.acquireOp("s1", "resend", time.Minute); ok || retry <= 0 {
		t.Fatal("resend acquire inside cooldown allowed (or no retry hint)")
	}
	rel2, _, ok := srv.acquireOp("s1", "history", time.Minute)
	if !ok {
		t.Fatal("history family blocked by resend cooldown")
	}
	rel2()
	rel3, _, ok := srv.acquireOp("s2", "resend", time.Minute)
	if !ok {
		t.Fatal("other session blocked by s1 resend gate")
	}
	rel3()
}

// H-6: filename sanitization for the media Content-Disposition.
func TestSanitizeFilename(t *testing.T) {
	if got := sanitizeFilename(`3A4C"AA/BB CC`); got != "3A4C_AA_BB_CC" {
		t.Fatalf("sanitizeFilename = %q", got)
	}
	if got := sanitizeFilename("ABC-123_x.y"); got != "ABC-123_x.y" {
		t.Fatalf("sanitizeFilename mangled a safe id: %q", got)
	}
	if got := sanitizeFilename(""); got == "" {
		t.Fatal("sanitizeFilename returned empty")
	}
}

// Reply linkage: reply_to comes out of the proto's ContextInfo —
// classifyMessage must surface it so a stored row can name the
// message it answered.
func TestClassifyExtractsReplyTo(t *testing.T) {
	msg := &waE2E.Message{ExtendedTextMessage: &waE2E.ExtendedTextMessage{
		Text: proto.String("the answer"),
		ContextInfo: &waE2E.ContextInfo{
			StanzaID:    proto.String("3EB0QUOTEDID"),
			Participant: proto.String("15550001111@s.whatsapp.net"),
		},
	}}
	typ, body, _, _, rt := classifyMessage(msg)
	if typ != "text" || body != "the answer" {
		t.Fatalf("classify = (%q, %q)", typ, body)
	}
	if rt.ID != "3EB0QUOTEDID" || rt.Sender != "15550001111@s.whatsapp.net" {
		t.Fatalf("replyTo = %+v", rt)
	}
	// A plain conversation is never a reply.
	_, _, _, _, rt = classifyMessage(&waE2E.Message{Conversation: proto.String("plain")})
	if rt.ID != "" || rt.Sender != "" {
		t.Fatalf("plain conversation replyTo = %+v", rt)
	}
	// And the fields serialize under the public names.
	m := StoredMessage{ID: "X"}
	m.ReplyToID = "3EB0QUOTEDID"
	m.ReplyToSender = "15550001111@s.whatsapp.net"
	b, _ := json.Marshal(m)
	if !strings.Contains(string(b), `"reply_to":"3EB0QUOTEDID"`) ||
		!strings.Contains(string(b), `"reply_to_sender":"15550001111@s.whatsapp.net"`) {
		t.Fatalf("stored message JSON lacks reply fields: %s", b)
	}
}

// The @bot content-less flood is skipped at the store; everything
// else still stores.
func TestSkipReadModelRowBotFlood(t *testing.T) {
	flood := StoredMessage{ChatJID: "123456789012345@bot", Type: "other"}
	if !skipReadModelRow(flood) {
		t.Fatal("bot flood row not skipped")
	}
	keep := []StoredMessage{
		{ChatJID: "123456789012345@bot", Type: "text", Body: "a real bot reply"},
		{ChatJID: "123456789012345@bot", Type: "image", MediaURL: "https://mmg.whatsapp.net/x"},
		{ChatJID: "12345@lid", Type: "other"},
		{ChatJID: "12345@g.us", Type: "other"},
	}
	for i, m := range keep {
		if skipReadModelRow(m) {
			t.Fatalf("keep[%d] wrongly skipped: %+v", i, m)
		}
	}
	// End to end through the mem store: flood in, only real rows land.
	st := newMemStore()
	err := st.PutMessages(context.Background(), []StoredMessage{
		{SessionID: "s", ChatJID: "123456789012345@bot", ID: "F1", Type: "other"},
		{SessionID: "s", ChatJID: "123456789012345@bot", ID: "F2", Type: "other"},
		{SessionID: "s", ChatJID: "123456789012345@bot", ID: "R1", Type: "text", Body: "real"},
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := st.FetchMessages(context.Background(), "s", "123456789012345@bot", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != "R1" {
		t.Fatalf("mem store kept %d rows, want only R1: %+v", len(rows), rows)
	}
}

// GET /sessions/{id}/resolve/{jid} with a phone-number JID reads
// client.Store.LIDs. sqlstore.NewDevice() leaves LIDs nil until the
// device is saved or loaded, so an unpaired or logged-out session
// after a restart panics on that path. The client and Store pointers
// themselves stay non-nil.
func TestResolveDoesNotPanicWhenLIDStoreNil(t *testing.T) {
	device := &store.Device{}
	if device.LIDs != nil {
		t.Fatal("fixture is wrong: expected a nil LID store")
	}
	cli := whatsmeow.NewClient(device, waLog.Noop)
	if cli == nil || cli.Store == nil {
		t.Fatal("fixture is wrong: client and Store should be non-nil")
	}
	ms := newMemStore()
	sess := &Session{
		cfg:    SessionConfig{ID: "test-session", Phone: "15550001111"},
		client: cli,
		store:  ms,
	}
	srv := &server{
		cfg:      &Config{AllowInsecureNoAuth: true},
		sessions: map[string]*Session{"test-session": sess},
		store:    ms,
	}

	req := httptest.NewRequest(http.MethodGet, "/sessions/test-session/resolve/15550002222@s.whatsapp.net", nil)
	rec := httptest.NewRecorder()
	defer func() {
		if recov := recover(); recov != nil {
			t.Fatalf("GET /resolve panicked: %v", recov)
		}
	}()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d body %s, want 503", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not JSON: %v (%s)", err, rec.Body.String())
	}
	errMsg, _ := body["error"].(string)
	if errMsg == "" {
		t.Fatalf("503 body missing error: %s", rec.Body.String())
	}
}

func TestResolveLIDInputDoesNotNeedLIDStore(t *testing.T) {
	_, srv := newResolveTestServer(&store.Device{})
	req := httptest.NewRequest(http.MethodGet, "/sessions/test-session/resolve/123456789012345@lid", nil)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s, want 200", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["chat_id"] != "123456789012345@lid" || body["is_lid"] != true {
		t.Fatalf("lid resolve changed: %s", rec.Body.String())
	}
}

func TestResolveReturnsMappedLIDWhenStoreReady(t *testing.T) {
	device := &store.Device{LIDs: stubLIDStore{
		pn:  "15550002222",
		lid: "123456789012345",
	}}
	_, srv := newResolveTestServer(device)
	req := httptest.NewRequest(http.MethodGet, "/sessions/test-session/resolve/15550002222@s.whatsapp.net", nil)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s, want 200", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["chat_id"] != "123456789012345@lid" || body["is_lid"] != true {
		t.Fatalf("mapped resolve = %s", rec.Body.String())
	}
}

func TestResolveFallsBackToPNWhenDisconnectedAndUnmapped(t *testing.T) {
	device := &store.Device{LIDs: stubLIDStore{}}
	_, srv := newResolveTestServer(device)
	req := httptest.NewRequest(http.MethodGet, "/sessions/test-session/resolve/15550002222@s.whatsapp.net", nil)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s, want 200", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["chat_id"] != "15550002222@s.whatsapp.net" || body["is_lid"] != false {
		t.Fatalf("unmapped resolve = %s", rec.Body.String())
	}
}

func TestAppStateHealthDoesNotPanicWhenAppStateNil(t *testing.T) {
	_, srv := newResolveTestServer(&store.Device{})
	req := httptest.NewRequest(http.MethodGet, "/sessions/test-session/appstate_health", nil)
	rec := httptest.NewRecorder()
	defer func() {
		if recov := recover(); recov != nil {
			t.Fatalf("GET /appstate_health panicked: %v", recov)
		}
	}()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d body %s, want 503", rec.Code, rec.Body.String())
	}
}

func TestRecordLIDsDoesNotPanicWhenLIDStoreNil(t *testing.T) {
	sess, _ := newResolveTestServer(&store.Device{})
	defer func() {
		if recov := recover(); recov != nil {
			t.Fatalf("recordLIDs panicked: %v", recov)
		}
	}()
	sess.recordLIDs(context.Background(), mustParseJID(t, "123456789012345@lid"))
}

func newResolveTestServer(device *store.Device) (*Session, *server) {
	cli := whatsmeow.NewClient(device, waLog.Noop)
	ms := newMemStore()
	sess := &Session{
		cfg:    SessionConfig{ID: "test-session", Phone: "15550001111"},
		client: cli,
		store:  ms,
	}
	srv := &server{
		cfg:      &Config{AllowInsecureNoAuth: true},
		sessions: map[string]*Session{"test-session": sess},
		store:    ms,
	}
	return sess, srv
}

func mustParseJID(t *testing.T, raw string) types.JID {
	t.Helper()
	j, err := parseChatJID(raw)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

// stubLIDStore is a tiny in-memory LID map for resolve tests. Empty
// pn/lid means "no mapping", matching a disconnected paired session
// whose local store has not learned this contact yet.
type stubLIDStore struct {
	pn  string
	lid string
}

func (s stubLIDStore) PutManyLIDMappings(context.Context, []store.LIDMapping) error {
	return nil
}
func (s stubLIDStore) PutLIDMapping(context.Context, types.JID, types.JID) error { return nil }
func (s stubLIDStore) GetPNForLID(_ context.Context, lid types.JID) (types.JID, error) {
	if s.lid != "" && lid.User == s.lid {
		return types.JID{User: s.pn, Server: types.DefaultUserServer}, nil
	}
	return types.JID{}, nil
}
func (s stubLIDStore) GetLIDForPN(_ context.Context, pn types.JID) (types.JID, error) {
	if s.pn != "" && pn.User == s.pn {
		return types.JID{User: s.lid, Server: types.HiddenUserServer}, nil
	}
	return types.JID{}, nil
}
func (s stubLIDStore) GetManyLIDsForPNs(context.Context, []types.JID) (map[types.JID]types.JID, error) {
	return nil, nil
}
