package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func seedToken(t *testing.T, store TokenStore, name string, role TokenRole, sessions []string, expires *time.Time) string {
	t.Helper()
	raw, tok, err := generateAPIToken(name, role, sessions, expires)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateToken(context.Background(), tok); err != nil {
		t.Fatal(err)
	}
	return raw
}

func callRequire(srv *server, minRole TokenRole, method, target, sessionID, bearer string) int {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	if sessionID != "" && target == "/x" {
		target = "/sessions/" + sessionID + "/x" // realistic per-session route shape
	}
	req := httptest.NewRequest(method, target, nil)
	if sessionID != "" {
		req.SetPathValue("id", sessionID)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	srv.require(minRole)(next)(rec, req)
	return rec.Code
}

// Scoped tokens: role enforcement (read cannot write, write cannot
// delete) and per-session scoping (a token never touches a session
// outside its allow-list), with the global key live alongside.
func TestScopedTokenRolesAndSessionScope(t *testing.T) {
	store := newMemTokenStore()
	srv := &server{cfg: &Config{APIKey: "global-key"}, tokens: store}
	readTok := seedToken(t, store, "reader", RoleRead, []string{"primary"}, nil)
	writeTok := seedToken(t, store, "writer", RoleWrite, []string{"secondary"}, nil)
	adminTok := seedToken(t, store, "admin", RoleAdmin, []string{"*"}, nil)

	cases := []struct {
		name    string
		minRole TokenRole
		method  string
		session string
		bearer  string
		want    int
	}{
		{"read own session", RoleRead, "GET", "primary", readTok, 200},
		{"read other session blocked", RoleRead, "GET", "secondary", readTok, 403},
		{"read cannot write", RoleWrite, "POST", "primary", readTok, 403},
		{"write own session", RoleWrite, "POST", "secondary", writeTok, 200},
		{"write other session blocked", RoleWrite, "POST", "primary", writeTok, 403},
		{"write cannot delete (admin route)", RoleAdmin, "DELETE", "secondary", writeTok, 403},
		{"admin delete any session", RoleAdmin, "DELETE", "secondary", adminTok, 200},
		{"admin pair-code route", RoleAdmin, "POST", "primary", adminTok, 200},
		{"global key still admin", RoleAdmin, "DELETE", "secondary", "global-key", 200},
		{"wrong scoped secret", RoleRead, "GET", "primary", readTok + "x", 401},
		{"no header", RoleRead, "GET", "primary", "", 401},
	}
	for _, c := range cases {
		if got := callRequire(srv, c.minRole, c.method, "/x", c.session, c.bearer); got != c.want {
			t.Fatalf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

// Regression (phase-2 live probe): the {id} on /admin/tokens/{id} is
// a token id, not a session id — a session-scoped admin token must
// still be able to administer tokens.
func TestAdminTokenRouteNotSessionScoped(t *testing.T) {
	store := newMemTokenStore()
	srv := &server{cfg: &Config{APIKey: "global-key"}, tokens: store}
	adminTok := seedToken(t, store, "scoped-admin", RoleAdmin, []string{"primary"}, nil)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	req := httptest.NewRequest("DELETE", "/admin/tokens/0123456789abcdef", nil)
	req.SetPathValue("id", "0123456789abcdef")
	req.Header.Set("Authorization", "Bearer "+adminTok)
	rec := httptest.NewRecorder()
	srv.require(RoleAdmin)(next)(rec, req)
	if rec.Code != 200 {
		t.Fatalf("scoped admin on /admin/tokens/{id}: got %d, want 200", rec.Code)
	}
}

// Revoked and expired tokens are refused; the hash check rejects a
// token whose id exists but whose secret does not match.
func TestScopedTokenRevokedAndExpired(t *testing.T) {
	store := newMemTokenStore()
	srv := &server{cfg: &Config{APIKey: "global-key"}, tokens: store}
	raw, tok, err := generateAPIToken("temp", RoleRead, []string{"*"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateToken(context.Background(), tok); err != nil {
		t.Fatal(err)
	}
	if got := callRequire(srv, RoleRead, "GET", "/x", "primary", raw); got != 200 {
		t.Fatalf("fresh token: got %d, want 200", got)
	}
	if _, err := store.RevokeToken(context.Background(), tok.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := callRequire(srv, RoleRead, "GET", "/x", "primary", raw); got != 401 {
		t.Fatalf("revoked token: got %d, want 401", got)
	}
	past := time.Now().Add(-time.Hour)
	expired := seedToken(t, store, "expired", RoleRead, []string{"*"}, &past)
	if got := callRequire(srv, RoleRead, "GET", "/x", "primary", expired); got != 401 {
		t.Fatalf("expired token: got %d, want 401", got)
	}
}

// Phase 3: with the global key disabled, it is refused (401) while
// scoped tokens keep working — the retirement proof in miniature.
func TestGlobalKeyRetirement(t *testing.T) {
	store := newMemTokenStore()
	srv := &server{cfg: &Config{APIKey: "global-key", DisableGlobalKey: true}, tokens: store}
	adminTok := seedToken(t, store, "admin", RoleAdmin, []string{"*"}, nil)
	if got := callRequire(srv, RoleRead, "GET", "/x", "primary", "global-key"); got != 401 {
		t.Fatalf("retired global key: got %d, want 401", got)
	}
	if got := callRequire(srv, RoleAdmin, "DELETE", "/x", "secondary", adminTok); got != 200 {
		t.Fatalf("scoped admin after retirement: got %d, want 200", got)
	}
	// Config: a disabled global key may also be absent from the env.
	t.Setenv("GATEWAY_CONFIG", "")
	t.Setenv("GATEWAY_API_KEY", "")
	t.Setenv("GATEWAY_ALLOW_NO_AUTH", "")
	t.Setenv("GATEWAY_DISABLE_GLOBAL_KEY", "1")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig with retired (absent) global key: %v", err)
	}
	if !cfg.DisableGlobalKey {
		t.Fatal("DisableGlobalKey not parsed")
	}
}

// Token administration over HTTP: admin-only, the plaintext comes
// back exactly once, and listings never carry secret material.
func TestTokenAdminEndpoints(t *testing.T) {
	store := newMemTokenStore()
	srv := &server{cfg: &Config{APIKey: "global-key"}, tokens: store,
		sessions: map[string]*Session{"primary": nil, "secondary": nil}}
	readTok := seedToken(t, store, "reader", RoleRead, []string{"*"}, nil)

	issue := func(bearer, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/admin/tokens", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		rec := httptest.NewRecorder()
		srv.require(RoleAdmin)(srv.issueToken)(rec, req)
		return rec
	}
	if rec := issue(readTok, `{"name":"x","role":"read","sessions":["*"]}`); rec.Code != 403 {
		t.Fatalf("read token issuing tokens: got %d, want 403", rec.Code)
	}
	rec := issue("global-key", `{"name":"connector","role":"admin","sessions":["primary","secondary"]}`)
	if rec.Code != 201 {
		t.Fatalf("admin issue: got %d (%s)", rec.Code, rec.Body.String())
	}
	var issued struct {
		Token string `json:"token"`
		ID    string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil || issued.Token == "" || issued.ID == "" {
		t.Fatalf("issue response missing one-time token: %v %s", err, rec.Body.String())
	}
	if got := callRequire(srv, RoleAdmin, "DELETE", "/x", "secondary", issued.Token); got != 200 {
		t.Fatalf("issued token does not authenticate: got %d", got)
	}
	// Listing shows metadata only.
	req := httptest.NewRequest("GET", "/admin/tokens", nil)
	req.Header.Set("Authorization", "Bearer global-key")
	lrec := httptest.NewRecorder()
	srv.require(RoleAdmin)(srv.listTokens)(lrec, req)
	if lrec.Code != 200 {
		t.Fatalf("list tokens: got %d", lrec.Code)
	}
	if strings.Contains(lrec.Body.String(), issued.Token) || strings.Contains(lrec.Body.String(), "secret_hash") {
		t.Fatalf("token listing leaks secret material: %s", lrec.Body.String())
	}
	// Revocation through the endpoint kills the token.
	req = httptest.NewRequest("DELETE", "/admin/tokens/"+issued.ID, nil)
	req.SetPathValue("id", issued.ID)
	req.Header.Set("Authorization", "Bearer global-key")
	rrec := httptest.NewRecorder()
	srv.require(RoleAdmin)(srv.revokeToken)(rrec, req)
	if rrec.Code != 200 {
		t.Fatalf("revoke: got %d (%s)", rrec.Code, rrec.Body.String())
	}
	if got := callRequire(srv, RoleAdmin, "DELETE", "/x", "secondary", issued.Token); got != 401 {
		t.Fatalf("revoked issued token: got %d, want 401", got)
	}
	// Unknown sessions are refused at issuance.
	if rec := issue("global-key", `{"name":"x","role":"read","sessions":["nope"]}`); rec.Code != 400 {
		t.Fatalf("issue with unknown session: got %d, want 400", rec.Code)
	}
}
