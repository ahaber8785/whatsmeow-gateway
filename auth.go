package main

import (
	"context"
	"crypto/subtle"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// ---------- auth principal ----------

type principalKind string

const (
	principalGlobal principalKind = "global"
	principalScoped principalKind = "scoped"
	principalNoAuth principalKind = "noauth"
)

type authPrincipal struct {
	kind     principalKind
	tokenID  string
	name     string
	role     TokenRole
	sessions []string
}

func (p *authPrincipal) allowsSession(sessionID string) bool {
	for _, s := range p.sessions {
		if s == "*" || s == sessionID {
			return true
		}
	}
	return false
}

type principalContextKey struct{}

func principalFrom(r *http.Request) *authPrincipal {
	if p, ok := r.Context().Value(principalContextKey{}).(*authPrincipal); ok {
		return p
	}
	return nil
}

// authenticate resolves the Authorization header to a principal.
// The legacy global key (while enabled) is an implicit admin/*
// principal; scoped wmgw_ tokens are looked up by public id and
// verified against the stored SHA-256 hash in constant time.
func (srv *server) authenticate(r *http.Request) (*authPrincipal, bool) {
	if srv.cfg.AllowInsecureNoAuth && srv.cfg.APIKey == "" {
		return &authPrincipal{kind: principalNoAuth, name: "noauth-dev", role: RoleAdmin, sessions: []string{"*"}}, true
	}
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return nil, false
	}
	raw := strings.TrimPrefix(header, "Bearer ")

	// Scoped tokens are tried by shape first: a wmgw_ value is never
	// the global key.
	if id, secret, ok := parseAPIToken(raw); ok {
		if srv.tokens == nil {
			return nil, false
		}
		tok, err := srv.tokens.TokenByID(r.Context(), id)
		if err != nil || tok == nil || !tok.activeAt(time.Now()) || !tokenSecretMatches(tok, secret) {
			return nil, false
		}
		srv.touchToken(tok.ID)
		return &authPrincipal{kind: principalScoped, tokenID: tok.ID, name: tok.Name, role: tok.Role, sessions: tok.Sessions}, true
	}

	if srv.cfg.DisableGlobalKey || srv.cfg.APIKey == "" {
		return nil, false
	}
	want := srv.cfg.APIKey
	if len(raw) != len(want) || subtle.ConstantTimeCompare([]byte(raw), []byte(want)) != 1 {
		return nil, false
	}
	return &authPrincipal{kind: principalGlobal, name: "global-key", role: RoleAdmin, sessions: []string{"*"}}, true
}

// touchToken updates last_used_at at most once a minute per token so
// the audit field stays useful without a DB write per request.
func (srv *server) touchToken(id string) {
	srv.tokenTouchMu.Lock()
	if srv.tokenTouch == nil {
		srv.tokenTouch = map[string]time.Time{}
	}
	if time.Since(srv.tokenTouch[id]) < time.Minute {
		srv.tokenTouchMu.Unlock()
		return
	}
	srv.tokenTouch[id] = time.Now()
	srv.tokenTouchMu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.tokens.TouchToken(ctx, id, time.Now())
	}()
}

// require is the route middleware: authenticate, enforce the minimum
// role, and enforce session scope on per-session routes. A route's
// classification lives at its registration (handlers.go routes());
// anything unregistered does not exist, and token administration is
// registered admin-only — new surface fails closed by construction.
func (srv *server) require(minRole TokenRole) func(http.HandlerFunc) http.HandlerFunc {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			p, ok := srv.authenticate(r)
			if !ok {
				writeJSON(w, 401, map[string]any{"error": "unauthorized"})
				return
			}
			if p.role.level() < minRole.level() {
				writeJSON(w, 403, map[string]any{"error": "forbidden: requires " + string(minRole) + " role"})
				return
			}
			// Session scope applies to per-session routes only. The
			// {id} on /admin/tokens/{id} is a TOKEN id, not a session —
			// scoping it as a session would lock every non-"*" admin
			// token out of token administration (found live in the
			// phase-2 probe, 2026-12-21).
			if id := r.PathValue("id"); id != "" && strings.HasPrefix(r.URL.Path, "/sessions/") && !p.allowsSession(id) {
				writeJSON(w, 403, map[string]any{"error": "forbidden: token is not scoped to session " + id})
				return
			}
			next(w, r.WithContext(context.WithValue(r.Context(), principalContextKey{}, p)))
		}
	}
}

// ---------- token administration (admin role only) ----------

type tokenIssueRequest struct {
	Name      string     `json:"name"`
	Role      TokenRole  `json:"role"`
	Sessions  []string   `json:"sessions"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

func (srv *server) validateTokenSessions(sessions []string) error {
	for _, s := range sessions {
		if s == "*" {
			continue
		}
		if _, ok := srv.sessions[s]; !ok {
			return fmt.Errorf("unknown session %q", s)
		}
	}
	return nil
}

func (srv *server) issueToken(w http.ResponseWriter, r *http.Request) {
	if srv.tokens == nil {
		writeErr(w, 503, fmt.Errorf("token store unavailable"))
		return
	}
	var body tokenIssueRequest
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, 400, err)
		return
	}
	if err := srv.validateTokenSessions(body.Sessions); err != nil {
		writeErr(w, 400, err)
		return
	}
	raw, tok, err := generateAPIToken(body.Name, body.Role, body.Sessions, body.ExpiresAt)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	if err := srv.tokens.CreateToken(r.Context(), tok); err != nil {
		writeErr(w, 502, err)
		return
	}
	// The plaintext is returned exactly once, here. It is never
	// logged and never stored server-side (only its hash is).
	writeJSON(w, 201, map[string]any{
		"token": raw, "id": tok.ID, "name": tok.Name, "role": tok.Role,
		"sessions": tok.Sessions, "created_at": tok.CreatedAt, "expires_at": tok.ExpiresAt,
	})
}

func (srv *server) listTokens(w http.ResponseWriter, r *http.Request) {
	if srv.tokens == nil {
		writeErr(w, 503, fmt.Errorf("token store unavailable"))
		return
	}
	toks, err := srv.tokens.ListTokens(r.Context())
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	out := make([]map[string]any, 0, len(toks))
	for _, t := range toks {
		out = append(out, map[string]any{
			"id": t.ID, "name": t.Name, "role": t.Role, "sessions": t.Sessions,
			"created_at": t.CreatedAt, "expires_at": t.ExpiresAt,
			"revoked_at": t.RevokedAt, "last_used_at": t.LastUsedAt,
		})
	}
	writeJSON(w, 200, out)
}

func (srv *server) revokeToken(w http.ResponseWriter, r *http.Request) {
	if srv.tokens == nil {
		writeErr(w, 503, fmt.Errorf("token store unavailable"))
		return
	}
	id := r.PathValue("id")
	revoked, err := srv.tokens.RevokeToken(r.Context(), id, time.Now())
	if err != nil {
		writeErr(w, 502, err)
		return
	}
	if !revoked {
		writeErr(w, 404, fmt.Errorf("token not found or already revoked"))
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "revoked": true})
}

// ---------- operator CLI (box-side break glass) ----------

// runTokenCommand implements `whatsmeow-gateway token issue|list|revoke`.
// It talks only to the message store's token table, so it works with
// no HTTP credential at all — the recovery path if every token is lost
// and the global key has been retired.
func runTokenCommand(cfg *Config, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: token issue|list|revoke")
	}
	if cfg.MsgDBURL == "" {
		return fmt.Errorf("MSG_DB_URL is required for token administration")
	}
	ms, err := newPGStore(cfg.MsgDBURL)
	if err != nil {
		return err
	}
	defer ms.Close()
	ts, err := newTokenStore(ms)
	if err != nil {
		return err
	}
	ctx := context.Background()
	switch args[0] {
	case "issue":
		fs := flag.NewFlagSet("token issue", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		name := fs.String("name", "", "consumer name")
		role := fs.String("role", "", "read|write|admin")
		sessions := fs.String("sessions", "", "comma-separated session ids or *")
		expiresDays := fs.Int("expires-days", 0, "expiry in days (0 = no expiry)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var sess []string
		for _, s := range strings.Split(*sessions, ",") {
			if s = strings.TrimSpace(s); s != "" {
				sess = append(sess, s)
			}
		}
		for _, s := range sess {
			if s == "*" {
				continue
			}
			found := false
			for _, sc := range cfg.Sessions {
				if sc.ID == s {
					found = true
				}
			}
			if !found {
				return fmt.Errorf("unknown session %q", s)
			}
		}
		var expires *time.Time
		if *expiresDays > 0 {
			v := time.Now().Add(time.Duration(*expiresDays) * 24 * time.Hour).UTC()
			expires = &v
		}
		raw, tok, err := generateAPIToken(*name, TokenRole(*role), sess, expires)
		if err != nil {
			return err
		}
		if err := ts.CreateToken(ctx, tok); err != nil {
			return err
		}
		// The caller captures TOKEN= and stores it; it is printed
		// exactly once, by this command, on purpose.
		fmt.Fprintf(os.Stdout, "TOKEN=%s\nID=%s\nNAME=%s\nROLE=%s\nSESSIONS=%s\n", raw, tok.ID, tok.Name, tok.Role, strings.Join(tok.Sessions, ","))
		return nil
	case "list":
		toks, err := ts.ListTokens(ctx)
		if err != nil {
			return err
		}
		for _, t := range toks {
			fmt.Fprintf(os.Stdout, "%s\t%s\t%s\t%s\trevoked=%v\n", t.ID, t.Name, t.Role, strings.Join(t.Sessions, ","), t.RevokedAt != nil)
		}
		return nil
	case "revoke":
		fs := flag.NewFlagSet("token revoke", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		id := fs.String("id", "", "token public id")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		revoked, err := ts.RevokeToken(ctx, *id, time.Now())
		if err != nil {
			return err
		}
		if !revoked {
			return fmt.Errorf("token not found or already revoked")
		}
		fmt.Fprintf(os.Stdout, "REVOKED=%s\n", *id)
		return nil
	default:
		return fmt.Errorf("usage: token issue|list|revoke")
	}
}
