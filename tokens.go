package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Scoped API tokens replace the single all-powerful GATEWAY_API_KEY.
//
// A token has the form wmgw_<public-id>_<secret>. The public id is safe
// to log and is the database lookup key. Only the SHA-256 hash of the
// high-entropy secret is stored. Roles are ordered: read < write <
// admin. Sessions is an explicit allow-list; "*" means every configured
// session. The legacy global key remains an implicit admin/* principal
// until GATEWAY_DISABLE_GLOBAL_KEY=1 retires it in phase 3.

type TokenRole string

const (
	RoleRead  TokenRole = "read"
	RoleWrite TokenRole = "write"
	RoleAdmin TokenRole = "admin"
)

func (r TokenRole) level() int {
	switch r {
	case RoleRead:
		return 1
	case RoleWrite:
		return 2
	case RoleAdmin:
		return 3
	default:
		return 0
	}
}

func validTokenRole(r TokenRole) bool { return r.level() > 0 }

type APIToken struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Role       TokenRole  `json:"role"`
	Sessions   []string   `json:"sessions"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`

	secretHash []byte
}

func (t *APIToken) allowsSession(sessionID string) bool {
	for _, s := range t.Sessions {
		if s == "*" || s == sessionID {
			return true
		}
	}
	return false
}

func (t *APIToken) activeAt(now time.Time) bool {
	if t == nil || t.RevokedAt != nil {
		return false
	}
	if t.ExpiresAt != nil && !now.Before(*t.ExpiresAt) {
		return false
	}
	return true
}

type TokenStore interface {
	CreateToken(ctx context.Context, token *APIToken) error
	TokenByID(ctx context.Context, id string) (*APIToken, error)
	ListTokens(ctx context.Context) ([]*APIToken, error)
	RevokeToken(ctx context.Context, id string, at time.Time) (bool, error)
	TouchToken(ctx context.Context, id string, at time.Time) error
	Close() error
}

func generateAPIToken(name string, role TokenRole, sessions []string, expiresAt *time.Time) (string, *APIToken, error) {
	if strings.TrimSpace(name) == "" {
		return "", nil, fmt.Errorf("token name is required")
	}
	if !validTokenRole(role) {
		return "", nil, fmt.Errorf("invalid token role %q", role)
	}
	if len(sessions) == 0 {
		return "", nil, fmt.Errorf("token needs at least one session (or *)")
	}
	idBytes := make([]byte, 8)
	if _, err := rand.Read(idBytes); err != nil {
		return "", nil, err
	}
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		return "", nil, err
	}
	id := hex.EncodeToString(idBytes)
	secret := base64.RawURLEncoding.EncodeToString(secretBytes)
	sum := sha256.Sum256([]byte(secret))
	tok := &APIToken{
		ID: id, Name: strings.TrimSpace(name), Role: role,
		Sessions: append([]string(nil), sessions...), CreatedAt: time.Now().UTC(),
		ExpiresAt: expiresAt, secretHash: append([]byte(nil), sum[:]...),
	}
	return "wmgw_" + id + "_" + secret, tok, nil
}

func parseAPIToken(raw string) (id, secret string, ok bool) {
	if !strings.HasPrefix(raw, "wmgw_") {
		return "", "", false
	}
	rest := strings.TrimPrefix(raw, "wmgw_")
	id, secret, found := strings.Cut(rest, "_")
	if !found || len(id) != 16 || len(secret) < 32 {
		return "", "", false
	}
	if _, err := hex.DecodeString(id); err != nil {
		return "", "", false
	}
	return id, secret, true
}

func tokenSecretMatches(tok *APIToken, secret string) bool {
	if tok == nil || len(tok.secretHash) != sha256.Size {
		return false
	}
	sum := sha256.Sum256([]byte(secret))
	return subtle.ConstantTimeCompare(tok.secretHash, sum[:]) == 1
}

// ---------- token store factory ----------

func newTokenStore(ms MsgStore) (TokenStore, error) {
	switch s := ms.(type) {
	case *pgStore:
		ts := &pgTokenStore{db: s.db}
		if err := ts.init(context.Background()); err != nil {
			return nil, err
		}
		return ts, nil
	case *memStore:
		return newMemTokenStore(), nil
	default:
		// Unknown store implementations (tests) get an in-memory token
		// store. Production uses pgStore above.
		return newMemTokenStore(), nil
	}
}

// ---------- in-memory token store (dev/tests) ----------

type memTokenStore struct {
	mu     sync.RWMutex
	tokens map[string]*APIToken
}

func newMemTokenStore() *memTokenStore {
	return &memTokenStore{tokens: map[string]*APIToken{}}
}

func cloneToken(t *APIToken) *APIToken {
	if t == nil {
		return nil
	}
	cp := *t
	cp.Sessions = append([]string(nil), t.Sessions...)
	cp.secretHash = append([]byte(nil), t.secretHash...)
	if t.ExpiresAt != nil {
		v := *t.ExpiresAt
		cp.ExpiresAt = &v
	}
	if t.RevokedAt != nil {
		v := *t.RevokedAt
		cp.RevokedAt = &v
	}
	if t.LastUsedAt != nil {
		v := *t.LastUsedAt
		cp.LastUsedAt = &v
	}
	return &cp
}

func (s *memTokenStore) CreateToken(_ context.Context, token *APIToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.tokens[token.ID]; exists {
		return fmt.Errorf("token id already exists")
	}
	s.tokens[token.ID] = cloneToken(token)
	return nil
}

func (s *memTokenStore) TokenByID(_ context.Context, id string) (*APIToken, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneToken(s.tokens[id]), nil
}

func (s *memTokenStore) ListTokens(_ context.Context) ([]*APIToken, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*APIToken, 0, len(s.tokens))
	for _, t := range s.tokens {
		out = append(out, cloneToken(t))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (s *memTokenStore) RevokeToken(_ context.Context, id string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tokens[id]
	if t == nil || t.RevokedAt != nil {
		return false, nil
	}
	v := at
	t.RevokedAt = &v
	return true, nil
}

func (s *memTokenStore) TouchToken(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t := s.tokens[id]; t != nil {
		v := at
		t.LastUsedAt = &v
	}
	return nil
}

func (s *memTokenStore) Close() error { return nil }

// ---------- Postgres token store ----------

const apiTokenSchema = `
CREATE TABLE IF NOT EXISTS wm_api_tokens (
  id text PRIMARY KEY,
  name text NOT NULL,
  secret_hash bytea NOT NULL,
  role text NOT NULL,
  sessions text NOT NULL,
  created_at timestamptz NOT NULL,
  expires_at timestamptz,
  revoked_at timestamptz,
  last_used_at timestamptz
);`

type pgTokenStore struct{ db *sql.DB }

func (s *pgTokenStore) init(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, apiTokenSchema)
	if err != nil {
		return fmt.Errorf("api token schema: %w", err)
	}
	return nil
}

func encodeSessions(sessions []string) string {
	return strings.Join(sessions, ",")
}

func decodeSessions(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func scanToken(row interface{ Scan(...any) error }) (*APIToken, error) {
	var t APIToken
	var role, sessions string
	if err := row.Scan(&t.ID, &t.Name, &t.secretHash, &role, &sessions,
		&t.CreatedAt, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	t.Role = TokenRole(role)
	t.Sessions = decodeSessions(sessions)
	return &t, nil
}

const tokenCols = `id,name,secret_hash,role,sessions,created_at,expires_at,revoked_at,last_used_at`

func (s *pgTokenStore) CreateToken(ctx context.Context, token *APIToken) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO wm_api_tokens (`+tokenCols+`)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		token.ID, token.Name, token.secretHash, string(token.Role), encodeSessions(token.Sessions),
		token.CreatedAt, token.ExpiresAt, token.RevokedAt, token.LastUsedAt)
	return err
}

func (s *pgTokenStore) TokenByID(ctx context.Context, id string) (*APIToken, error) {
	return scanToken(s.db.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM wm_api_tokens WHERE id=$1`, id))
}

func (s *pgTokenStore) ListTokens(ctx context.Context) ([]*APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+tokenCols+` FROM wm_api_tokens ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*APIToken
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *pgTokenStore) RevokeToken(ctx context.Context, id string, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE wm_api_tokens SET revoked_at=$2 WHERE id=$1 AND revoked_at IS NULL`, id, at)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *pgTokenStore) TouchToken(ctx context.Context, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE wm_api_tokens SET last_used_at=$2 WHERE id=$1`, id, at)
	return err
}

func (s *pgTokenStore) Close() error { return nil }
