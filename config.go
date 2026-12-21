package main

import (
	"encoding/json"
	"fmt"
	"os"
)

// SessionConfig is one WhatsApp number. Sessions are config-driven ONLY:
// adding a third number is a config entry, never a code change.
type SessionConfig struct {
	ID          string `json:"id"`           // session id, e.g. "primary"
	Phone       string `json:"phone"`        // digits with country code, e.g. "15551234567"
	DisplayName string `json:"display_name"` // local human label ONLY — never sent to WhatsApp: PairPhone validates its display argument as `Browser (OS)` and 400s anything else (see session.go pairCode)
}

type Config struct {
	ListenAddr string `json:"listen_addr"` // default ":8080"
	// DeviceDBURL is used EXCLUSIVELY by whatsmeow's upstream sqlstore
	// (device identity, Signal sessions, app-state sync keys/versions).
	// Nothing else in this service may read or write those tables.
	DeviceDBURL   string `json:"device_db_url"`
	DeviceDialect string `json:"device_dialect"` // "postgres" (prod) or "sqlite3" (local dev only)
	// MsgDBURL backs OUR OWN chats/messages/events tables. Separate database
	// from the device store so a bug here can never corrupt key material.
	MsgDBURL string `json:"msg_db_url"` // empty = in-memory store (dev/tests)
	APIKey   string `json:"-"`          // from GATEWAY_API_KEY env only, never from file
	// DisableGlobalKey retires the legacy global key (scoped-token
	// phase 3): scoped tokens keep working, the global key is refused.
	// Set GATEWAY_DISABLE_GLOBAL_KEY=1 only after every client has
	// been moved to a scoped token and verified.
	DisableGlobalKey bool            `json:"-"`
	Sessions         []SessionConfig `json:"sessions"`
	WebhookURL       string          `json:"webhook_url"` // optional: POST every persisted event here
	WebhookSecret    string          `json:"-"`           // WEBHOOK_SECRET env only; HMAC-signs webhook posts when set
	// AllowInsecureNoAuth is the explicit dev-only escape hatch for
	// H-1: without it the gateway REFUSES TO START when GATEWAY_API_KEY
	// is empty. Loopback dev only; loudly logged at startup.
	AllowInsecureNoAuth bool `json:"-"`
}

func loadConfig() (*Config, error) {
	cfg := &Config{
		ListenAddr:    ":8080",
		DeviceDialect: "postgres",
		Sessions: []SessionConfig{
			{ID: "primary", Phone: "15551234567", DisplayName: "Example Primary"},
			{ID: "secondary", Phone: "15557654321", DisplayName: "Example Secondary"},
			// Third slot by design: add an entry here or in the config file.
		},
	}
	if path := os.Getenv("GATEWAY_CONFIG"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config: %w", err)
		}
		if err := json.Unmarshal(b, cfg); err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
	}
	if v := os.Getenv("GATEWAY_LISTEN"); v != "" {
		cfg.ListenAddr = v
	}
	if v := os.Getenv("DEVICE_DB_URL"); v != "" {
		cfg.DeviceDBURL = v
	}
	if v := os.Getenv("DEVICE_DIALECT"); v != "" {
		cfg.DeviceDialect = v
	}
	if v := os.Getenv("MSG_DB_URL"); v != "" {
		cfg.MsgDBURL = v
	}
	if v := os.Getenv("WEBHOOK_URL"); v != "" {
		cfg.WebhookURL = v
	}
	cfg.DisableGlobalKey = os.Getenv("GATEWAY_DISABLE_GLOBAL_KEY") == "1"
	cfg.APIKey = os.Getenv("GATEWAY_API_KEY")
	cfg.WebhookSecret = os.Getenv("WEBHOOK_SECRET")
	cfg.AllowInsecureNoAuth = os.Getenv("GATEWAY_ALLOW_NO_AUTH") == "1"
	if cfg.APIKey == "" && !cfg.AllowInsecureNoAuth && !cfg.DisableGlobalKey {
		return nil, fmt.Errorf("GATEWAY_API_KEY is empty: refusing to start with an unauthenticated API (GATEWAY_ALLOW_NO_AUTH=1 is a loopback-dev-only bypass)")
	}
	if len(cfg.Sessions) == 0 {
		return nil, fmt.Errorf("no sessions configured")
	}
	seen := map[string]bool{}
	for _, s := range cfg.Sessions {
		if s.ID == "" || s.Phone == "" {
			return nil, fmt.Errorf("every session needs id and phone")
		}
		if seen[s.ID] {
			return nil, fmt.Errorf("duplicate session id %q", s.ID)
		}
		seen[s.ID] = true
	}
	return cfg, nil
}
