// whatsmeow-gateway: a custom multi-number WhatsApp gateway.
//
// Foundation decisions (see README.md / RUNBOOK.md):
//   - Library: go.mau.fi/whatsmeow directly. No server framework — WAHA-GOWS,
//     Evolution Go and mautrix all leave delete/archive app-state ops
//     unwired; whatsmeow's appstate package has the builders, we wire them.
//   - Device store: whatsmeow's UPSTREAM sqlstore only. No custom adapter
//     may re-serialize key material (Evolution PR #2595 corrupted app-state
//     sync keys exactly that way). Byte-exact round-trip is sqlstore's job.
//   - Pairing: in place, in this process, by pairing code. Never transplant
//     credentials from a probe client — that is what froze app-state on the
//     Evolution/Baileys stack.
//   - One client per number; sessions are independent by construction.
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/store/sqlstore"
	"go.mau.fi/whatsmeow/types"
	waLog "go.mau.fi/whatsmeow/util/log"

	_ "github.com/lib/pq"
	_ "github.com/mattn/go-sqlite3" // local dev device store only
)

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if len(os.Args) > 1 && os.Args[1] == "token" {
		// Operator CLI for scoped-token administration (issue / list /
		// revoke) — the break-glass path that works without any HTTP
		// credential. It touches only the message store.
		if err := runTokenCommand(cfg, os.Args[2:]); err != nil {
			log.Fatalf("token: %v", err)
		}
		return
	}
	if cfg.AllowInsecureNoAuth {
		log.Printf("WARNING: GATEWAY_ALLOW_NO_AUTH=1 — API authentication is DISABLED (H-1 dev bypass). Never run this way outside loopback dev.")
	}
	ctx := context.Background()
	logger := waLog.Stdout("gateway", "INFO", true)

	if cfg.DeviceDBURL == "" {
		log.Fatalf("DEVICE_DB_URL is required (whatsmeow sqlstore); refusing to run with ephemeral keys")
	}
	// Upstream sqlstore, upstream migrations, nothing in between.
	container, err := sqlstore.New(ctx, cfg.DeviceDialect, cfg.DeviceDBURL, logger.Sub("store"))
	if err != nil {
		log.Fatalf("sqlstore: %v", err)
	}
	if err := container.Upgrade(ctx); err != nil {
		log.Fatalf("sqlstore upgrade: %v", err)
	}
	defer container.Close()

	var ms MsgStore
	if cfg.MsgDBURL != "" {
		ms, err = newPGStore(cfg.MsgDBURL)
		if err != nil {
			log.Fatalf("msg store: %v", err)
		}
		log.Printf("message store: postgres")
	} else {
		ms = newMemStore()
		log.Printf("message store: in-memory (dev only — reads will not survive restart)")
	}
	defer ms.Close()

	tokenStore, err := newTokenStore(ms)
	if err != nil {
		log.Fatalf("token store: %v", err)
	}

	hook := newWebhookPoster(cfg.WebhookURL, cfg.WebhookSecret)
	sessions := make(map[string]*Session, len(cfg.Sessions))
	for _, sc := range cfg.Sessions {
		device, err := deviceFor(ctx, container, sc)
		if err != nil {
			log.Fatalf("session %s: %v", sc.ID, err)
		}
		s := newSession(sc, device, ms, hook, logger)
		sessions[sc.ID] = s
		if device.ID != nil {
			// Already paired: reconnect in place. Unpaired sessions stay
			// down until an operator mints a pairing code (RUNBOOK).
			if err := s.connect(); err != nil {
				log.Printf("[%s] connect: %v", sc.ID, err)
			}
		} else {
			log.Printf("[%s] not paired yet — waiting for operator pairing (see RUNBOOK)", sc.ID)
		}
	}

	srv := &server{cfg: cfg, sessions: sessions, store: ms, tokens: tokenStore}
	// Server timeouts (M-4): header/body reads are tightly bounded;
	// the write deadline is generous because a media download may
	// legitimately park on a phone re-upload (75s) before writing.
	httpSrv := &http.Server{Addr: cfg.ListenAddr, Handler: srv.routes(),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 120 * time.Second,
		WriteTimeout: 300 * time.Second, IdleTimeout: 120 * time.Second}
	go func() {
		log.Printf("listening on %s (%d sessions)", cfg.ListenAddr, len(sessions))
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	for _, s := range sessions {
		s.disconnect() // disconnect only — never Logout on shutdown
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
}

// deviceFor returns the existing device row for a session's phone number, or
// a fresh (unpaired) device. A fresh device gets paired in place by THIS
// process.
//
// Matching is by the JID's USER PART (the bare number), never by exact JID:
// a paired device is stored under its full AD-JID, number + device slot
// (e.g. 15551234567:11@s.whatsapp.net), so GetDevice with the device-less
// JID (15551234567@s.whatsapp.net) MISSES the row. With exact-JID matching,
// after a restart the gateway reports "not paired yet" and sits logged_out
// while the intact device row sits in whatsmeow_device — pairing appears
// to work only because the in-memory device object is carried in-process
// from mint to pair-success.
// Per-session isolation is preserved: only rows whose user part equals
// THIS session's configured phone can match.
func deviceFor(ctx context.Context, container *sqlstore.Container, sc SessionConfig) (*store.Device, error) {
	devices, err := container.GetAllDevices(ctx)
	if err != nil {
		return nil, fmt.Errorf("list stored devices: %w", err)
	}
	var match *store.Device
	for _, dev := range devices {
		if dev.ID == nil || dev.ID.Server != types.DefaultUserServer || dev.ID.User != sc.Phone {
			continue
		}
		if match != nil {
			// One socket per number, ever: a second row for the same
			// number is an anomaly — keep the first, surface it loudly.
			log.Printf("[%s] WARNING: multiple stored devices for %s (keeping %s, ignoring %s)", sc.ID, sc.Phone, match.ID, dev.ID)
			continue
		}
		match = dev
	}
	if match != nil {
		return match, nil
	}
	return container.NewDevice(), nil
}
