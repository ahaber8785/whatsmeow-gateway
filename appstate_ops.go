package main

import (
	"context"
	"fmt"
	"time"

	"go.mau.fi/whatsmeow/appstate"
	"go.mau.fi/whatsmeow/proto/waCommon"
	"go.mau.fi/whatsmeow/types"
)

// App-state ops (delete / archive / pin) are wired straight from whatsmeow's
// appstate builders — the surface no maintained server (WAHA-GOWS,
// Evolution Go, mautrix) exposes. Collections: delete+mute live in
// regular_high, archive+pin in regular_low.
//
// VERIFICATION RULE (see VERIFICATION.md for the full design): a nil error
// from SendAppState is NOT proof, and neither is the collection version
// advancing — the version is collection-global, so ANY mutation (the user
// archiving a different chat on the phone) advances it; that was v1's
// criterion and it is a false-positive risk of the same family as a
// cached chat list that can neither confirm nor deny a delete.
// verified=true now requires evidence about THIS
// chat's resulting state in the ACCOUNT's app state, from whatsmeow's
// LTHash-validated patch stream:
//   - mutation_echo: the decoded patch stream produced this op's mutation
//     for this chat after our send (SendAppState's own resync echoes it), or
//   - chat_settings: the processor-maintained whatsmeow_chat_settings row
//     (archive/pin only) reads back as the target state, or
//   - snapshot: a full-sync snapshot scan found the mutation in the
//     account's current collection state.
// version_before/version_after are still reported, as auxiliary evidence
// only. Callers must treat verified=false as "unknown — check the phone",
// never as success.

type appStateResult struct {
	Session       string            `json:"session"`
	ChatID        string            `json:"chat_id"`
	Op            string            `json:"op"`
	Collection    string            `json:"collection"`
	Sent          bool              `json:"sent"`
	Verified      bool              `json:"verified"`
	VerifyMethod  string            `json:"verify_method,omitempty"` // mutation_echo|chat_settings|snapshot
	VersionBefore uint64            `json:"version_before"`
	VersionAfter  uint64            `json:"version_after"`
	StateAfter    *chatAccountState `json:"state_after,omitempty"` // archive/pin only; delete has no settings row
	Note          string            `json:"note,omitempty"`
}

// chatAccountState is a chat's state as decoded from the account's app
// state by whatsmeow's processor (whatsmeow_chat_settings), as opposed to
// our message-row cache. Found=false means no patch has ever set state for
// this chat (all defaults) — distinguishable from an explicit false.
type chatAccountState struct {
	Found      bool       `json:"found"`
	Archived   bool       `json:"archived"`
	Pinned     bool       `json:"pinned"`
	MutedUntil *time.Time `json:"muted_until,omitempty"`
	Source     string     `json:"source"` // always "app_state"
}

func (s *Session) chatSettings(ctx context.Context, chat types.JID) (*chatAccountState, error) {
	dev := s.deviceStore()
	if dev == nil || dev.ChatSettings == nil {
		return nil, fmt.Errorf("chat settings store unavailable")
	}
	cs, err := dev.ChatSettings.GetChatSettings(ctx, chat)
	if err != nil {
		return nil, err
	}
	out := &chatAccountState{Found: cs.Found, Archived: cs.Archived, Pinned: cs.Pinned, Source: "app_state"}
	if !cs.MutedUntil.IsZero() {
		mu := cs.MutedUntil
		out.MutedUntil = &mu
	}
	return out, nil
}

func (s *Session) appStateVersion(ctx context.Context, name appstate.WAPatchName) (uint64, error) {
	dev := s.deviceStore()
	if dev == nil || dev.AppState == nil {
		return 0, fmt.Errorf("app state store unavailable")
	}
	v, _, err := dev.AppState.GetAppStateVersion(ctx, string(name))
	return v, err
}

// verifyTarget names the account-state fact an op must prove: for archive
// and pin, the chat's flag must read back as Target; for delete, a
// deleteChat mutation for the chat must appear in the decoded patch stream
// (deletion has no settings row — the mutation IS the state).
type verifyTarget struct {
	op     string // delete|archive|pin — matches appStateObservation.Op
	target bool   // desired flag value for archive/pin; unused for delete
}

// sendAndVerify is the single funnel for all app-state writes.
func (s *Session) sendAndVerify(ctx context.Context, chat types.JID, op string, patch appstate.PatchInfo, vt verifyTarget) (*appStateResult, error) {
	res := &appStateResult{Session: s.cfg.ID, ChatID: chat.String(), Op: op, Collection: string(patch.Type)}
	before, err := s.appStateVersion(ctx, patch.Type)
	if err != nil {
		return nil, fmt.Errorf("read %s version before %s: %w", patch.Type, op, err)
	}
	res.VersionBefore = before
	mark := s.tap.mark()
	sentAt := time.Now()
	if err := s.client.SendAppState(ctx, patch); err != nil {
		return res, fmt.Errorf("send app-state %s: %w", op, err)
	}
	res.Sent = true
	// SendAppState has already triggered a resync of this collection and
	// dispatches the resulting (decoded, hash-validated) mutations as
	// events in a goroutine; awaitTargetState polls for OUR chat's
	// resulting state, then escalates to an explicit incremental fetch
	// and finally a full-sync snapshot scan.
	res.Verified, res.VerifyMethod = s.awaitTargetState(ctx, patch.Type, chat, vt, mark, sentAt)
	if after, err := s.appStateVersion(ctx, patch.Type); err == nil {
		res.VersionAfter = after
	}
	if vt.op == "archive" || vt.op == "pin" {
		if cs, err := s.chatSettings(ctx, chat); err == nil {
			res.StateAfter = cs
		}
	}
	if !res.Verified {
		res.Note = "sent, but this chat's resulting state was NOT confirmed in the account's app state (no mutation echo, no settings read-back, snapshot scan negative) — treat as unknown, check the phone"
	}
	return res, nil
}

// awaitTargetState polls for target-state evidence in three phases:
// A) the echo of SendAppState's internal resync, B) one explicit
// incremental FetchAppState, C) a full-sync snapshot scan. Returns the
// method that produced the evidence (phase C reports "snapshot").
//
// Hardening (red-team H-3a/H-3d): phases A/B accept only
// incremental observations recorded after the send — a full-sync
// re-emission is HISTORICAL and would verify an op with a mutation
// that predates it. Phase C deliberately runs a full sync, so it takes
// a FRESH mark at its own start and accepts full-sync observations
// from its own scan window only. The false direction (unarchive /
// unpin) no longer corroborates via collection-global version movement
// (any unrelated mutation advanced it — the v1 weakness); it verifies
// via the mutation echo or the chat's own settings read-back.
func (s *Session) awaitTargetState(ctx context.Context, name appstate.WAPatchName, chat types.JID, vt verifyTarget, mark uint64, sentAt time.Time) (bool, string) {
	check := func(mk uint64, allowFullSync bool) func() (bool, string) {
		return func() (bool, string) {
			if _, ok := s.tap.findSince(mk, vt.op, chat.String(), vt.target, allowFullSync, sentAt); ok {
				return true, "mutation_echo"
			}
			if vt.op == "archive" || vt.op == "pin" {
				if cs, err := s.chatSettings(ctx, chat); err == nil && cs.Found {
					got := cs.Archived
					if vt.op == "pin" {
						got = cs.Pinned
					}
					// The settings row is THIS chat's state as decoded
					// from the account's app state: reading the target
					// value back verifies the resulting STATE in both
					// directions. (For a no-op unarchive/unpin the state
					// may predate our send — chat_settings verifies the
					// state, the mutation echo verifies the op; see
					// VERIFICATION.md.)
					if got == vt.target {
						return true, "chat_settings"
					}
				}
			}
			return false, ""
		}
	}
	poll := func(d time.Duration, checkFn func() (bool, string)) (bool, string) {
		deadline := time.Now().Add(d)
		for {
			if ok, m := checkFn(); ok {
				return true, m
			}
			if time.Now().After(deadline) || ctx.Err() != nil {
				return false, ""
			}
			time.Sleep(400 * time.Millisecond)
		}
	}
	if ok, m := poll(12*time.Second, check(mark, false)); ok {
		return true, m
	}
	// Phase B: force one incremental fetch in case the background resync
	// raced or was rate-limited.
	if err := s.client.FetchAppState(ctx, name, false, false); err == nil {
		if ok, m := poll(5*time.Second, check(mark, false)); ok {
			return true, m
		}
	}
	// Phase C: full-sync snapshot scan — re-downloads the collection's
	// current state from the server and (EmitAppStateEventsOnFullSync is
	// on) dispatches every mutation in it. If our mutation is part of
	// the account state, it appears here. The fresh mark scopes the
	// scan to observations THIS fetch produced, and findSince
	// additionally requires the mutation's own WhatsApp timestamp to
	// be fresh relative to sentAt (NEW-3): the snapshot also replays
	// HISTORICAL mutations with their original timestamps, and one of
	// those must never verify a send that did not land.
	markC := s.tap.mark()
	if err := s.client.FetchAppState(ctx, name, true, false); err == nil {
		if ok, _ := poll(5*time.Second, check(markC, true)); ok {
			return true, "snapshot"
		}
	}
	return false, ""
}

func (s *Session) lastMessageKey(ctx context.Context, chat types.JID) (time.Time, *waCommon.MessageKey) {
	last, err := s.store.LastMessage(ctx, s.cfg.ID, chat.String())
	if err != nil || last == nil {
		return time.Time{}, nil
	}
	return last.Timestamp, &waCommon.MessageKey{
		RemoteJID: new(chat.String()),
		FromMe:    new(last.FromMe),
		ID:        new(last.ID),
	}
}

// deleteChat: BuildDeleteChat (regular_high). Groups are NOT refused here —
// policy (who may delete what) belongs in the consumer layer above; this
// gateway is transport. After a verified delete the local read-model copy
// is purged so list_chats cannot resurrect it from stored message rows.
func (s *Session) deleteChat(ctx context.Context, chat types.JID) (*appStateResult, error) {
	ts, key := s.lastMessageKey(ctx, chat)
	res, err := s.sendAndVerify(ctx, chat, "delete_chat", appstate.BuildDeleteChat(chat, ts, key, false),
		verifyTarget{op: "delete", target: true})
	if err != nil {
		return res, err
	}
	if res.Verified {
		if rerr := s.store.RemoveChat(ctx, s.cfg.ID, chat.String()); rerr != nil {
			res.Note = "deleted on account, local purge failed: " + rerr.Error()
		}
	}
	return res, nil
}

func (s *Session) archiveChat(ctx context.Context, chat types.JID, archive bool) (*appStateResult, error) {
	ts, key := s.lastMessageKey(ctx, chat)
	res, err := s.sendAndVerify(ctx, chat, map[bool]string{true: "archive", false: "unarchive"}[archive],
		appstate.BuildArchive(chat, archive, ts, key), verifyTarget{op: "archive", target: archive})
	if err != nil {
		return res, err
	}
	if res.Verified {
		_ = s.store.SetChatFlags(ctx, s.cfg.ID, chat.String(), &archive, nil)
	}
	return res, nil
}

func (s *Session) pinChat(ctx context.Context, chat types.JID, pin bool) (*appStateResult, error) {
	res, err := s.sendAndVerify(ctx, chat, map[bool]string{true: "pin", false: "unpin"}[pin],
		appstate.BuildPin(chat, pin), verifyTarget{op: "pin", target: pin})
	if err != nil {
		return res, err
	}
	if res.Verified {
		_ = s.store.SetChatFlags(ctx, s.cfg.ID, chat.String(), nil, &pin)
	}
	return res, nil
}

// appStateHealth reports every collection's stored version — the acceptance
// gate signal ("collections advancing"). Version 0 across the board after
// pairing means sync never bootstrapped; do not trust app-state writes.
func (s *Session) appStateHealth(ctx context.Context) (map[string]uint64, error) {
	names := []appstate.WAPatchName{
		appstate.WAPatchCriticalBlock, appstate.WAPatchCriticalUnblockLow,
		appstate.WAPatchRegularHigh, appstate.WAPatchRegularLow, appstate.WAPatchRegular,
	}
	out := make(map[string]uint64, len(names))
	for _, n := range names {
		v, err := s.appStateVersion(ctx, n)
		if err != nil {
			return nil, fmt.Errorf("version %s: %w", n, err)
		}
		out[string(n)] = v
	}
	return out, nil
}
