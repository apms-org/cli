package main

import (
	"context"
	"encoding/json"
	"errors"

	src "github.com/aaravmaloo/apm/src"
)

// recovery.passkey.cancel (alias recovery.passkeyCancel) stops the recovery passkey ceremony that
// recovery.passkey.register (or recover.verify with a passkey) is waiting on:
// the local page and its listener close, and the waiting call returns a
// "cancelled" error.

func init() {
	desktopMethods["recovery.passkey.cancel"] = desktopMethod{fn: hRecoveryPasskeyCancel}
	desktopMethods["recovery.passkeyCancel"] = desktopMethod{fn: hRecoveryPasskeyCancel}
}

// startPasskeyCeremony registers the ceremony about to run. Call it with
// s.mu held, and call done when the ceremony returns.
func (s *desktopServer) startPasskeyCeremony() (context.Context, func(), error) {
	if s.passkeyCancel != nil {
		return nil, nil, rpcErr("busy", "A passkey is already being set up in the browser.")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.passkeyCancel = cancel
	done := func() {
		cancel()
		s.mu.Lock()
		s.passkeyCancel = nil
		s.mu.Unlock()
	}
	return ctx, done, nil
}

func passkeyRPCError(prefix string, err error) error {
	if errors.Is(err, src.ErrPasskeyCancelled) {
		return rpcErr("cancelled", "Passkey setup was cancelled.")
	}
	return rpcErr("invalid", prefix+err.Error())
}

func hRecoveryPasskeyCancel(s *desktopServer, p json.RawMessage) (any, error) {
	cancelled := s.passkeyCancel != nil
	if cancelled {
		s.passkeyCancel()
	}
	return map[string]any{"cancelled": cancelled}, nil
}
