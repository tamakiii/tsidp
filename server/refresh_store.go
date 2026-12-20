// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"
)

const refreshTokensFile = "oidc-refresh-tokens.json"

// refreshTokenKey is the key of a refresh token in s.refreshToken and in the
// file. The file sits beside the signing key and the clients' secrets, but a
// copy of it alone must not give anyone a token that the server accepts.
func refreshTokenKey(rt string) string {
	sum := sha256.Sum256([]byte(rt))
	return hex.EncodeToString(sum[:])
}

// storedRefreshToken is a refresh token as written to disk. The funnel client
// is stored by ID and linked again on load, so that its secret is kept in the
// clients file only and a token outlives no deleted client.
type storedRefreshToken struct {
	AuthRequest    *AuthRequest `json:"auth_request"`
	FunnelClientID string       `json:"funnel_client_id,omitempty"`
}

// getRefreshTokensPath returns "" without a state directory: refresh tokens
// are then kept in memory only, rather than written to whatever the working
// directory is.
func (s *IDPServer) getRefreshTokensPath() string {
	if s.stateDir == "" {
		return ""
	}
	return filepath.Join(s.stateDir, refreshTokensFile)
}

// LoadRefreshTokens reads the refresh tokens that an earlier run stored, so
// that a client signed in before a restart can still refresh after it. It
// must run after LoadFunnelClients: before it, every token's funnel client
// looks deleted, and the tokens are dropped from memory and from the file.
//
// A file that cannot be read or decoded is moved aside and the server starts
// with no refresh tokens. Losing them costs each client one sign-in; failing
// here would stop the whole server.
func (s *IDPServer) LoadRefreshTokens() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	path := s.getRefreshTokensPath()
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	var stored map[string]storedRefreshToken
	if err == nil {
		err = json.Unmarshal(data, &stored)
	}
	if err != nil {
		aside := path + ".unreadable"
		slog.Error("could not read refresh tokens, starting without them",
			slog.Any("error", err), slog.String("moved_to", aside))
		if err := os.Rename(path, aside); err != nil {
			return fmt.Errorf("moving %s aside: %w", refreshTokensFile, err)
		}
		return nil
	}

	now := time.Now()
	tokens := make(map[string]*AuthRequest, len(stored))
	for key, st := range stored {
		ar := st.AuthRequest
		if ar == nil || now.After(ar.ValidTill) {
			continue
		}
		if st.FunnelClientID != "" {
			fc, ok := s.funnelClients[st.FunnelClientID]
			if !ok {
				continue
			}
			ar.FunnelRP = fc
		}
		tokens[key] = ar
	}
	s.refreshToken = tokens
	slog.Info("loaded refresh tokens", slog.Int("kept", len(tokens)), slog.Int("stored", len(stored)))

	if len(tokens) != len(stored) {
		return s.storeRefreshTokensLocked()
	}
	return nil
}

// storeRefreshTokensLocked writes every refresh token to disk, replacing the
// file in one rename so that a crash leaves either the old set or the new.
// Caller must hold s.mu.
func (s *IDPServer) storeRefreshTokensLocked() error {
	path := s.getRefreshTokensPath()
	if path == "" {
		return nil
	}

	stored := make(map[string]storedRefreshToken, len(s.refreshToken))
	for key, ar := range s.refreshToken {
		arCopy := *ar
		st := storedRefreshToken{AuthRequest: &arCopy}
		if ar.FunnelRP != nil {
			st.FunnelClientID = ar.FunnelRP.ID
			arCopy.FunnelRP = nil
		}
		stored[key] = st
	}

	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(stored); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), refreshTokensFile+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// persistRefreshTokensLocked stores the refresh tokens and logs a failure
// instead of returning it: the change in memory has been made, and a token
// that is not on disk costs a sign-in after the next restart, not now.
// Caller must hold s.mu.
func (s *IDPServer) persistRefreshTokensLocked() {
	if err := s.storeRefreshTokensLocked(); err != nil {
		slog.Error("could not store refresh tokens", slog.Any("error", err))
	}
}
