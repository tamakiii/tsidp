// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

func testRemoteUser() *apitype.WhoIsResponse {
	return &apitype.WhoIsResponse{
		Node: &tailcfg.Node{
			ID:        1,
			Name:      "node1.example.ts.net",
			User:      tailcfg.UserID(1),
			Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
		},
		UserProfile: &tailcfg.UserProfile{
			LoginName:   "user@example.com",
			DisplayName: "Test User",
		},
	}
}

// newStoredServer starts a server on dir as tsidp-server.go does: funnel
// clients first, then the refresh tokens that link to them.
func newStoredServer(t *testing.T, dir string) *IDPServer {
	t.Helper()
	s := New(nil, dir, false, false, false)
	if err := s.LoadFunnelClients(); err != nil {
		t.Fatalf("LoadFunnelClients: %v", err)
	}
	if err := s.LoadRefreshTokens(); err != nil {
		t.Fatalf("LoadRefreshTokens: %v", err)
	}
	return s
}

func addStoredRefreshToken(t *testing.T, s *IDPServer, rt string, fc *FunnelClient, validTill time.Time) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshToken[refreshTokenKey(rt)] = &AuthRequest{
		FunnelRP:   fc,
		ClientID:   fc.ID,
		Scopes:     []string{"openid"},
		RemoteUser: testRemoteUser(),
		ValidTill:  validTill,
	}
	if err := s.storeRefreshTokensLocked(); err != nil {
		t.Fatalf("storeRefreshTokensLocked: %v", err)
	}
}

func addStoredFunnelClient(t *testing.T, s *IDPServer, fc *FunnelClient) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.funnelClients[fc.ID] = fc
	if err := s.storeFunnelClientsLocked(); err != nil {
		t.Fatalf("storeFunnelClientsLocked: %v", err)
	}
}

func refreshGrant(t *testing.T, s *IDPServer, rt string, fc *FunnelClient) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rt},
		"client_id":     {fc.ID},
		"client_secret": {fc.Secret},
	}
	req := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	s.serveToken(rr, req)
	return rr
}

func TestRefreshTokenSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	fc := &FunnelClient{ID: "test-client", Secret: "test-secret-value", RedirectURIs: []string{"https://example.com/cb"}}
	rt := "refresh-token-before-restart"

	before := New(nil, dir, false, false, false)
	addStoredFunnelClient(t, before, fc)
	addStoredRefreshToken(t, before, rt, fc, time.Now().Add(time.Hour))

	data, err := os.ReadFile(filepath.Join(dir, refreshTokensFile))
	if err != nil {
		t.Fatalf("reading the stored tokens: %v", err)
	}
	if strings.Contains(string(data), rt) {
		t.Error("the stored file holds the refresh token itself, not its hash")
	}
	if strings.Contains(string(data), fc.Secret) {
		t.Error("the stored file holds the funnel client's secret")
	}
	if info, err := os.Stat(filepath.Join(dir, refreshTokensFile)); err == nil && info.Mode().Perm() != 0600 {
		t.Errorf("the stored file has mode %v, want 0600", info.Mode().Perm())
	}

	after := newStoredServer(t, dir)
	ar, ok := after.refreshToken[refreshTokenKey(rt)]
	if !ok {
		t.Fatal("the refresh token was not loaded after the restart")
	}
	if ar.FunnelRP != after.funnelClients[fc.ID] {
		t.Error("the loaded token is not linked to the loaded funnel client")
	}

	after.lc = newTestWhoIsClient(t, testRemoteUser(), false)
	rr := refreshGrant(t, after, rt, fc)
	if rr.Code != http.StatusOK {
		t.Fatalf("refresh after the restart: status %d: %s", rr.Code, rr.Body.String())
	}
	var resp oidcTokenResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decoding the token response: %v", err)
	}

	again := newStoredServer(t, dir)
	if _, ok := again.refreshToken[refreshTokenKey(rt)]; ok {
		t.Error("the used refresh token came back after another restart")
	}
	if _, ok := again.refreshToken[refreshTokenKey(resp.RefreshToken)]; !ok {
		t.Error("the refresh token issued after the restart was not stored")
	}
}

func TestLoadRefreshTokensDropsExpiredAndOrphaned(t *testing.T) {
	dir := t.TempDir()
	kept := &FunnelClient{ID: "kept-client", Secret: "s1"}
	gone := &FunnelClient{ID: "gone-client", Secret: "s2"}

	before := New(nil, dir, false, false, false)
	addStoredFunnelClient(t, before, kept)
	addStoredRefreshToken(t, before, "valid", kept, time.Now().Add(time.Hour))
	addStoredRefreshToken(t, before, "expired", kept, time.Now().Add(-time.Minute))
	addStoredRefreshToken(t, before, "orphaned", gone, time.Now().Add(time.Hour))

	after := newStoredServer(t, dir)
	if len(after.refreshToken) != 1 {
		t.Fatalf("loaded %d refresh tokens, want 1", len(after.refreshToken))
	}
	if _, ok := after.refreshToken[refreshTokenKey("valid")]; !ok {
		t.Error("the valid refresh token was dropped")
	}

	again := newStoredServer(t, dir)
	if len(again.refreshToken) != 1 {
		t.Errorf("the file kept %d refresh tokens after the load, want 1", len(again.refreshToken))
	}
}

func TestRefreshTokensNotStoredWithoutStateDir(t *testing.T) {
	cwd := t.TempDir()
	t.Chdir(cwd)

	s := New(nil, "", false, false, false)
	addStoredRefreshToken(t, s, "in-memory-only", &FunnelClient{ID: "c", Secret: "s"}, time.Now().Add(time.Hour))

	if _, err := os.Stat(filepath.Join(cwd, refreshTokensFile)); !os.IsNotExist(err) {
		t.Errorf("a refresh tokens file was written without a state directory (stat error: %v)", err)
	}
}

func TestDeletingClientRemovesItsStoredRefreshTokens(t *testing.T) {
	dir := t.TempDir()
	deleted := &FunnelClient{ID: "deleted-client", Secret: "s1"}
	kept := &FunnelClient{ID: "kept-client", Secret: "s2"}

	s := New(nil, dir, false, false, false)
	addStoredFunnelClient(t, s, deleted)
	addStoredFunnelClient(t, s, kept)
	addStoredRefreshToken(t, s, "of-deleted", deleted, time.Now().Add(time.Hour))
	addStoredRefreshToken(t, s, "of-kept", kept, time.Now().Add(time.Hour))

	s.mu.Lock()
	s.deleteClientTokensLocked(deleted.ID)
	s.mu.Unlock()

	after := newStoredServer(t, dir)
	if _, ok := after.refreshToken[refreshTokenKey("of-deleted")]; ok {
		t.Error("a deleted client's refresh token is still in the file")
	}
	if _, ok := after.refreshToken[refreshTokenKey("of-kept")]; !ok {
		t.Error("another client's refresh token was removed from the file")
	}
}

func TestCleanupRemovesExpiredRefreshTokensFromFile(t *testing.T) {
	dir := t.TempDir()
	fc := &FunnelClient{ID: "test-client", Secret: "s"}

	s := New(nil, dir, false, false, false)
	addStoredFunnelClient(t, s, fc)
	addStoredRefreshToken(t, s, "valid", fc, time.Now().Add(time.Hour))
	addStoredRefreshToken(t, s, "expiring", fc, time.Now().Add(-time.Second))

	s.CleanupExpiredTokens()

	data, err := os.ReadFile(filepath.Join(dir, refreshTokensFile))
	if err != nil {
		t.Fatalf("reading the stored tokens: %v", err)
	}
	var stored map[string]storedRefreshToken
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatalf("decoding the stored tokens: %v", err)
	}
	if _, ok := stored[refreshTokenKey("expiring")]; ok {
		t.Error("an expired refresh token is still in the file after cleanup")
	}
	if _, ok := stored[refreshTokenKey("valid")]; !ok {
		t.Error("cleanup removed a valid refresh token from the file")
	}
}

func TestUnreadableRefreshTokensFileIsMovedAside(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, refreshTokensFile)
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}

	s := newStoredServer(t, dir)
	if len(s.refreshToken) != 0 {
		t.Errorf("started with %d refresh tokens from an empty file, want 0", len(s.refreshToken))
	}
	if _, err := os.Stat(path + ".unreadable"); err != nil {
		t.Errorf("the unreadable file was not moved aside: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the unreadable file is still in place (stat error: %v)", err)
	}
}
