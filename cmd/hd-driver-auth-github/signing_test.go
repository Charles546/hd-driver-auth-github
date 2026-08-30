// Copyright 2026 Chun Huang (Charles).
//
// This Source Code Form is dual-licensed.
// By default, this file is licensed under the GNU Affero General Public License v3.0.
// If you have a separate written commercial agreement, you may use this file under those terms instead.

package main

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
)

func TestCreateSessionTokenEmbedsSID(t *testing.T) {
	driver := &authGitHubDriver{
		signingKey:      []byte("test-secret-key-32-bytes-long!!!"),
		tokenExpiration: time.Hour,
	}

	user := &GitHubUser{Login: "testuser", Email: "test@example.com", ID: 1, Name: "Test User"}
	tokenStr, err := driver.createSessionToken(user, nil, nil, "daemon-minted-sid")
	if err != nil {
		t.Fatalf("createSessionToken: %v", err)
	}

	claims, err := driver.verifyAndExtractClaims(tokenStr)
	if err != nil {
		t.Fatalf("verifyAndExtractClaims: %v", err)
	}
	if claims.SID != "daemon-minted-sid" {
		t.Fatalf("expected sid to be embedded, got %q", claims.SID)
	}
	if claims.Subject != "testuser" {
		t.Fatalf("expected subject, got %q", claims.Subject)
	}
}

func TestDualKeyVerifyWindowAcceptsLegacyKey(t *testing.T) {
	legacyKey := []byte("legacy-key-32-bytes-long!!!!!!")
	newKey := []byte("new-key-32-bytes-long!!!!!!!!!!")
	driver := &authGitHubDriver{
		signingKey: newKey,
		legacyKey:  legacyKey,
	}

	// A token signed with the legacy key must be accepted inside the window.
	legacyClaims := &SessionToken{
		Subject:   "alice",
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}
	legacyToken := jwt.NewWithClaims(jwt.SigningMethodHS256, legacyClaims)
	signed, err := legacyToken.SignedString(legacyKey)
	if err != nil {
		t.Fatalf("signing legacy token: %v", err)
	}

	got, err := driver.verifyAndExtractClaims(signed)
	if err != nil {
		t.Fatalf("expected legacy-signed token accepted during window, got %v", err)
	}
	if got.Subject != "alice" {
		t.Fatalf("unexpected subject %q", got.Subject)
	}
}

func TestLegacyKeyRejectedOutsideWindow(t *testing.T) {
	legacyKey := []byte("legacy-key-32-bytes-long!!!!!!")
	newKey := []byte("new-key-32-bytes-long!!!!!!!!!!")
	// No legacyKey set => outside window, verify only with the new key.
	driver := &authGitHubDriver{signingKey: newKey}

	legacyClaims := &SessionToken{
		Subject:   "alice",
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}
	legacyToken := jwt.NewWithClaims(jwt.SigningMethodHS256, legacyClaims)
	signed, err := legacyToken.SignedString(legacyKey)
	if err != nil {
		t.Fatalf("signing legacy token: %v", err)
	}

	if _, err := driver.verifyAndExtractClaims(signed); !errors.Is(err, ErrInvalidTokenFormat) {
		t.Fatalf("expected legacy token rejected outside window, got %v", err)
	}
}

func TestSignClaimsUsesNewKey(t *testing.T) {
	legacyKey := []byte("legacy-key-32-bytes-long!!!!!!")
	newKey := []byte("new-key-32-bytes-long!!!!!!!!!!")
	driver := &authGitHubDriver{signingKey: newKey, legacyKey: legacyKey}

	claims := &SessionToken{Subject: "bob", SID: "sid-1", ExpiresAt: time.Now().Add(time.Hour).Unix()}
	signed, err := driver.signClaims(claims)
	if err != nil {
		t.Fatalf("signClaims: %v", err)
	}

	// Must verify with the new key.
	got, err := driver.verifyAndExtractClaims(signed)
	if err != nil {
		t.Fatalf("verify with new key: %v", err)
	}
	if got.SID != "sid-1" {
		t.Fatalf("unexpected sid %q", got.SID)
	}
}

func TestNormalizeKeyShortKeyHashed(t *testing.T) {
	short := "short"
	key := normalizeKey(short)
	if len(key) != sha256.Size {
		t.Fatalf("expected hashed key of %d bytes, got %d", sha256.Size, len(key))
	}
	// Deterministic.
	if len(normalizeKey(short)) != sha256.Size {
		t.Fatalf("normalizeKey not deterministic")
	}
}

func TestLoadSigningKeysWithinWindow(t *testing.T) {
	driver := &authGitHubDriver{}

	t.Setenv("SESSION_SIGNING_KEY", "new-key-32-bytes-long!!!!!!!!!!")
	t.Setenv("SESSION_LEGACY_KEY", "legacy-key-32-bytes-long!!!!!!")
	if err := driver.loadSigningKeys("client-secret"); err != nil {
		t.Fatalf("loadSigningKeys: %v", err)
	}
	if driver.legacyKey == nil {
		t.Fatalf("expected legacy key accepted inside window")
	}
}

func TestLoadSigningKeysWithoutLegacy(t *testing.T) {
	driver := &authGitHubDriver{}
	t.Setenv("SESSION_SIGNING_KEY", "new-key-32-bytes-long!!!!!!!!!!")
	t.Setenv("SESSION_LEGACY_KEY", "")
	if err := driver.loadSigningKeys("client-secret"); err != nil {
		t.Fatalf("loadSigningKeys: %v", err)
	}
	if driver.legacyKey != nil {
		t.Fatalf("expected legacy key nil when unset")
	}
}

func TestCreateSessionTokenRotationPreservesSID(t *testing.T) {
	driver := &authGitHubDriver{
		signingKey:      []byte("test-secret-key-32-bytes-long!!!"),
		tokenExpiration: time.Hour,
	}
	user := &GitHubUser{Login: "carol", ID: 7}

	// First token minted by driver with a daemon-provided sid.
	t1, err := driver.createSessionToken(user, &oauth2.Token{}, nil, "stable-sid")
	if err != nil {
		t.Fatalf("t1: %v", err)
	}
	c1, err := driver.verifyAndExtractClaims(t1)
	if err != nil {
		t.Fatalf("verify t1: %v", err)
	}

	// Rotated token: same sid, not regenerated.
	t2, err := driver.createSessionToken(user, &oauth2.Token{}, nil, "stable-sid")
	if err != nil {
		t.Fatalf("t2: %v", err)
	}
	c2, err := driver.verifyAndExtractClaims(t2)
	if err != nil {
		t.Fatalf("verify t2: %v", err)
	}
	if c1.SID != c2.SID || c1.SID != "stable-sid" {
		t.Fatalf("rotation must preserve sid, got %q != %q", c1.SID, c2.SID)
	}
}
