// Copyright 2026 Chun Huang (Charles).
//
// This Source Code Form is dual-licensed.
// By default, this file is licensed under the GNU Affero General Public License v3.0.
// If you have a separate written commercial agreement, you may use this file under those terms instead.

package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/honeydipper/honeydipper/v4/pkg/dipper"
)

// ErrMissingSigningKey indicates no dedicated per-driver HMAC signing key is configured.
var ErrMissingSigningKey = errors.New("missing dedicated session token signing key")

// DefaultLegacyKeyWindow is how long the legacy signing key remains accepted
// after the dual-key verify window starts (~7 days by default).
const DefaultLegacyKeyWindow = 7 * 24 * time.Hour

// verifyAndExtractClaims validates a token using the new key and, within the
// dual-key verify window, the legacy key as a fallback.
//
// jwtParse returns nil on any parse/validation failure, so a non-nil parsed
// token is guaranteed to be Valid and to carry the SessionToken claims we
// requested. The branch bails out on the first key that validates the token.
func (d *authGitHubDriver) verifyAndExtractClaims(tokenString string) (*SessionToken, error) {
	claims := &SessionToken{}
	if parsed := jwtParse(tokenString, claims, d.verifyKey(d.signingKey)); parsed != nil {
		return d.confirmNotExpired(claims)
	}
	if d.legacyKey != nil {
		claims = &SessionToken{}
		if parsed := jwtParse(tokenString, claims, d.verifyKey(d.legacyKey)); parsed != nil {
			return d.confirmNotExpired(claims)
		}
	}

	return nil, ErrInvalidTokenFormat
}

// confirmNotExpired returns the claims once they are confirmed to be within
// the token's validity window.
func (d *authGitHubDriver) confirmNotExpired(claims *SessionToken) (*SessionToken, error) {
	if claims.ExpiresAt < time.Now().Unix() {
		return nil, ErrTokenExpired
	}

	return claims, nil
}

// jwtParse parses and validates a JWT, returning the token only on success.
func jwtParse(tokenString string, claims *SessionToken, keyfunc jwt.Keyfunc) *jwt.Token {
	parsed, err := jwt.ParseWithClaims(tokenString, claims, keyfunc)
	if err != nil {
		return nil
	}

	return parsed
}

// verifyKey builds a JWT keyfunc that only accepts HMAC signatures.
func (d *authGitHubDriver) verifyKey(key []byte) jwt.Keyfunc {
	return func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, ErrInvalidTokenFormat
		}

		return key, nil
	}
}

// signClaims signs with the dedicated (new) key only.
func (d *authGitHubDriver) signClaims(claims *SessionToken) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	signed, err := token.SignedString(d.signingKey)
	if err != nil {
		return "", fmt.Errorf("signing JWT claims: %w", err)
	}

	return signed, nil
}

// loadSigningKeys resolves the dedicated per-driver signing key and an optional
// legacy key from driver options and env vars. Tokens are always signed with
// the dedicated key; the legacy key is only accepted during the dual-key verify
// window for a smooth rollout.
func (d *authGitHubDriver) loadSigningKeys(clientSecret string) error {
	key, found := d.resolveKey("data.session_signing_key", "SESSION_SIGNING_KEY", "data.session_signing_key_file", "SESSION_SIGNING_KEY_FILE")
	if found {
		d.signingKey = normalizeKey(key)
	} else {
		// Deterministic fallback derived from the client secret so existing
		// single-key deployments keep working during the transition. We do NOT
		// use the OAuth client secret itself as the signing key.
		sum := sha256.Sum256([]byte(clientSecret))
		d.signingKey = sum[:]
	}

	// Resolve the legacy key and the start of the dual-key verify window.
	legacy, found := d.resolveKey("data.session_legacy_key", "SESSION_LEGACY_KEY", "data.session_legacy_key_file", "SESSION_LEGACY_KEY_FILE")
	window := DefaultLegacyKeyWindow
	if d.Driver != nil && d.Options != nil {
		if v, ok := dipper.GetMapDataStr(d.Options, "data.session_legacy_key_window"); ok {
			if parsed, err := time.ParseDuration(v); err == nil && parsed > 0 {
				window = parsed
			}
		}
	}
	windowStart := time.Now()
	if d.Driver != nil && d.Options != nil {
		if startStr, ok := dipper.GetMapDataStr(d.Options, "data.session_legacy_key_start"); ok {
			if t, err := time.Parse(time.RFC3339, startStr); err == nil {
				windowStart = t
			}
		}
	}

	// Only accept the legacy key while the dual-key window is still open.
	if found && time.Now().Before(windowStart.Add(window)) {
		d.legacyKey = normalizeKey(legacy)
	}

	return nil
}

func (d *authGitHubDriver) resolveKey(optsKey, envKey, optsFileKey, envFileKey string) (string, bool) {
	getOpt := func(key string) (string, bool) {
		if d.Driver == nil || d.Options == nil {
			return "", false
		}

		return d.GetOptionStr(key)
	}

	readFile := func(path string) (string, bool) {
		//nolint:gosec // the path is operator-provided config, not user input
		b, err := os.ReadFile(path)
		if err != nil {
			return "", false
		}

		return string(b), true
	}

	if v := os.Getenv(envKey); v != "" {
		return v, true
	}
	if v, ok := getOpt(optsKey); ok && v != "" {
		return v, true
	}
	if v := os.Getenv(envFileKey); v != "" {
		if b, ok := readFile(v); ok {
			return b, true
		}
	}
	if v, ok := getOpt(optsFileKey); ok && v != "" {
		if b, ok := readFile(v); ok {
			return b, true
		}
	}

	return "", false
}

// normalizeKey ensures an HMAC key is at least 32 bytes by hashing if shorter.
func normalizeKey(k string) []byte {
	if len(k) >= 32 {
		return []byte(k)
	}
	sum := sha256.Sum256([]byte(k))

	return sum[:]
}
