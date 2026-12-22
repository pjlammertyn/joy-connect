// SPDX-License-Identifier: MPL-2.0

package fhir

import (
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

// SMARTConfig configures OAuth2 Backend Services client assertion authentication for FHIR servers.
type SMARTConfig struct {
	TokenURL      string
	ClientID      string
	Scope         string
	KeyID         string
	Alg           string // RS384 | ES384
	PrivateKeyPEM string
	AssertionTTL  time.Duration
	Clock         clock.Clock
}

// AuthConfig builds an httpx.AuthConfig implementing SMART Backend Services JWT client assertions.
func (s SMARTConfig) AuthConfig() httpx.AuthConfig {
	alg := s.Alg
	if alg == "" {
		alg = "RS384"
	}
	scope := s.Scope
	if scope == "" {
		scope = "system/*.cruds"
	}
	ttl := s.AssertionTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return httpx.AuthConfig{
		Type:          httpx.AuthOAuth2JWT,
		TokenURL:      s.TokenURL,
		ClientID:      s.ClientID,
		Audience:      s.TokenURL,
		Scope:         scope,
		KeyID:         s.KeyID,
		Alg:           alg,
		PrivateKeyPEM: s.PrivateKeyPEM,
		AssertionTTL:  ttl,
		Clock:         s.Clock,
	}
}
