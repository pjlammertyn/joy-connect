// SPDX-License-Identifier: MPL-2.0

package config

import "time"

// BFFConfig represents designer.toml or viewer.toml (SPEC §12.1, api.md §3.3).
type BFFConfig struct {
	App     string          `toml:"app" json:"app"`
	Server  BFFServerConfig `toml:"server" json:"server"`
	Engine  BFFEngineConfig `toml:"engine" json:"engine"`
	Logging LoggingConfig   `toml:"logging" json:"logging"`
}

type BFFServerConfig struct {
	Listen                 string    `toml:"listen" json:"listen"`
	AllowPlaintextLoopback bool      `toml:"allow_plaintext_loopback" json:"allow_plaintext_loopback"`
	ReadHeaderTimeout      Duration  `toml:"read_header_timeout" json:"read_header_timeout"`
	IdleTimeout            Duration  `toml:"idle_timeout" json:"idle_timeout"`
	MaxHeaderBytes         ByteSize  `toml:"max_header_bytes" json:"max_header_bytes"`
	TLS                    TLSConfig `toml:"tls" json:"tls"`
}

type BFFEngineConfig struct {
	URL        string    `toml:"url" json:"url"`
	ServerName string    `toml:"server_name" json:"server_name"`
	TLS        TLSConfig `toml:"tls" json:"tls"`
}

// DefaultBFFConfig returns defaults for the named BFF app ("designer" or "viewer").
func DefaultBFFConfig(app string) BFFConfig {
	listen := ":8444"
	if app == "viewer" {
		listen = ":8445"
	}
	return BFFConfig{
		App: app,
		Server: BFFServerConfig{
			Listen:            listen,
			ReadHeaderTimeout: Duration(10 * time.Second),
			IdleTimeout:       Duration(120 * time.Second),
			MaxHeaderBytes:    ByteSize(64 << 10),
		},
		Engine: BFFEngineConfig{
			URL: "https://127.0.0.1:8443",
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "json",
		},
	}
}
