// SPDX-License-Identifier: MPL-2.0

package config

import "time"

// ProxyConfig represents mllp-proxy.toml (docs/spec/mllp-proxy.md §4.2).
type ProxyConfig struct {
	Logging LoggingConfig       `toml:"logging" json:"logging"`
	Admin   ProxyAdminConfig    `toml:"admin" json:"admin"`
	Tunnels []ProxyTunnelConfig `toml:"tunnels" json:"tunnels"`
}

type ProxyAdminConfig struct {
	Listen string `toml:"listen" json:"listen"`
}

type ProxyTunnelConfig struct {
	Name             string             `toml:"name" json:"name"`
	Listen           string             `toml:"listen" json:"listen"`
	Target           string             `toml:"target" json:"target"`
	Mode             string             `toml:"mode" json:"mode"`
	AllowNonLoopback bool               `toml:"allow_non_loopback" json:"allow_non_loopback"`
	MaxConnections   int                `toml:"max_connections" json:"max_connections"`
	MaxMessageSize   ByteSize           `toml:"max_message_size" json:"max_message_size"`
	ConnectTimeout   Duration           `toml:"connect_timeout" json:"connect_timeout"`
	IdleTimeout      Duration           `toml:"idle_timeout" json:"idle_timeout"`
	ReceiveTimeout   Duration           `toml:"receive_timeout" json:"receive_timeout"`
	WriteTimeout     Duration           `toml:"write_timeout" json:"write_timeout"`
	ResponseTimeout  Duration           `toml:"response_timeout" json:"response_timeout"`
	ExpectACK        bool               `toml:"expect_ack" json:"expect_ack"`
	Framing          ProxyFramingConfig `toml:"framing" json:"framing"`
	TLS              ProxyTLSConfig     `toml:"tls" json:"tls"`
}

type ProxyFramingConfig struct {
	Start      uint8 `toml:"start" json:"start"`
	End1       uint8 `toml:"end1" json:"end1"`
	End2       uint8 `toml:"end2" json:"end2"`
	LenientEnd bool  `toml:"lenient_end" json:"lenient_end"`
}

type ProxyTLSConfig struct {
	MinVersion         string   `toml:"min_version" json:"min_version"`
	CAFile             string   `toml:"ca_file" json:"ca_file"`
	CertFile           string   `toml:"cert_file" json:"cert_file"`
	KeyFile            string   `toml:"key_file" json:"key_file"`
	ServerName         string   `toml:"server_name" json:"server_name"`
	PinSHA256          []string `toml:"pin_sha256" json:"pin_sha256"`
	InsecureSkipVerify bool     `toml:"insecure_skip_verify" json:"insecure_skip_verify"`
	IUnderstand        bool     `toml:"i_understand" json:"i_understand"`
}

// DefaultProxyConfig returns defaults for mllp-proxy.toml.
func DefaultProxyConfig() ProxyConfig {
	return ProxyConfig{
		Logging: LoggingConfig{
			Level:  "info",
			Format: "json",
		},
	}
}

func defaultProxyTunnel() ProxyTunnelConfig {
	return ProxyTunnelConfig{
		Mode:            "mllp",
		MaxConnections:  100,
		MaxMessageSize:  ByteSize(16 << 20),
		ConnectTimeout:  Duration(10 * time.Second),
		IdleTimeout:     Duration(5 * time.Minute),
		ReceiveTimeout:  Duration(60 * time.Second),
		WriteTimeout:    Duration(30 * time.Second),
		ResponseTimeout: Duration(30 * time.Second),
		ExpectACK:       true,
		Framing: ProxyFramingConfig{
			Start:      0x0B,
			End1:       0x1C,
			End2:       0x0D,
			LenientEnd: true,
		},
		TLS: ProxyTLSConfig{
			MinVersion: "1.2",
		},
	}
}
