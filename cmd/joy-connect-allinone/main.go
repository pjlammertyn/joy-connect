// SPDX-License-Identifier: MPL-2.0

// Command joy-connect-allinone runs joy-connect-engine, joy-connect-designer, and
// joy-connect-viewer inside a single distroless container with auto-bootstrapped
// internal mTLS, an external master key, and graceful shutdown.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/version"
)

const (
	componentName       = "joy-connect-allinone"
	defaultBaseDir      = "/var/lib/joy-connect"
	defaultSystemCfgDir = "/etc/joy-connect"
	defaultBinDir       = "/usr/local/bin"
	defaultEnginePort   = "8443"
	defaultDesignerPort = "8444"
	defaultViewerPort   = "8445"
)

type settings struct {
	baseDir          string
	dataDir          string
	keysDir          string
	tlsDir           string
	configDir        string
	useExternalCfgs  bool
	binDir           string
	masterKeyEnvSet  bool
	masterKeyFile    string
	extraTLSHosts    []string
	designerCertFile string
	designerKeyFile  string
	viewerCertFile   string
	viewerKeyFile    string
	exposeEngine     bool
	scriptSandbox    string
	logLevel         string
	logFormat        string
	installDemos     bool
	readyTimeout     time.Duration
}

type configPaths struct {
	engineCfg   string
	designerCfg string
	viewerCfg   string
	caCert      string
}

type pkiPaths struct {
	caCert             string
	caKey              string
	engineCert         string
	engineKey          string
	designerCert       string
	designerKey        string
	viewerCert         string
	viewerKey          string
	designerClientCert string
	designerClientKey  string
	viewerClientCert   string
	viewerClientKey    string
}

type runOptions struct {
	ctx       context.Context
	stdout    io.Writer
	stderr    io.Writer
	lookupEnv func(string) (string, bool)
	execPath  func() (string, error)
}

func main() {
	os.Exit(run(os.Args[1:], runOptions{
		ctx:       context.Background(),
		stdout:    os.Stdout,
		stderr:    os.Stderr,
		lookupEnv: os.LookupEnv,
		execPath:  os.Executable,
	}))
}

func run(args []string, opts runOptions) int {
	if opts.ctx == nil {
		opts.ctx = context.Background()
	}
	if opts.stdout == nil {
		opts.stdout = io.Discard
	}
	if opts.stderr == nil {
		opts.stderr = io.Discard
	}
	if opts.lookupEnv == nil {
		opts.lookupEnv = os.LookupEnv
	}
	if opts.execPath == nil {
		opts.execPath = os.Executable
	}

	if len(args) > 0 {
		switch args[0] {
		case "version", "--version", "-v":
			return runVersion(args[1:], opts.stdout, opts.stderr)
		case "help", "-h", "--help":
			printUsage(opts.stdout)
			return 0
		case "serve":
			args = args[1:]
		default:
			if strings.HasPrefix(args[0], "-") {
				// allow flags passed directly
			} else {
				fmt.Fprintf(opts.stderr, "unknown subcommand %q\n", args[0])
				printUsage(opts.stderr)
				return 2
			}
		}
	}

	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := loadSettings(opts.lookupEnv, opts.execPath)
	if err != nil {
		fmt.Fprintf(opts.stderr, "%s: config error: %v\n", componentName, err)
		return 1
	}

	paths, err := bootstrap(cfg)
	if err != nil {
		fmt.Fprintf(opts.stderr, "%s: bootstrap error: %v\n", componentName, err)
		return 1
	}

	sigCtx, stop := signal.NotifyContext(opts.ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := supervise(sigCtx, cfg, paths, opts.stdout, opts.stderr); err != nil {
		fmt.Fprintf(opts.stderr, "%s: %v\n", componentName, err)
		return 1
	}
	return 0
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	info := version.Get(componentName)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(info)
		return 0
	}
	fmt.Fprintln(stdout, info.String())
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `usage: %s [serve|version|help]

Runs joy-connect-engine, joy-connect-designer, and joy-connect-viewer together
with auto-generated internal mTLS certificates and an isolated master key.

Optional environment variables:
  JOY_CONNECT_ALLINONE_DIR       Base persistent dir (default: %s)
  JOY_CONNECT_CONFIG_DIR         Existing dir containing joy-connect.toml, designer.toml, viewer.toml
  JOY_CONNECT_MASTER_KEY         Master encryption key (hex/base64); switches secrets.provider to "env"
  JOY_CONNECT_MASTER_KEY_FILE    Path to an external 32-byte master key file (e.g. /run/secrets/master.key)
  JOY_CONNECT_TLS_HOSTS          Comma-separated extra DNS names/IPs for generated TLS certificates
  JOY_CONNECT_DESIGNER_TLS_CERT  Custom TLS certificate for Designer (requires _KEY)
  JOY_CONNECT_DESIGNER_TLS_KEY   Custom TLS private key for Designer (requires _CERT)
  JOY_CONNECT_VIEWER_TLS_CERT    Custom TLS certificate for Viewer (requires _KEY)
  JOY_CONNECT_VIEWER_TLS_KEY     Custom TLS private key for Viewer (requires _CERT)
  JOY_CONNECT_EXPOSE_ENGINE      "true" to bind Engine on :%s (default: 127.0.0.1:%s)
  JOY_CONNECT_SCRIPT_SANDBOX     Script sandbox: wasm (default), inprocess, or subprocess
  JOY_CONNECT_LOG_LEVEL          Log level: debug, info (default), warn, error
  JOY_CONNECT_LOG_FORMAT         Log format: text (default) or json
  JOY_CONNECT_INSTALL_DEMOS      "true" to install built-in demo flows once on first boot
  JOY_CONNECT_BIN_DIR            Directory containing joy-connect-{engine,designer,viewer}
`, componentName, defaultBaseDir, defaultEnginePort, defaultEnginePort)
}

func envVal(lookup func(string) (string, bool), key string) string {
	v, ok := lookup(key)
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

func parseBool(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func loadSettings(lookup func(string) (string, bool), execPath func() (string, error)) (settings, error) {
	baseDir := envVal(lookup, "JOY_CONNECT_ALLINONE_DIR")
	if baseDir == "" {
		baseDir = defaultBaseDir
	}
	baseDir = filepath.Clean(baseDir)

	cfg := settings{
		baseDir:          baseDir,
		dataDir:          filepath.Join(baseDir, "data"),
		keysDir:          filepath.Join(baseDir, "keys"),
		tlsDir:           filepath.Join(baseDir, "tls"),
		configDir:        filepath.Join(baseDir, "config"),
		masterKeyEnvSet:  envVal(lookup, "JOY_CONNECT_MASTER_KEY") != "",
		masterKeyFile:    envVal(lookup, "JOY_CONNECT_MASTER_KEY_FILE"),
		designerCertFile: envVal(lookup, "JOY_CONNECT_DESIGNER_TLS_CERT"),
		designerKeyFile:  envVal(lookup, "JOY_CONNECT_DESIGNER_TLS_KEY"),
		viewerCertFile:   envVal(lookup, "JOY_CONNECT_VIEWER_TLS_CERT"),
		viewerKeyFile:    envVal(lookup, "JOY_CONNECT_VIEWER_TLS_KEY"),
		exposeEngine:     parseBool(envVal(lookup, "JOY_CONNECT_EXPOSE_ENGINE")),
		scriptSandbox:    strings.ToLower(envVal(lookup, "JOY_CONNECT_SCRIPT_SANDBOX")),
		logLevel:         strings.ToLower(envVal(lookup, "JOY_CONNECT_LOG_LEVEL")),
		logFormat:        strings.ToLower(envVal(lookup, "JOY_CONNECT_LOG_FORMAT")),
		installDemos:     parseBool(envVal(lookup, "JOY_CONNECT_INSTALL_DEMOS")),
		readyTimeout:     60 * time.Second,
	}

	if (cfg.designerCertFile == "") != (cfg.designerKeyFile == "") {
		return settings{}, errors.New("JOY_CONNECT_DESIGNER_TLS_CERT and JOY_CONNECT_DESIGNER_TLS_KEY must both be set")
	}
	if (cfg.viewerCertFile == "") != (cfg.viewerKeyFile == "") {
		return settings{}, errors.New("JOY_CONNECT_VIEWER_TLS_CERT and JOY_CONNECT_VIEWER_TLS_KEY must both be set")
	}

	if cfg.scriptSandbox == "" {
		cfg.scriptSandbox = "wasm"
	}
	switch cfg.scriptSandbox {
	case "wasm", "inprocess", "subprocess":
	default:
		return settings{}, fmt.Errorf("invalid JOY_CONNECT_SCRIPT_SANDBOX %q (expected wasm, inprocess, or subprocess)", cfg.scriptSandbox)
	}

	if cfg.logLevel == "" {
		cfg.logLevel = "info"
	}
	switch cfg.logLevel {
	case "debug", "info", "warn", "error":
	default:
		return settings{}, fmt.Errorf("invalid JOY_CONNECT_LOG_LEVEL %q (expected debug, info, warn, or error)", cfg.logLevel)
	}

	if cfg.logFormat == "" {
		cfg.logFormat = "text"
	}
	switch cfg.logFormat {
	case "text", "json":
	default:
		return settings{}, fmt.Errorf("invalid JOY_CONNECT_LOG_FORMAT %q (expected text or json)", cfg.logFormat)
	}

	if hosts := envVal(lookup, "JOY_CONNECT_TLS_HOSTS"); hosts != "" {
		for _, h := range strings.Split(hosts, ",") {
			if h = strings.TrimSpace(h); h != "" {
				cfg.extraTLSHosts = append(cfg.extraTLSHosts, h)
			}
		}
	}

	if explicitCfgDir := envVal(lookup, "JOY_CONNECT_CONFIG_DIR"); explicitCfgDir != "" {
		cfg.configDir = filepath.Clean(explicitCfgDir)
		cfg.useExternalCfgs = true
	} else if hasAllConfigs(defaultSystemCfgDir) {
		cfg.configDir = defaultSystemCfgDir
		cfg.useExternalCfgs = true
	}

	if explicitBinDir := envVal(lookup, "JOY_CONNECT_BIN_DIR"); explicitBinDir != "" {
		cfg.binDir = filepath.Clean(explicitBinDir)
	} else if exe, err := execPath(); err == nil && exe != "" {
		cfg.binDir = filepath.Dir(exe)
	} else {
		cfg.binDir = defaultBinDir
	}

	return cfg, nil
}

func hasAllConfigs(dir string) bool {
	for _, name := range []string{"joy-connect.toml", "designer.toml", "viewer.toml"} {
		info, err := os.Stat(filepath.Join(dir, name)) // #nosec G304 -- checking operator-configured config directory
		if err != nil || info.IsDir() {
			return false
		}
	}
	return true
}

func bootstrap(cfg settings) (configPaths, error) {
	if cfg.useExternalCfgs {
		if !hasAllConfigs(cfg.configDir) {
			return configPaths{}, fmt.Errorf("config directory %q must contain joy-connect.toml, designer.toml, and viewer.toml", cfg.configDir)
		}
		return configPaths{
			engineCfg:   filepath.Join(cfg.configDir, "joy-connect.toml"),
			designerCfg: filepath.Join(cfg.configDir, "designer.toml"),
			viewerCfg:   filepath.Join(cfg.configDir, "viewer.toml"),
		}, nil
	}

	for _, dir := range []string{cfg.baseDir, cfg.dataDir, cfg.keysDir, cfg.tlsDir, cfg.configDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return configPaths{}, fmt.Errorf("create dir %s: %w", dir, err)
		}
	}

	masterKeyFile := cfg.masterKeyFile
	if !cfg.masterKeyEnvSet && masterKeyFile == "" {
		var err error
		masterKeyFile, err = ensureMasterKey(cfg.keysDir)
		if err != nil {
			return configPaths{}, err
		}
	}

	pki, err := ensurePKI(cfg.tlsDir, cfg.extraTLSHosts)
	if err != nil {
		return configPaths{}, err
	}

	return ensureConfigs(cfg, masterKeyFile, pki)
}

func ensureMasterKey(keysDir string) (string, error) {
	keyPath := filepath.Join(keysDir, "master.key")
	if info, err := os.Stat(keyPath); err == nil && info.Size() > 0 {
		return keyPath, nil
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate master key: %w", err)
	}
	encoded := []byte(hex.EncodeToString(raw) + "\n")
	if err := os.WriteFile(keyPath, encoded, 0o600); err != nil {
		return "", fmt.Errorf("write master key: %w", err)
	}
	return keyPath, nil
}

func fileExists(p string) bool {
	info, err := os.Stat(p) // #nosec G304 -- checking generated TLS file existence
	return err == nil && !info.IsDir() && info.Size() > 0
}

func ensurePKI(tlsDir string, extraHosts []string) (pkiPaths, error) {
	p := pkiPaths{
		caCert:             filepath.Join(tlsDir, "ca.crt"),
		caKey:              filepath.Join(tlsDir, "ca.key"),
		engineCert:         filepath.Join(tlsDir, "engine.crt"),
		engineKey:          filepath.Join(tlsDir, "engine.key"),
		designerCert:       filepath.Join(tlsDir, "designer.crt"),
		designerKey:        filepath.Join(tlsDir, "designer.key"),
		viewerCert:         filepath.Join(tlsDir, "viewer.crt"),
		viewerKey:          filepath.Join(tlsDir, "viewer.key"),
		designerClientCert: filepath.Join(tlsDir, "designer-client.crt"),
		designerClientKey:  filepath.Join(tlsDir, "designer-client.key"),
		viewerClientCert:   filepath.Join(tlsDir, "viewer-client.crt"),
		viewerClientKey:    filepath.Join(tlsDir, "viewer-client.key"),
	}

	caCert, caKey, err := ensureCA(p.caCert, p.caKey)
	if err != nil {
		return pkiPaths{}, err
	}

	serverDNS := []string{"localhost"}
	serverIPs := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	for _, h := range extraHosts {
		if ip := net.ParseIP(h); ip != nil {
			serverIPs = append(serverIPs, ip)
		} else {
			serverDNS = append(serverDNS, h)
		}
	}
	engineDNS := append([]string{"engine.internal"}, serverDNS...)

	specs := []struct {
		certPath string
		keyPath  string
		cn       string
		usage    x509.ExtKeyUsage
		dns      []string
		ips      []net.IP
	}{
		{p.engineCert, p.engineKey, "engine.internal", x509.ExtKeyUsageServerAuth, engineDNS, serverIPs},
		{p.designerCert, p.designerKey, "localhost", x509.ExtKeyUsageServerAuth, serverDNS, serverIPs},
		{p.viewerCert, p.viewerKey, "localhost", x509.ExtKeyUsageServerAuth, serverDNS, serverIPs},
		// Client cert CNs must match resolveRequestAppFromTLS in internal/api/handlers_auth.go.
		{p.designerClientCert, p.designerClientKey, "joy-connect-designer", x509.ExtKeyUsageClientAuth, nil, nil},
		{p.viewerClientCert, p.viewerClientKey, "joy-connect-viewer", x509.ExtKeyUsageClientAuth, nil, nil},
	}

	for _, sp := range specs {
		if fileExists(sp.certPath) && fileExists(sp.keyPath) {
			continue
		}
		if err := issueLeafCert(caCert, caKey, sp.certPath, sp.keyPath, sp.cn, sp.usage, sp.dns, sp.ips); err != nil {
			return pkiPaths{}, fmt.Errorf("issue cert %s: %w", sp.cn, err)
		}
	}

	return p, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func ensureCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	if fileExists(certPath) && fileExists(keyPath) {
		certPEM, err := os.ReadFile(certPath) // #nosec G304 -- generated CA cert path
		if err != nil {
			return nil, nil, err
		}
		keyPEM, err := os.ReadFile(keyPath) // #nosec G304 -- generated CA key path
		if err != nil {
			return nil, nil, err
		}
		cb, _ := pem.Decode(certPEM)
		kb, _ := pem.Decode(keyPEM)
		if cb == nil || kb == nil {
			return nil, nil, errors.New("corrupt existing CA PEM files")
		}
		cert, err := x509.ParseCertificate(cb.Bytes)
		if err != nil {
			return nil, nil, err
		}
		key, err := x509.ParseECPrivateKey(kb.Bytes)
		if err != nil {
			return nil, nil, err
		}
		return cert, key, nil
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Joy Connect All-in-One Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, nil, err
	}
	return cert, priv, nil
}

func issueLeafCert(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, certPath, keyPath, cn string, usage x509.ExtKeyUsage, dns []string, ips []net.IP) error {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(2 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		DNSNames:     dns,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		return err
	}
	return os.WriteFile(keyPath, keyPEM, 0o600)
}

func tomlStr(s string) string {
	return strconv.Quote(filepath.ToSlash(s))
}

func ensureConfigs(cfg settings, masterKeyFile string, pki pkiPaths) (configPaths, error) {
	cp := configPaths{
		engineCfg:   filepath.Join(cfg.configDir, "joy-connect.toml"),
		designerCfg: filepath.Join(cfg.configDir, "designer.toml"),
		viewerCfg:   filepath.Join(cfg.configDir, "viewer.toml"),
		caCert:      pki.caCert,
	}

	engineListen := "127.0.0.1:" + defaultEnginePort
	if cfg.exposeEngine {
		engineListen = ":" + defaultEnginePort
	}

	secretsBlock := fmt.Sprintf("[secrets]\nprovider = \"file\"\nmaster_key_file = %s\n", tomlStr(masterKeyFile))
	if cfg.masterKeyEnvSet {
		secretsBlock = "[secrets]\nprovider = \"env\"\nmaster_key_env = \"JOY_CONNECT_MASTER_KEY\"\n"
	}

	designerCert, designerKey := pki.designerCert, pki.designerKey
	if cfg.designerCertFile != "" {
		designerCert, designerKey = cfg.designerCertFile, cfg.designerKeyFile
	}
	viewerCert, viewerKey := pki.viewerCert, pki.viewerKey
	if cfg.viewerCertFile != "" {
		viewerCert, viewerKey = cfg.viewerCertFile, cfg.viewerKeyFile
	}

	engineTOML := fmt.Sprintf(`# Generated by joy-connect-allinone. Do not commit secrets.
[server]
id = "allinone-1"

[server.http]
listen = %s
allow_plaintext_loopback = false
trusted_bff_certs = ["joy-connect-designer", "joy-connect-viewer"]

[server.http.tls]
cert_file = %s
key_file = %s
client_ca_file = %s

[storage]
backend = "sqlite"
data_dir = %s

[storage.sqlite]
path = %s
durability = "full"
reader_pool = 4

[audit]
db = %s
retention_days = 365

%s
[engine]
script_sandbox = %s
allow_global_map = false

[logging]
level = %s
format = %s
`,
		strconv.Quote(engineListen),
		tomlStr(pki.engineCert),
		tomlStr(pki.engineKey),
		tomlStr(pki.caCert),
		tomlStr(cfg.dataDir),
		tomlStr(filepath.Join(cfg.dataDir, "joy-connect.db")),
		tomlStr(filepath.Join(cfg.dataDir, "audit.db")),
		secretsBlock,
		strconv.Quote(cfg.scriptSandbox),
		strconv.Quote(cfg.logLevel),
		strconv.Quote(cfg.logFormat),
	)

	designerTOML := fmt.Sprintf(`# Generated by joy-connect-allinone.
app = "designer"

[server]
listen = %s
allow_plaintext_loopback = false

[server.tls]
cert_file = %s
key_file = %s

[engine]
url = "https://127.0.0.1:%s"
server_name = "engine.internal"

[engine.tls]
cert_file = %s
key_file = %s
client_ca_file = %s

[logging]
level = %s
format = %s
`,
		strconv.Quote(":"+defaultDesignerPort),
		tomlStr(designerCert),
		tomlStr(designerKey),
		defaultEnginePort,
		tomlStr(pki.designerClientCert),
		tomlStr(pki.designerClientKey),
		tomlStr(pki.caCert),
		strconv.Quote(cfg.logLevel),
		strconv.Quote(cfg.logFormat),
	)

	viewerTOML := fmt.Sprintf(`# Generated by joy-connect-allinone.
app = "viewer"

[server]
listen = %s
allow_plaintext_loopback = false

[server.tls]
cert_file = %s
key_file = %s

[engine]
url = "https://127.0.0.1:%s"
server_name = "engine.internal"

[engine.tls]
cert_file = %s
key_file = %s
client_ca_file = %s

[logging]
level = %s
format = %s
`,
		strconv.Quote(":"+defaultViewerPort),
		tomlStr(viewerCert),
		tomlStr(viewerKey),
		defaultEnginePort,
		tomlStr(pki.viewerClientCert),
		tomlStr(pki.viewerClientKey),
		tomlStr(pki.caCert),
		strconv.Quote(cfg.logLevel),
		strconv.Quote(cfg.logFormat),
	)

	for path, body := range map[string]string{
		cp.engineCfg:   engineTOML,
		cp.designerCfg: designerTOML,
		cp.viewerCfg:   viewerTOML,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			return configPaths{}, fmt.Errorf("write %s: %w", path, err)
		}
	}
	return cp, nil
}

func waitForReady(ctx context.Context, readyURL, caCertPath, serverName string, timeout time.Duration) error {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: serverName,
	}
	if caCertPath != "" && fileExists(caCertPath) {
		caPEM, err := os.ReadFile(caCertPath) // #nosec G304 -- generated CA cert path
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return errors.New("parse CA certificate failed")
		}
		tlsCfg.RootCAs = pool
	}
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}
	defer client.CloseIdleConnections()

	deadline := time.Now().Add(timeout)
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, readyURL, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %s", readyURL)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}

type managedProc struct {
	name string
	cmd  *exec.Cmd
	done chan error
}

func startProc(binPath, name string, args []string, stdout, stderr io.Writer) (*managedProc, error) {
	cmd := exec.Command(binPath, args...) // #nosec G204 -- fixed sibling binary names inside resolved binDir
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s (%s): %w", name, binPath, err)
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	return &managedProc{name: name, cmd: cmd, done: done}, nil
}

func stopProc(p *managedProc, timeout time.Duration) {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		_ = p.cmd.Process.Kill()
		<-p.done
		return
	}
	select {
	case <-p.done:
		return
	case <-time.After(timeout):
		_ = p.cmd.Process.Kill()
		<-p.done
	}
}

func maybeInstallDemos(ctx context.Context, cfg settings, engineBin, engineCfg string, stdout, stderr io.Writer) {
	if !cfg.installDemos || cfg.useExternalCfgs {
		return
	}
	marker := filepath.Join(cfg.dataDir, ".demos-installed")
	if fileExists(marker) {
		return
	}
	fmt.Fprintln(stdout, "[all-in-one] Installing built-in demo flows...")
	cmd := exec.CommandContext(ctx, engineBin, "flow", "install-demos", "--config", engineCfg) // #nosec G204 -- fixed sibling binary path
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(stderr, "[all-in-one] warning: install-demos failed: %v\n", err)
		return
	}
	_ = os.WriteFile(marker, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600)
}

func supervise(ctx context.Context, cfg settings, paths configPaths, stdout, stderr io.Writer) error {
	engineBin := filepath.Join(cfg.binDir, "joy-connect-engine")
	designerBin := filepath.Join(cfg.binDir, "joy-connect-designer")
	viewerBin := filepath.Join(cfg.binDir, "joy-connect-viewer")

	engine, err := startProc(engineBin, "joy-connect-engine", []string{"serve", "--config", paths.engineCfg}, stdout, stderr)
	if err != nil {
		return err
	}

	readyErrCh := make(chan error, 1)
	go func() {
		readyErrCh <- waitForReady(ctx, "https://127.0.0.1:"+defaultEnginePort+"/readyz", paths.caCert, "engine.internal", cfg.readyTimeout)
	}()

	select {
	case err := <-engine.done:
		return fmt.Errorf("joy-connect-engine exited before becoming ready: %v", err)
	case <-ctx.Done():
		stopProc(engine, 20*time.Second)
		return nil
	case err := <-readyErrCh:
		if err != nil {
			stopProc(engine, 20*time.Second)
			return err
		}
	}

	maybeInstallDemos(ctx, cfg, engineBin, paths.engineCfg, stdout, stderr)

	designer, err := startProc(designerBin, "joy-connect-designer", []string{"serve", "--config", paths.designerCfg}, stdout, stderr)
	if err != nil {
		stopProc(engine, 20*time.Second)
		return err
	}
	viewer, err := startProc(viewerBin, "joy-connect-viewer", []string{"serve", "--config", paths.viewerCfg}, stdout, stderr)
	if err != nil {
		stopProc(designer, 10*time.Second)
		stopProc(engine, 20*time.Second)
		return err
	}

	fmt.Fprintf(stdout, `
Joy Connect All-in-One is ready!
  Designer (authoring, admin, audit, security): https://localhost:%s
  Viewer   (dashboards & live messages):        https://localhost:%s
  Engine   (internal mTLS API):                 127.0.0.1:%s (expose=%v)
  Data dir:                                     %s
  Note: Browser will warn once on the auto-generated self-signed TLS cert.
        Open Designer to create the initial admin user.
        For production, deploy split containers (see docs/podman-quadlet.md).

`, defaultDesignerPort, defaultViewerPort, defaultEnginePort, cfg.exposeEngine, cfg.dataDir)

	var exitErr error
	select {
	case <-ctx.Done():
		// Graceful shutdown requested.
	case err := <-engine.done:
		exitErr = fmt.Errorf("joy-connect-engine exited unexpectedly: %v", err)
		engine = nil
	case err := <-designer.done:
		exitErr = fmt.Errorf("joy-connect-designer exited unexpectedly: %v", err)
		designer = nil
	case err := <-viewer.done:
		exitErr = fmt.Errorf("joy-connect-viewer exited unexpectedly: %v", err)
		viewer = nil
	}

	fmt.Fprintln(stdout, "[all-in-one] Shutting down...")
	stopProc(designer, 10*time.Second)
	stopProc(viewer, 10*time.Second)
	stopProc(engine, 20*time.Second)
	return exitErr
}
