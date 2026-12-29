// SPDX-License-Identifier: MPL-2.0

// Command pkgproxy packages joy-connect-mllp-proxy into a ready-to-run per-OS zip
// containing the binary, mllp-proxy.toml, README.txt, LICENSE, and OS service helper.
package main

import (
	"archive/zip"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

type packageOptions struct {
	binaryPath    string
	configPath    string
	licensePath   string
	systemdPath   string
	windowsScript string
	goos          string
	goarch        string
	version       string
	outPath       string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pkgproxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts packageOptions
	fs.StringVar(&opts.binaryPath, "binary", "", "path to compiled joy-connect-mllp-proxy binary")
	fs.StringVar(&opts.configPath, "config", "configs/mllp-proxy.example.toml", "path to example mllp-proxy.toml")
	fs.StringVar(&opts.licensePath, "license", "LICENSE", "path to LICENSE file")
	fs.StringVar(&opts.systemdPath, "systemd", "deploy/systemd/joy-connect-mllp-proxy.service", "path to Linux systemd unit file")
	fs.StringVar(&opts.windowsScript, "windows-script", "deploy/windows/install-service.ps1", "path to Windows PowerShell service script")
	fs.StringVar(&opts.goos, "goos", "", "target GOOS (linux, windows, darwin)")
	fs.StringVar(&opts.goarch, "goarch", "", "target GOARCH (amd64, arm64)")
	fs.StringVar(&opts.version, "version", "dev", "release version string")
	fs.StringVar(&opts.outPath, "out", "", "output .zip file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := buildZip(opts); err != nil {
		fmt.Fprintf(stderr, "pkgproxy: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "packaged %s\n", opts.outPath)
	return 0
}

func buildZip(opts packageOptions) error {
	if strings.TrimSpace(opts.binaryPath) == "" {
		return fmt.Errorf("-binary is required")
	}
	if strings.TrimSpace(opts.goos) == "" || strings.TrimSpace(opts.goarch) == "" {
		return fmt.Errorf("-goos and -goarch are required")
	}
	if strings.TrimSpace(opts.outPath) == "" {
		return fmt.Errorf("-out is required")
	}
	ver := strings.TrimSpace(opts.version)
	if ver == "" {
		ver = "dev"
	}

	if err := os.MkdirAll(filepath.Dir(opts.outPath), 0o750); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}

	outFile, err := os.Create(opts.outPath) // #nosec G304 -- CLI-specified output archive path
	if err != nil {
		return fmt.Errorf("create zip %s: %w", opts.outPath, err)
	}
	zw := zip.NewWriter(outFile)

	root := fmt.Sprintf("joy-connect-mllp-proxy-%s-%s-%s", ver, opts.goos, opts.goarch)
	binName := "joy-connect-mllp-proxy"
	binMode := os.FileMode(0o755)
	if opts.goos == "windows" {
		binName += ".exe"
		binMode = 0o644
	}

	modTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	if err := addFile(zw, path.Join(root, binName), opts.binaryPath, binMode, modTime); err != nil {
		_ = zw.Close()
		_ = outFile.Close()
		return err
	}
	if err := addFile(zw, path.Join(root, "mllp-proxy.toml"), opts.configPath, 0o600, modTime); err != nil {
		_ = zw.Close()
		_ = outFile.Close()
		return err
	}
	if err := addBytes(zw, path.Join(root, "README.txt"), []byte(renderReadme(opts.goos, opts.goarch, ver)), 0o644, modTime); err != nil {
		_ = zw.Close()
		_ = outFile.Close()
		return err
	}
	if opts.licensePath != "" {
		if err := addFile(zw, path.Join(root, "LICENSE"), opts.licensePath, 0o644, modTime); err != nil {
			_ = zw.Close()
			_ = outFile.Close()
			return err
		}
	}
	if opts.goos == "linux" && opts.systemdPath != "" {
		if err := addFile(zw, path.Join(root, "joy-connect-mllp-proxy.service"), opts.systemdPath, 0o644, modTime); err != nil {
			_ = zw.Close()
			_ = outFile.Close()
			return err
		}
	}
	if opts.goos == "windows" && opts.windowsScript != "" {
		if err := addFile(zw, path.Join(root, "install-service.ps1"), opts.windowsScript, 0o644, modTime); err != nil {
			_ = zw.Close()
			_ = outFile.Close()
			return err
		}
	}

	if err := zw.Close(); err != nil {
		_ = outFile.Close()
		return err
	}
	return outFile.Close()
}

func addFile(zw *zip.Writer, zipPath, srcPath string, mode os.FileMode, modTime time.Time) error {
	data, err := os.ReadFile(srcPath) // #nosec G304 -- CLI-specified packager input file
	if err != nil {
		return fmt.Errorf("read %s: %w", srcPath, err)
	}
	return addBytes(zw, zipPath, data, mode, modTime)
}

func addBytes(zw *zip.Writer, zipPath string, data []byte, mode os.FileMode, modTime time.Time) error {
	hdr := &zip.FileHeader{
		Name:     zipPath,
		Method:   zip.Deflate,
		Modified: modTime,
	}
	hdr.SetMode(mode)
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func renderReadme(goos, goarch, ver string) string {
	binCmd := "./joy-connect-mllp-proxy"
	serviceNote := `Run as a background service:
  Use launchd (macOS) or your process supervisor to execute:
    joy-connect-mllp-proxy run --config /path/to/mllp-proxy.toml
`
	if goos == "windows" {
		binCmd = `.\joy-connect-mllp-proxy.exe`
		serviceNote = `Install as a Windows Service (PowerShell as Administrator):
  Copy joy-connect-mllp-proxy.exe to C:\Program Files\JoyConnect\bin\
  Copy mllp-proxy.toml to C:\ProgramData\JoyConnect\config\
  .\install-service.ps1 -IncludeMLLPProxy
  (Note: restrict TLS private key NTFS ACLs to the service account, Administrators, and SYSTEM.)
`
	} else if goos == "linux" {
		serviceNote = `Install as a Linux systemd service:
  sudo install -m 0755 joy-connect-mllp-proxy /usr/local/bin/joy-connect-mllp-proxy
  sudo install -d -m 0750 /etc/joy-connect
  sudo install -m 0640 mllp-proxy.toml /etc/joy-connect/mllp-proxy.toml
  sudo install -m 0644 joy-connect-mllp-proxy.service /etc/systemd/system/joy-connect-mllp-proxy.service
  sudo systemctl daemon-reload && sudo systemctl enable --now joy-connect-mllp-proxy.service
`
	}

	return fmt.Sprintf(`Joy Connect Edge MLLP/TLS Proxy %s (%s/%s)
================================================================

Quick Start (Unzip, Edit, Run)
------------------------------
1. Edit mllp-proxy.toml in this folder:
   - Set [[tunnels]].listen (loopback recommended, e.g. "127.0.0.1:6661")
   - Set [[tunnels]].target to your Joy Connect engine host:port
   - Configure [tunnels.tls] (server_name, ca_file, optional mTLS cert_file/key_file, pin_sha256)
   - Ensure any TLS key_file has strict permissions (Unix: chmod 600, Windows: NTFS ACL)

2. Validate configuration (and optionally test the upstream TLS handshake):
   %s check --config mllp-proxy.toml
   %s check --config mllp-proxy.toml --test-tls

3. Start the proxy (reads ./mllp-proxy.toml by default when --config is omitted):
   %s run

%s
Notes
-----
- Zero PHI persistence: payloads are never logged or written to disk.
- Core dumps are disabled automatically (RLIMIT_CORE=0 / GOTRACEBACK=none).
- Full documentation: https://github.com/pjlammertyn/joy-connect/blob/main/docs/configuration.md
`, ver, goos, goarch, binCmd, binCmd, binCmd, serviceNote)
}
