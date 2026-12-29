// SPDX-License-Identifier: MPL-2.0

package main

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/config"
)

func TestPackageProxyAllOS(t *testing.T) {
	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "joy-connect-mllp-proxy")
	if err := os.WriteFile(fakeBin, []byte("fake-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeCfg := filepath.Join(tmp, "mllp-proxy.toml")
	cfgBody, err := os.ReadFile(filepath.Join("..", "..", "..", "configs", "mllp-proxy.example.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeCfg, cfgBody, 0o600); err != nil {
		t.Fatal(err)
	}
	fakeLic := filepath.Join(tmp, "LICENSE")
	_ = os.WriteFile(fakeLic, []byte("MPL-2.0"), 0o644)
	fakeUnit := filepath.Join(tmp, "proxy.service")
	_ = os.WriteFile(fakeUnit, []byte("[Unit]\n"), 0o644)
	fakePS := filepath.Join(tmp, "install-service.ps1")
	_ = os.WriteFile(fakePS, []byte("# ps1\n"), 0o644)

	cases := []struct {
		goos      string
		goarch    string
		wantBin   string
		wantMode  os.FileMode
		wantExtra string
	}{
		{"linux", "amd64", "joy-connect-mllp-proxy", 0o755, "joy-connect-mllp-proxy.service"},
		{"windows", "amd64", "joy-connect-mllp-proxy.exe", 0o644, "install-service.ps1"},
		{"darwin", "arm64", "joy-connect-mllp-proxy", 0o755, ""},
	}

	for _, tc := range cases {
		t.Run(tc.goos+"_"+tc.goarch, func(t *testing.T) {
			outZip := filepath.Join(tmp, tc.goos+"-"+tc.goarch+".zip")
			var stdout, stderr bytes.Buffer
			code := run([]string{
				"-binary", fakeBin,
				"-config", fakeCfg,
				"-license", fakeLic,
				"-systemd", fakeUnit,
				"-windows-script", fakePS,
				"-goos", tc.goos,
				"-goarch", tc.goarch,
				"-version", "v1.2.3",
				"-out", outZip,
			}, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("run failed: code=%d stderr=%s", code, stderr.String())
			}

			zr, err := zip.OpenReader(outZip)
			if err != nil {
				t.Fatalf("open zip: %v", err)
			}
			defer func() { _ = zr.Close() }()

			root := "joy-connect-mllp-proxy-v1.2.3-" + tc.goos + "-" + tc.goarch
			seen := make(map[string]os.FileMode)
			for _, f := range zr.File {
				seen[f.Name] = f.Mode().Perm()
				if f.Name == root+"/mllp-proxy.toml" {
					rc, err := f.Open()
					if err != nil {
						t.Fatal(err)
					}
					raw, _ := io.ReadAll(rc)
					_ = rc.Close()
					extractedCfg := filepath.Join(tmp, "extracted-"+tc.goos+".toml")
					_ = os.WriteFile(extractedCfg, raw, 0o600)
					if _, err := config.LoadProxy(extractedCfg, func(string) (string, bool) { return "", false }); err != nil {
						t.Fatalf("bundled mllp-proxy.toml failed config.LoadProxy: %v", err)
					}
				}
				if f.Name == root+"/README.txt" {
					rc, err := f.Open()
					if err != nil {
						t.Fatal(err)
					}
					raw, _ := io.ReadAll(rc)
					_ = rc.Close()
					if !strings.Contains(string(raw), "mllp-proxy.toml") {
						t.Fatalf("README missing mllp-proxy.toml instructions: %s", raw)
					}
				}
			}

			if mode, ok := seen[root+"/"+tc.wantBin]; !ok || mode != tc.wantMode {
				t.Fatalf("binary entry %s: ok=%v mode=%o want=%o", tc.wantBin, ok, mode, tc.wantMode)
			}
			if _, ok := seen[root+"/mllp-proxy.toml"]; !ok {
				t.Fatal("missing mllp-proxy.toml")
			}
			if _, ok := seen[root+"/LICENSE"]; !ok {
				t.Fatal("missing LICENSE")
			}
			if tc.wantExtra != "" {
				if _, ok := seen[root+"/"+tc.wantExtra]; !ok {
					t.Fatalf("missing OS helper %s", tc.wantExtra)
				}
			}
		})
	}
}

func TestPackageProxyErrors(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-bogus"}, &stdout, &stderr); code != 2 {
		t.Fatalf("bad flag code=%d, want 2", code)
	}
	if code := run([]string{}, &stdout, &stderr); code != 1 {
		t.Fatalf("missing flags code=%d, want 1", code)
	}
	tmp := t.TempDir()
	goodBin := filepath.Join(tmp, "bin")
	goodCfg := filepath.Join(tmp, "cfg")
	goodLic := filepath.Join(tmp, "lic")
	_ = os.WriteFile(goodBin, []byte("b"), 0o755)
	_ = os.WriteFile(goodCfg, []byte("c"), 0o600)
	_ = os.WriteFile(goodLic, []byte("l"), 0o644)

	if err := buildZip(packageOptions{binaryPath: "x", outPath: "y.zip"}); err == nil {
		t.Fatal("expected error for missing goos/goarch")
	}
	if err := buildZip(packageOptions{binaryPath: "x", goos: "linux", goarch: "amd64"}); err == nil {
		t.Fatal("expected error for missing outPath")
	}
	if err := buildZip(packageOptions{binaryPath: filepath.Join(tmp, "nope"), goos: "linux", goarch: "amd64", outPath: filepath.Join(tmp, "o.zip")}); err == nil {
		t.Fatal("expected error for missing binary")
	}
	if err := buildZip(packageOptions{binaryPath: goodBin, configPath: filepath.Join(tmp, "nope"), goos: "linux", goarch: "amd64", outPath: filepath.Join(tmp, "o2.zip")}); err == nil {
		t.Fatal("expected error for missing config")
	}
	if err := buildZip(packageOptions{binaryPath: goodBin, configPath: goodCfg, licensePath: filepath.Join(tmp, "nope"), goos: "linux", goarch: "amd64", outPath: filepath.Join(tmp, "o3.zip")}); err == nil {
		t.Fatal("expected error for missing license")
	}
	if err := buildZip(packageOptions{binaryPath: goodBin, configPath: goodCfg, licensePath: goodLic, systemdPath: filepath.Join(tmp, "nope"), goos: "linux", goarch: "amd64", outPath: filepath.Join(tmp, "o4.zip")}); err == nil {
		t.Fatal("expected error for missing systemd unit")
	}
	if err := buildZip(packageOptions{binaryPath: goodBin, configPath: goodCfg, licensePath: goodLic, windowsScript: filepath.Join(tmp, "nope"), goos: "windows", goarch: "amd64", outPath: filepath.Join(tmp, "o5.zip")}); err == nil {
		t.Fatal("expected error for missing windows script")
	}
	// Empty version defaults to "dev".
	outDev := filepath.Join(tmp, "dev.zip")
	if err := buildZip(packageOptions{binaryPath: goodBin, configPath: goodCfg, goos: "darwin", goarch: "amd64", outPath: outDev}); err != nil {
		t.Fatalf("empty version default failed: %v", err)
	}
}
