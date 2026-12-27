// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/hardening"
	"github.com/pjlammertyn/joy-connect/internal/logging"
	"github.com/pjlammertyn/joy-connect/internal/mllpproxy"
	"github.com/pjlammertyn/joy-connect/internal/version"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr, mllpproxy.Options{}))
}

func runCLI(args []string, stdout, stderr io.Writer, baseOpts mllpproxy.Options) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, version.Get("joy-connect-mllp-proxy").String())
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	case "check":
		return runCheck(args[1:], stdout, stderr, baseOpts)
	case "run":
		return runServe(args[1:], stdout, stderr, baseOpts)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: joy-connect-mllp-proxy <run|check|version|help> [--config path]")
}

func newProxyLogger(cfg config.LoggingConfig, w io.Writer) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(cfg.Level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lvl}
	var base slog.Handler
	if strings.EqualFold(cfg.Format, "text") {
		base = slog.NewTextHandler(w, opts)
	} else {
		base = slog.NewJSONHandler(w, opts)
	}
	return slog.New(logging.NewRedactingHandler(base, nil))
}

func resolveProxyConfigPath(flagPath string) string {
	if p := strings.TrimSpace(flagPath); p != "" {
		return p
	}
	if v := strings.TrimSpace(os.Getenv(config.EnvProxyConfigPath)); v != "" {
		return v
	}
	return "mllp-proxy.toml"
}

func runCheck(args []string, stdout, stderr io.Writer, baseOpts mllpproxy.Options) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to mllp-proxy.toml (or JOY_CONNECT_PROXY_CONFIG; default mllp-proxy.toml)")
	testTLS := fs.Bool("test-tls", false, "dial upstream targets and verify TLS/mTLS/pinning")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.LoadProxy(resolveProxyConfigPath(*cfgPath), os.LookupEnv)
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}

	opts := baseOpts
	if opts.Logger == nil {
		opts.Logger = newProxyLogger(cfg.Logging, stderr)
	}
	proxy, err := mllpproxy.New(*cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "proxy validation error: %v\n", err)
		return 1
	}

	for _, t := range cfg.Tunnels {
		if warn := mllpproxy.CheckFilePermissions(t.TLS.KeyFile); warn != "" {
			fmt.Fprintf(stderr, "warning: %s\n", warn)
		}
	}

	if *testTLS {
		if err := proxy.TestTLS(context.Background()); err != nil {
			fmt.Fprintf(stderr, "TLS check failed: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "config and upstream TLS checks passed")
		return 0
	}

	fmt.Fprintln(stdout, "config check passed")
	return 0
}

func runServe(args []string, _ io.Writer, stderr io.Writer, baseOpts mllpproxy.Options) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runServeContext(ctx, args, stderr, baseOpts)
}

func runServeContext(ctx context.Context, args []string, stderr io.Writer, baseOpts mllpproxy.Options) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to mllp-proxy.toml (or JOY_CONNECT_PROXY_CONFIG; default mllp-proxy.toml)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if err := hardening.HardenProcess(); err != nil {
		fmt.Fprintf(stderr, "process hardening failed: %v\n", err)
		return 1
	}

	cfg, err := config.LoadProxy(resolveProxyConfigPath(*cfgPath), os.LookupEnv)
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	for _, t := range cfg.Tunnels {
		if strings.TrimSpace(t.TLS.KeyFile) != "" {
			if err := hardening.CheckFilePermissions(t.TLS.KeyFile, false); err != nil {
				fmt.Fprintf(stderr, "tls key permission check failed for tunnel %q: %v\n", t.Name, err)
				return 1
			}
		}
	}

	opts := baseOpts
	if opts.Logger == nil {
		opts.Logger = newProxyLogger(cfg.Logging, stderr)
	}
	proxy, err := mllpproxy.New(*cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "proxy init error: %v\n", err)
		return 1
	}

	if err := proxy.Start(ctx); err != nil {
		fmt.Fprintf(stderr, "proxy error: %v\n", err)
		return 1
	}
	return 0
}
