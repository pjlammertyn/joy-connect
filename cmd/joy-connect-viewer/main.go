// SPDX-License-Identifier: MPL-2.0

// Command joy-connect-viewer serves the standalone read-only Flow DAG, message browser, and stats GUI and BFF proxy.
package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"

	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/guibff"
	"github.com/pjlammertyn/joy-connect/internal/hardening"
	"github.com/pjlammertyn/joy-connect/internal/logging"
	"github.com/pjlammertyn/joy-connect/internal/version"
)

const (
	appName       = "viewer"
	componentName = "joy-connect-viewer"
)

//go:embed all:dist
var distFS embed.FS

type runOptions struct {
	ctx               context.Context
	listener          net.Listener
	upstreamTransport http.RoundTripper
	lookupEnv         config.EnvLookup
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithOptions(args, stdout, stderr, runOptions{})
}

func runWithOptions(args []string, stdout, stderr io.Writer, opts runOptions) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	if opts.ctx == nil {
		opts.ctx = context.Background()
	}
	if opts.lookupEnv == nil {
		opts.lookupEnv = os.LookupEnv
	}

	switch args[0] {
	case "serve":
		return runServe(args[1:], stdout, stderr, opts)
	case "check":
		return runCheck(args[1:], stdout, stderr, opts)
	case "version":
		return runVersion(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func runServe(args []string, _, stderr io.Writer, opts runOptions) int {
	fsFlags := flag.NewFlagSet("serve", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	configPath := fsFlags.String("config", "", "path to viewer.toml")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}

	if err := hardening.HardenProcess(); err != nil {
		fmt.Fprintf(stderr, "process hardening failed: %v\n", err)
		return 1
	}

	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}

	logger, err := logging.New(logging.Options{
		Level:  cfg.Logging.Level,
		Format: cfg.Logging.Format,
		Output: stderr,
	})
	if err != nil {
		fmt.Fprintf(stderr, "logger init failed: %v\n", err)
		return 1
	}
	logger = logger.With("component", componentName)

	assets, err := fs.Sub(distFS, "dist")
	if err != nil {
		fmt.Fprintf(stderr, "embedded assets error: %v\n", err)
		return 1
	}

	srv, err := guibff.NewServer(guibff.Options{
		Config:            *cfg,
		Assets:            assets,
		UpstreamTransport: opts.upstreamTransport,
		Logger:            logger,
	})
	if err != nil {
		fmt.Fprintf(stderr, "server init failed: %v\n", err)
		return 1
	}

	sigCtx, stop := signal.NotifyContext(opts.ctx, os.Interrupt)
	defer stop()

	logger.Info("starting viewer bff",
		"version", version.Version,
		"listen", cfg.Server.Listen,
		"tls", srv.UseTLS(),
		"engine", cfg.Engine.URL,
		"log_level", cfg.Logging.Level,
		"log_format", cfg.Logging.Format,
	)
	if opts.listener != nil {
		err = srv.Serve(sigCtx, opts.listener)
	} else {
		err = srv.ListenAndServe(sigCtx)
	}
	if err != nil {
		logger.Error("viewer bff exited with error", "err", err)
		fmt.Fprintf(stderr, "server exited with error: %v\n", err)
		return 1
	}
	logger.Info("viewer bff stopped")
	return 0
}

func runCheck(args []string, stdout, stderr io.Writer, opts runOptions) int {
	fsFlags := flag.NewFlagSet("check", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	configPath := fsFlags.String("config", "", "path to viewer.toml")
	asJSON := fsFlags.Bool("json", false, "output effective redacted configuration as JSON")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}

	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}

	out, err := config.FormatEffective(cfg, *asJSON)
	if err != nil {
		fmt.Fprintf(stderr, "format config error: %v\n", err)
		return 1
	}
	_, _ = stdout.Write(out)
	return 0
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("version", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	asJSON := fsFlags.Bool("json", false, "output JSON")
	if err := fsFlags.Parse(args); err != nil {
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

func loadValidatedConfig(configPath string, lookup config.EnvLookup, stderr io.Writer) (*config.BFFConfig, error) {
	cfg, err := config.LoadBFF(appName, configPath, lookup)
	if err != nil {
		var ve *errs.Error
		if errors.As(err, &ve) && len(ve.Fields) > 0 {
			for _, f := range ve.Fields {
				fmt.Fprintf(stderr, "config error [%s] (%s): %s\n", f.Pointer, f.Code, f.Message)
			}
		} else {
			fmt.Fprintf(stderr, "config error: %v\n", err)
		}
		return nil, err
	}
	return cfg, nil
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, "usage: %s <command> [flags]\n", componentName)
	fmt.Fprintln(w, "commands: serve, check, version, help")
}
