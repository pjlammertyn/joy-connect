// SPDX-License-Identifier: MPL-2.0

// Command joy-connect-engine is the headless Joy Connect integration engine and CLI.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"

	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/hardening"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/version"
)

type runOptions struct {
	ctx            context.Context
	listener       net.Listener
	clock          clock.Clock
	argon2Override *auth.Argon2Params
	lookupEnv      config.EnvLookup
	httpTransport  http.RoundTripper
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
	if opts.clock == nil {
		opts.clock = clock.Real()
	}
	if opts.lookupEnv == nil {
		opts.lookupEnv = os.LookupEnv
	}

	switch args[0] {
	case "serve":
		return runServe(args[1:], stdout, stderr, opts)
	case "migrate":
		return runMigrate(args[1:], stdout, stderr, opts)
	case "check":
		return runCheck(args[1:], stdout, stderr, opts)
	case "user":
		return runUser(args[1:], stdout, stderr, opts)
	case "flow":
		return runFlow(args[1:], stdout, stderr, opts)
	case "secrets":
		if err := hardening.HardenProcess(); err != nil {
			fmt.Fprintf(stderr, "process hardening failed: %v\n", err)
			return 1
		}
		return runSecrets(args[1:], stdout, stderr, opts)
	case "audit":
		return runAudit(args[1:], stdout, stderr, opts)
	case "backup":
		if err := hardening.HardenProcess(); err != nil {
			fmt.Fprintf(stderr, "process hardening failed: %v\n", err)
			return 1
		}
		return runBackup(args[1:], stdout, stderr, opts)
	case "storage":
		return runStorage(args[1:], stdout, stderr, opts)
	case "healthcheck":
		return runHealthcheck(args[1:], stdout, stderr, opts)
	case "script-worker":
		if err := hardening.HardenProcess(); err != nil {
			fmt.Fprintf(stderr, "process hardening failed: %v\n", err)
			return 1
		}
		if err := script.ServeSubprocessWorker(os.Stdin, stdout); err != nil {
			fmt.Fprintf(stderr, "script-worker: %v\n", err)
			return 1
		}
		return 0
	case "completion":
		return runCompletion(args[1:], stdout, stderr)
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

func runCheck(args []string, stdout, stderr io.Writer, opts runOptions) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to joy-connect.toml")
	asJSON := fs.Bool("json", false, "output effective redacted configuration as JSON")
	if err := fs.Parse(args); err != nil {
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
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	info := version.Get("joy-connect-engine")
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(info)
		return 0
	}
	fmt.Fprintln(stdout, info.String())
	return 0
}

func loadValidatedConfig(configPath string, lookup config.EnvLookup, stderr io.Writer) (*config.EngineConfig, error) {
	cfg, err := config.LoadEngine(configPath, lookup)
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
	fmt.Fprintln(w, "usage: joy-connect-engine <command> [flags]")
	fmt.Fprintln(w, "commands: serve, migrate, check, user, flow, secrets, storage, audit, backup, healthcheck, completion, version")
}
