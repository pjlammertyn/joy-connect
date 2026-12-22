// SPDX-License-Identifier: MPL-2.0

package sqlite

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const crashHelperEnv = "JOY_CONNECT_SQLITE_CRASH_HELPER"

func TestCrashDurabilityHelper(t *testing.T) {
	dbPath := os.Getenv(crashHelperEnv)
	if dbPath == "" {
		return
	}

	st, err := Open(context.Background(), Options{
		Path:       dbPath,
		Durability: DurabilityFull,
		ReaderPool: 2,
		Migrations: []Migration{
			{Version: 1, Name: "crash", SQL: `
				CREATE TABLE commits(seq INTEGER PRIMARY KEY);
				CREATE TABLE commits_b(seq INTEGER PRIMARY KEY);
			`},
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper open failed: %v\n", err)
		os.Exit(2)
	}

	for seq := 1; ; seq++ {
		if err := st.Submit(context.Background(), Unit{
			Flow: "crash-flow",
			Prio: PrioHigh,
			Fn: func(ctx context.Context, tx *sql.Tx) error {
				if _, err := tx.ExecContext(ctx, "INSERT INTO commits(seq) VALUES(?)", seq); err != nil {
					return err
				}
				_, err := tx.ExecContext(ctx, "INSERT INTO commits_b(seq) VALUES(?)", seq)
				return err
			},
		}); err != nil {
			fmt.Fprintf(os.Stderr, "helper submit %d failed: %v\n", seq, err)
			os.Exit(3)
		}
		fmt.Printf("ACK %d\n", seq)
		_ = os.Stdout.Sync()
	}
}

func TestCrashDurability(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "crash.db")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(exe, "-test.run=^TestCrashDurabilityHelper$")
	cmd.Env = append(os.Environ(), crashHelperEnv+"="+dbPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	acked := 0
	scanner := bufio.NewScanner(stdout)
	doneScan := make(chan struct{})
	go func() {
		defer close(doneScan)
		for scanner.Scan() {
			line := scanner.Text()
			if rest, ok := strings.CutPrefix(line, "ACK "); ok {
				if n, convErr := strconv.Atoi(strings.TrimSpace(rest)); convErr == nil {
					acked = n
					if n >= 15 {
						_ = cmd.Process.Kill()
						return
					}
				}
			}
		}
	}()

	select {
	case <-doneScan:
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("timed out waiting for crash helper commits")
	}
	_ = cmd.Wait()

	if acked < 15 {
		t.Fatalf("expected at least 15 acked units before kill, got %d", acked)
	}

	// Reopen and verify all acknowledged units survived AND no half-committed unit exists.
	st, err := Open(context.Background(), Options{
		Path:       dbPath,
		Durability: DurabilityFull,
		ReaderPool: 2,
		Migrations: []Migration{
			{Version: 1, Name: "crash", SQL: `
				CREATE TABLE commits(seq INTEGER PRIMARY KEY);
				CREATE TABLE commits_b(seq INTEGER PRIMARY KEY);
			`},
		},
	})
	if err != nil {
		t.Fatalf("reopen after crash: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var countA, countB, mismatched int
	if err := st.Reader().QueryRow("SELECT COUNT(*) FROM commits").Scan(&countA); err != nil {
		t.Fatal(err)
	}
	if err := st.Reader().QueryRow("SELECT COUNT(*) FROM commits_b").Scan(&countB); err != nil {
		t.Fatal(err)
	}
	if err := st.Reader().QueryRow("SELECT COUNT(*) FROM commits a LEFT JOIN commits_b b ON a.seq=b.seq WHERE b.seq IS NULL").Scan(&mismatched); err != nil {
		t.Fatal(err)
	}
	if countA < acked || countA != countB || mismatched != 0 {
		t.Fatalf("durability/atomicity check failed: acked=%d countA=%d countB=%d mismatched=%d",
			acked, countA, countB, mismatched)
	}
}
