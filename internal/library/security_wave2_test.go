// SPDX-License-Identifier: MPL-2.0

package library

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestH14ImportDirSymlinkAndM21LikeEscaping(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "lib.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clock.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	st, err := NewStore(StoreOptions{DB: db, Clock: clock.Real()})
	if err != nil {
		t.Fatal(err)
	}

	// M-21: '_' must be escaped literally in List prefix matching
	for _, name := range []string{"foo_bar", "fooxbar"} {
		if _, err := st.SaveDraft(ctx, LibraryVersion{Name: name, Version: "1.0.0", Code: "return {}"}); err != nil {
			t.Fatal(err)
		}
	}
	items, err := st.List(ctx, "foo_", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Name != "foo_bar" {
		t.Fatalf("LIKE escape failed: got %+v, want only foo_bar", items)
	}

	// H-14: symlinked modules/init.lua escaping dir rejected
	secret := filepath.Join(tmp, "outside.lua")
	if err := os.WriteFile(secret, []byte("return {}"), 0o600); err != nil {
		t.Fatal(err)
	}
	libsDir := filepath.Join(tmp, "libs")
	modDir := filepath.Join(libsDir, "symmod", "modules")
	if err := os.MkdirAll(modDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(libsDir, "symmod", "library.yaml"), []byte("name: symmod\nversion: 1.0.0\nkind: module\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(modDir, "init.lua")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ImportDir(ctx, libsDir, "tester"); err == nil {
		t.Fatal("expected ImportDir to reject symlink escaping libsDir")
	}
}
