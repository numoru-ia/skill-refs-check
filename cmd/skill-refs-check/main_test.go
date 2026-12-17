package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// materialise copies examples/project into a temp dir, dropping the
// .example suffix the fixtures carry so that agents do not load them.
func materialise(t *testing.T) string {
	t.Helper()
	src := filepath.Join("..", "..", "examples", "project")
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out := filepath.Join(dst, strings.TrimSuffix(rel, ".example"))
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return err
		}
		return os.WriteFile(out, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func TestRunExample(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"-ci", "-dataset", "../../examples/dataset.csv", materialise(t)}, &out, &errb)
	if code != 2 {
		t.Fatalf("exit %d, stderr %s", code, errb.String())
	}
	for _, s := range []string{"wrong-scope", "local-name", "placeholder-owner", "binary-name", "pipe-to-shell"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("missing %s in:\n%s", s, out.String())
		}
	}
}

func TestRunBadFlag(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-nope"}, &out, &errb); code != 1 {
		t.Fatalf("exit %d", code)
	}
}
