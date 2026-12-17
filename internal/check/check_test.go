package check

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/numoru-ia/skill-refs-check/internal/extract"
)

func rules(f []Finding) map[string]string {
	m := map[string]string{}
	for _, x := range f {
		m[x.Rule+" "+x.Ref.Name] = x.Severity
	}
	return m
}

func TestOffline(t *testing.T) {
	refs := []extract.Ref{
		{Ecosystem: extract.NPM, Name: "@anthropic/helper", Kind: "command", Runner: "npx"},
		{Ecosystem: extract.NPM, Name: "tsgo", Kind: "command", Runner: "npx"},
		{Ecosystem: extract.NPM, Name: "tsgo", Kind: "command", Runner: "npm install", Version: "1"},
		{Ecosystem: extract.GitHub, Name: "OWNER/REPO", Kind: "link"},
		{Ecosystem: extract.PyPI, Name: "myproj", Kind: "command", Runner: "pip install"},
		{Ecosystem: extract.PyPI, Name: "gone-pkg", Kind: "command", Runner: "pip install", Version: "1.0"},
		{Ecosystem: extract.GitHub, Name: "deadacct/tool", Kind: "command", PipeToShell: true},
		{Ecosystem: extract.PyPI, Name: "requests", Kind: "command", Runner: "pip install"},
	}
	ds, err := LoadDataset(strings.NewReader("Reference Status,Rotted Reference Type,Rotted Reference Name\n" +
		"Registerable,PyPI,gone-pkg\nRegisterable,GitHub account,deadacct\nProtected by Bloom,PyPI,gone-pkg\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := rules(Offline(refs, Options{LocalNames: map[string]string{"myproj": extract.PyPI}, Dataset: ds, Unpinned: true}))
	want := map[string]string{
		"wrong-scope @anthropic/helper": High,
		"binary-name tsgo":              Medium,
		"placeholder-owner OWNER/REPO":  High,
		"local-name myproj":             High,
		"listed gone-pkg":               High, // worst status wins
		"listed deadacct/tool":          High, // account listed, repo under it
		"pipe-to-shell deadacct/tool":   Medium,
		"unpinned requests":             Low,
	}
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("%s: got %q want %q (all: %v)", k, got[k], sev, got)
		}
	}
	if _, bad := got["listed requests"]; bad {
		t.Error("requests should not be listed")
	}
}

func TestLoadDatasetRejectsWrongColumns(t *testing.T) {
	if _, err := LoadDataset(strings.NewReader("a,b\n1,2\n")); err == nil {
		t.Fatal("expected error")
	}
}

func TestResolve(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("resolver must not send credentials")
		}
		switch r.URL.EscapedPath() {
		case "/@scope%2fthere", "/pypi/there/json", "/users/someone":
			w.WriteHeader(200)
		case "/boom":
			w.WriteHeader(500)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	rv := NewResolver()
	rv.NPM, rv.PyPI, rv.Crates, rv.GitHubAPI = srv.URL, srv.URL, srv.URL, srv.URL
	refs := []extract.Ref{
		{Ecosystem: extract.NPM, Name: "@scope/there"},
		{Ecosystem: extract.NPM, Name: "missing-one"},
		{Ecosystem: extract.NPM, Name: "missing-one"},
		{Ecosystem: extract.PyPI, Name: "there"},
		{Ecosystem: extract.GitHub, Name: "someone"},
		{Ecosystem: extract.GitHub, Name: "ghost/repo"},
		{Ecosystem: extract.Domain, Name: "never-resolved.dev"},
	}
	f, errs := rv.Resolve(context.Background(), refs)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	got := rules(f)
	if len(f) != 3 || got["missing missing-one"] != High || got["missing ghost/repo"] != High {
		t.Fatalf("got %v", got)
	}
}
