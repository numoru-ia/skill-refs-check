// Package check turns extracted references into findings. The offline rules
// need no network; Resolve is opt-in and only queries public registries
// without credentials.
package check

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/numoru-ia/skill-refs-check/internal/extract"
)

// Severities, from worst to mildest.
const (
	High   = "high"
	Medium = "medium"
	Low    = "low"
)

// Finding is one problem with one reference.
type Finding struct {
	Severity string      `json:"severity"`
	Rule     string      `json:"rule"`
	Message  string      `json:"message"`
	Ref      extract.Ref `json:"ref"`
}

// knownBinaries maps command names that are published under a different
// npm package name. "npx <binary>" outside a prepared checkout asks the
// registry for a package with the binary's name, which is not the tool.
// Each entry was checked against registry.npmjs.org on 2026-12-17.
var knownBinaries = map[string]string{
	"tsgo":    "@typescript/native-preview",
	"dotenvx": "@dotenvx/dotenvx",
}

// wrongScopes are npm scopes that look official but are not the vendor's.
var wrongScopes = map[string]string{
	"@anthropic/": "Anthropic publishes on npm under @anthropic-ai/; the @anthropic scope belongs to an unrelated account",
}

// placeholderOwners are GitHub logins that templates use as placeholders
// (OWNER/REPO, user/repo). On 2026-12-17 "owner", "user" and "org" were real,
// unrelated accounts and "username" and "your-username" were unregistered.
var placeholderOwners = map[string]bool{"owner": true, "user": true, "username": true, "your-username": true, "org": true}

// Options configures the offline rules.
type Options struct {
	// LocalNames are names the scanned project itself declares (package.json,
	// pyproject.toml, Cargo.toml). A bare install of one of them goes to the
	// public registry, not to the checkout.
	LocalNames map[string]string // name -> ecosystem
	// Dataset maps "ecosystem name" to a status from a published list of
	// rotted references (for example Bloom Security's Project Dibs CSV).
	Dataset map[string]string
	// Unpinned reports package installs without a version.
	Unpinned bool
}

// Offline applies the rules that need no network.
func Offline(refs []extract.Ref, o Options) []Finding {
	var out []Finding
	for _, r := range refs {
		add := func(sev, rule, msg string) { out = append(out, Finding{sev, rule, msg, r}) }
		if r.Ecosystem == extract.NPM {
			for scope, why := range wrongScopes {
				if strings.HasPrefix(r.Name, scope) {
					add(High, "wrong-scope", why)
				}
			}
			if pkg, ok := knownBinaries[r.Name]; ok && r.Kind == "command" && isRunner(r.Runner) {
				add(Medium, "binary-name", fmt.Sprintf("%q is a command, not its package: use `npx -p %s %s` or a project script", r.Name, pkg, r.Name))
			}
		}
		if r.Ecosystem == extract.GitHub {
			owner, _, _ := strings.Cut(r.Name, "/")
			if placeholderOwners[strings.ToLower(owner)] {
				add(High, "placeholder-owner", fmt.Sprintf("placeholder owner %q: on GitHub it is either someone else's account or free to register", owner))
			}
		}
		if eco, ok := o.LocalNames[r.Name]; ok && eco == r.Ecosystem && r.Kind == "command" {
			add(High, "local-name", "the project's own package name, installed by bare name: off the checkout it resolves on the public registry; install from source (pip install -e ., npm run …) or publish/reserve the name")
		}
		if r.PipeToShell {
			add(Medium, "pipe-to-shell", "download piped into a shell: whoever controls this name controls the code")
		}
		st, ok := o.Dataset[key(r)]
		if !ok && r.Ecosystem == extract.GitHub {
			owner, _, _ := strings.Cut(strings.ToLower(r.Name), "/")
			st, ok = o.Dataset[extract.GitHub+" "+owner]
		}
		if ok {
			sev := Medium
			switch strings.ToLower(st) {
			case "registerable":
				sev = High
			case "protected by bloom", "protected":
				sev = Low
			}
			add(sev, "listed", "listed as a rotted reference in the dataset: "+st)
		}
		if o.Unpinned && r.Kind == "command" && r.Version == "" && pinnable(r.Ecosystem) {
			add(Low, "unpinned", "no version: the name resolves to whatever its owner publishes next")
		}
	}
	return out
}

func isRunner(runner string) bool {
	switch runner {
	case "npx", "bunx", "pnpm dlx", "yarn dlx", "bun x", "npm exec":
		return true
	}
	return false
}

func pinnable(eco string) bool {
	switch eco {
	case extract.NPM, extract.PyPI, extract.Crates, extract.Go, extract.RubyGems, extract.Docker:
		return true
	}
	return false
}

func key(r extract.Ref) string { return r.Ecosystem + " " + strings.ToLower(r.Name) }

// datasetTypes maps the "Rotted Reference Type" values used in Bloom's CSVs.
var datasetTypes = map[string]string{
	"npm": extract.NPM, "npm package": extract.NPM,
	"pypi": extract.PyPI, "pypi package": extract.PyPI,
	"rust crate": extract.Crates, "crates.io package": extract.Crates,
	"go module": extract.Go, "rubygem": extract.RubyGems, "ruby gem": extract.RubyGems,
	"homebrew": extract.Homebrew, "docker": extract.Docker, "docker hub": extract.Docker, "docker hub namespace": extract.Docker,
	"github repo": extract.GitHub, "github account": extract.GitHub, "github pages": extract.GitHub, "github pages site": extract.GitHub,
	"domain": extract.Domain, "hosted app name": extract.Domain, "registry domain": extract.Domain,
}

// LoadDataset reads a CSV with "Reference Status", "Rotted Reference Type"
// and "Rotted Reference Name" columns.
func LoadDataset(r io.Reader) (map[string]string, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	head, err := cr.Read()
	if err != nil {
		return nil, err
	}
	col := map[string]int{}
	for i, h := range head {
		col[strings.TrimSpace(strings.TrimPrefix(h, "\ufeff"))] = i
	}
	si, ok1 := col["Reference Status"]
	ti, ok2 := col["Rotted Reference Type"]
	ni, ok3 := col["Rotted Reference Name"]
	if !ok1 || !ok2 || !ok3 {
		return nil, fmt.Errorf("dataset needs Reference Status, Rotted Reference Type and Rotted Reference Name columns")
	}
	out := map[string]string{}
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(rec) <= si || len(rec) <= ti || len(rec) <= ni {
			continue
		}
		eco, ok := datasetTypes[strings.ToLower(strings.TrimSpace(rec[ti]))]
		if !ok {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(rec[ni]))
		k := eco + " " + name
		// Keep the worst status when a name appears several times.
		if prev, seen := out[k]; !seen || rank(rec[si]) < rank(prev) {
			out[k] = strings.TrimSpace(rec[si])
		}
		if eco == extract.GitHub {
			if owner, _, ok := strings.Cut(name, "/"); ok {
				ko := eco + " " + owner
				if _, seen := out[ko]; !seen && strings.EqualFold(rec[ti], "github account") {
					out[ko] = strings.TrimSpace(rec[si])
				}
			}
		}
	}
	return out, nil
}

func rank(st string) int {
	switch strings.ToLower(strings.TrimSpace(st)) {
	case "registerable":
		return 0
	case "owner-controlled":
		return 1
	}
	return 2
}

var (
	pkgJSONName   = regexp.MustCompile(`"name"\s*:\s*"([^"]+)"`)
	tomlNameRe    = regexp.MustCompile(`(?m)^\s*name\s*=\s*["']([^"']+)["']`)
	tomlSectionRe = regexp.MustCompile(`(?m)^\s*\[(project|tool\.poetry|package)\]\s*$`)
)

// LocalNames reads the names the project declares at root and in the
// directories of its instruction files.
func LocalNames(root string, files []string) map[string]string {
	dirs := map[string]bool{".": true}
	for _, f := range files {
		dirs[filepath.Dir(f)] = true
	}
	out := map[string]string{}
	for d := range dirs {
		if b, err := os.ReadFile(filepath.Join(root, d, "package.json")); err == nil {
			if m := pkgJSONName.FindSubmatch(b); m != nil {
				out[string(m[1])] = extract.NPM
			}
		}
		for file, eco := range map[string]string{"pyproject.toml": extract.PyPI, "Cargo.toml": extract.Crates} {
			b, err := os.ReadFile(filepath.Join(root, d, file))
			if err != nil {
				continue
			}
			s := string(b)
			if loc := tomlSectionRe.FindStringIndex(s); loc != nil {
				if m := tomlNameRe.FindStringSubmatch(s[loc[1]:]); m != nil {
					out[m[1]] = eco
				}
			}
		}
	}
	return out
}

// Resolver looks names up on public registries, without credentials.
type Resolver struct {
	Client *http.Client
	// Base URLs, overridable in tests.
	NPM, PyPI, Crates, GitHubAPI string
	UserAgent                    string
}

// NewResolver returns a resolver for the public registries.
func NewResolver() *Resolver {
	return &Resolver{
		Client: &http.Client{Timeout: 15 * time.Second},
		NPM:    "https://registry.npmjs.org", PyPI: "https://pypi.org", Crates: "https://crates.io",
		GitHubAPI: "https://api.github.com", UserAgent: "skill-refs-check (+https://github.com/numoru-ia/skill-refs-check)",
	}
}

// Resolve reports references whose name a public registry does not know.
// A "not found" does not prove the name can be registered (registries block
// some names), but it does mean the instruction cannot work as written and
// that the name is not held by the party the author meant. Domains, Docker
// images, Homebrew, Go and RubyGems are not resolved: check them by hand.
func (rv *Resolver) Resolve(ctx context.Context, refs []extract.Ref) ([]Finding, []error) {
	seen := map[string]int{}
	var out []Finding
	var errs []error
	for _, r := range refs {
		u := rv.lookupURL(r)
		if u == "" {
			continue
		}
		code, ok := seen[u]
		if !ok {
			var err error
			code, err = rv.status(ctx, u)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s %s: %w", r.Ecosystem, r.Name, err))
				continue
			}
			seen[u] = code
		}
		if code == http.StatusNotFound {
			out = append(out, Finding{High, "missing", fmt.Sprintf("%s returns 404 for this name today", host(u)), r})
		}
	}
	return out, errs
}

func (rv *Resolver) lookupURL(r extract.Ref) string {
	switch r.Ecosystem {
	case extract.NPM:
		return rv.NPM + "/" + strings.Replace(r.Name, "/", "%2f", 1)
	case extract.PyPI:
		return rv.PyPI + "/pypi/" + url.PathEscape(r.Name) + "/json"
	case extract.Crates:
		return rv.Crates + "/api/v1/crates/" + url.PathEscape(r.Name)
	case extract.GitHub:
		owner, repo, hasRepo := strings.Cut(r.Name, "/")
		if hasRepo {
			return rv.GitHubAPI + "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
		}
		return rv.GitHubAPI + "/users/" + url.PathEscape(owner)
	}
	return ""
}

func (rv *Resolver) status(ctx context.Context, u string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", rv.UserAgent)
	resp, err := rv.Client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

func host(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return u
	}
	return p.Host
}

// Sort orders findings by severity, then file and line.
func Sort(f []Finding) {
	order := map[string]int{High: 0, Medium: 1, Low: 2}
	sort.SliceStable(f, func(i, j int) bool {
		a, b := f[i], f[j]
		if order[a.Severity] != order[b.Severity] {
			return order[a.Severity] < order[b.Severity]
		}
		if a.Ref.File != b.Ref.File {
			return a.Ref.File < b.Ref.File
		}
		return a.Ref.Line < b.Ref.Line
	})
}

// JSON writes findings as indented JSON.
func JSON(w io.Writer, v any) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(v)
}
