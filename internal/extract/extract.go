// Package extract finds the names an agent would fetch when it follows a
// skill or an instruction file: packages it installs or runs, repositories it
// clones, images it pulls and URLs it reads. It only parses text; it never
// runs a command and never touches the network.
package extract

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Ecosystems.
const (
	NPM      = "npm"
	PyPI     = "pypi"
	Crates   = "crates"
	Go       = "go"
	RubyGems = "rubygems"
	Homebrew = "homebrew"
	Docker   = "docker"
	GitHub   = "github"
	Domain   = "domain"
)

// Ref is one name found in a file.
type Ref struct {
	File      string `json:"file"`
	Line      int    `json:"line"`
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	// Kind is "command" (the agent runs it) or "link" (the agent reads or calls it).
	Kind string `json:"kind"`
	// Runner is the program that would fetch the name (npx, pip, git, ...).
	Runner string `json:"runner,omitempty"`
	// PipeToShell is true when the command pipes a download into a shell.
	PipeToShell bool `json:"pipe_to_shell,omitempty"`
}

// instructionNames are file names agents load as standing instructions.
var instructionNames = map[string]bool{
	"SKILL.md": true, "AGENTS.md": true, "CLAUDE.md": true, "GEMINI.md": true,
	"copilot-instructions.md": true, ".windsurfrules": true, ".cursorrules": true,
}

// instructionDirs are directories whose Markdown files are instructions.
var instructionDirs = []string{
	".claude/skills", ".claude/commands", ".claude/agents", ".claude/rules",
	".cursor/rules", ".github/instructions", ".agents/skills", "skills",
}

// IsInstructionFile reports whether path (slash-separated, relative to the
// scan root) is a file an agent loads as instructions or as part of a skill.
func IsInstructionFile(rel string, skillDirs map[string]bool) bool {
	base := filepath.Base(rel)
	if instructionNames[base] || strings.HasSuffix(base, ".instructions.md") {
		return true
	}
	ext := filepath.Ext(base)
	if ext == ".md" || ext == ".mdc" {
		for _, d := range instructionDirs {
			if strings.HasPrefix(rel, d+"/") || strings.Contains(rel, "/"+d+"/") {
				return true
			}
		}
	}
	// Scripts bundled next to a SKILL.md travel with the skill.
	if ext == ".sh" {
		for dir := filepath.Dir(rel); dir != "." && dir != "/"; dir = filepath.Dir(dir) {
			if skillDirs[dir] {
				return true
			}
		}
	}
	return false
}

// Walk returns the instruction files under root, relative and slash-separated.
func Walk(root string) ([]string, error) {
	var all []string
	skillDirs := map[string]bool{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", ".git", "vendor", ".venv", "dist", "build":
				if p != root {
					return filepath.SkipDir
				}
			}
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		all = append(all, rel)
		if d.Name() == "SKILL.md" {
			skillDirs[filepath.Dir(rel)] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rel := range all {
		if IsInstructionFile(rel, skillDirs) {
			out = append(out, rel)
		}
	}
	sort.Strings(out)
	return out, nil
}

var (
	inlineCode = regexp.MustCompile("`([^`]+)`")
	urlRe      = regexp.MustCompile(`https?://[^\s)\]>"'` + "`" + `]+`)
)

// File extracts the references from one file. display is the name used in
// the results.
func File(path, display string) ([]Ref, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	isScript := strings.HasSuffix(path, ".sh")
	var refs []Ref
	inFence := false
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue
		}
		var cmds []string
		switch {
		case isScript || inFence:
			if !strings.HasPrefix(trimmed, "#") {
				cmds = append(cmds, trimmed)
			}
		default:
			for _, m := range inlineCode.FindAllStringSubmatch(line, -1) {
				cmds = append(cmds, m[1])
			}
		}
		cmdURLs := map[string]bool{}
		for _, c := range cmds {
			for _, r := range Command(c) {
				r.File, r.Line = display, n
				refs = append(refs, r)
				if r.Ecosystem == GitHub || r.Ecosystem == Domain {
					cmdURLs[r.Ecosystem+" "+r.Name] = true
				}
			}
		}
		if isScript {
			continue
		}
		for _, u := range urlRe.FindAllString(line, -1) {
			r, ok := FromURL(u)
			if !ok || cmdURLs[r.Ecosystem+" "+r.Name] {
				continue
			}
			r.File, r.Line, r.Kind = display, n, "link"
			refs = append(refs, r)
		}
	}
	return refs, sc.Err()
}

// Command extracts the references from one shell command line.
func Command(line string) []Ref {
	line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "$ "))
	pipeShell := regexp.MustCompile(`\|\s*(sudo\s+)?(ba|z)?sh\b`).MatchString(line)
	var refs []Ref
	for _, seg := range splitCommands(line) {
		toks := tokens(seg)
		for len(toks) > 0 && (toks[0] == "sudo" || strings.Contains(toks[0], "=") && !strings.HasPrefix(toks[0], "-")) {
			toks = toks[1:]
		}
		if len(toks) == 0 {
			continue
		}
		for _, r := range parse(toks) {
			r.Kind = "command"
			if pipeShell && (toks[0] == "curl" || toks[0] == "wget") {
				r.PipeToShell = true
			}
			refs = append(refs, r)
		}
	}
	return refs
}

func splitCommands(line string) []string {
	r := strings.NewReplacer("&&", "\n", "||", "\n", ";", "\n", "|", "\n")
	return strings.Split(r.Replace(line), "\n")
}

func tokens(s string) []string {
	f := strings.Fields(s)
	out := f[:0]
	for _, t := range f {
		t = strings.Trim(t, `"'`)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func parse(t []string) []Ref {
	cmd := filepath.Base(t[0])
	args := t[1:]
	switch cmd {
	case "npx", "bunx":
		return npxLike(cmd, args)
	case "pnpm", "yarn", "bun", "npm":
		if len(args) == 0 {
			return nil
		}
		switch args[0] {
		case "dlx", "exec", "x":
			if cmd == "npm" && args[0] == "exec" || cmd != "npm" {
				return npxLike(cmd+" "+args[0], args[1:])
			}
		case "install", "i", "add":
			return pkgs(NPM, cmd+" "+args[0], args[1:], npmSpec)
		}
	case "uvx":
		return uvx(args)
	case "pip", "pip3":
		if len(args) > 0 && args[0] == "install" {
			return pkgs(PyPI, cmd+" install", args[1:], pySpec)
		}
	case "python", "python3":
		if len(args) > 2 && args[0] == "-m" && args[1] == "pip" && args[2] == "install" {
			return pkgs(PyPI, "pip install", args[3:], pySpec)
		}
	case "uv":
		if len(args) > 1 && args[0] == "pip" && args[1] == "install" {
			return pkgs(PyPI, "uv pip install", args[2:], pySpec)
		}
		if len(args) > 0 && (args[0] == "add" || args[0] == "tool" && len(args) > 1 && args[1] == "install") {
			rest := args[1:]
			if args[0] == "tool" {
				rest = args[2:]
			}
			return pkgs(PyPI, "uv "+args[0], rest, pySpec)
		}
	case "pipx":
		if len(args) > 0 && (args[0] == "install" || args[0] == "run") {
			return firstPkg(PyPI, "pipx "+args[0], args[1:], pySpec)
		}
	case "cargo":
		if len(args) > 0 && (args[0] == "install" || args[0] == "add") {
			return pkgs(Crates, "cargo "+args[0], args[1:], func(s string) (string, string) { return splitAt(s, "@") })
		}
	case "gem":
		if len(args) > 0 && args[0] == "install" {
			return pkgs(RubyGems, "gem install", args[1:], func(s string) (string, string) { return s, "" })
		}
	case "go":
		if len(args) > 1 && (args[0] == "install" || args[0] == "get") {
			return pkgs(Go, "go "+args[0], args[1:], func(s string) (string, string) { return splitAt(s, "@") })
		}
	case "brew":
		if len(args) > 1 && args[0] == "tap" {
			return []Ref{{Ecosystem: Homebrew, Name: args[1], Runner: "brew tap"}}
		}
		if len(args) > 0 && args[0] == "install" {
			return pkgs(Homebrew, "brew install", args[1:], func(s string) (string, string) { return s, "" })
		}
	case "docker", "podman":
		if len(args) > 0 && (args[0] == "pull" || args[0] == "run") {
			return dockerImage(cmd+" "+args[0], args[1:])
		}
	case "git":
		if len(args) > 0 && args[0] == "clone" {
			for _, a := range args[1:] {
				if r, ok := FromURL(a); ok {
					r.Runner = "git clone"
					return []Ref{r}
				}
			}
		}
	case "curl", "wget":
		for _, a := range args {
			if strings.HasPrefix(a, "http") {
				if r, ok := FromURL(a); ok {
					r.Runner = cmd
					return []Ref{r}
				}
			}
		}
	}
	return nil
}

// npxLike handles npx/bunx/pnpm dlx: the first non-flag argument is a package
// (or a binary name the runner will look up as a package), unless -p is given.
func npxLike(runner string, args []string) []Ref {
	var out []Ref
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-p" || a == "--package" {
			if i+1 < len(args) {
				out = append(out, ref(NPM, runner, args[i+1], npmSpec))
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--package=") {
			out = append(out, ref(NPM, runner, strings.TrimPrefix(a, "--package="), npmSpec))
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if len(out) == 0 && plausible(a) {
			out = append(out, ref(NPM, runner, a, npmSpec))
		}
		break
	}
	return out
}

func uvx(args []string) []Ref {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--from" && i+1 < len(args) {
			return []Ref{ref(PyPI, "uvx", args[i+1], pySpec)}
		}
		if strings.HasPrefix(a, "--from=") {
			return []Ref{ref(PyPI, "uvx", strings.TrimPrefix(a, "--from="), pySpec)}
		}
		if strings.HasPrefix(a, "-") {
			if a == "--python" || a == "-p" || a == "--with" {
				i++
			}
			continue
		}
		if plausible(a) {
			return []Ref{ref(PyPI, "uvx", a, pySpec)}
		}
		return nil
	}
	return nil
}

func firstPkg(eco, runner string, args []string, spec func(string) (string, string)) []Ref {
	r := pkgs(eco, runner, args, spec)
	if len(r) > 1 {
		r = r[:1]
	}
	return r
}

func pkgs(eco, runner string, args []string, spec func(string) (string, string)) []Ref {
	var out []Ref
	skipNext := map[string]bool{"-r": true, "--requirement": true, "-c": true, "--constraint": true,
		"-e": true, "--editable": true, "-i": true, "--index-url": true, "--extra-index-url": true,
		"--target": true, "-t": true, "--registry": true, "--prefix": true, "--root": true,
		"--git": true, "--path": true, "--version": true, "--python": true}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if skipNext[a] {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") || !plausible(a) {
			continue
		}
		out = append(out, ref(eco, runner, a, spec))
	}
	return out
}

func dockerImage(runner string, args []string) []Ref {
	withValue := map[string]bool{"-e": true, "--env": true, "-v": true, "--volume": true, "-p": true,
		"--publish": true, "--name": true, "-w": true, "--workdir": true, "--network": true,
		"--entrypoint": true, "-u": true, "--user": true, "--platform": true, "--env-file": true,
		"--mount": true, "-l": true, "--label": true}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if withValue[a] {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if !plausible(a) {
			return nil
		}
		name, ver := splitAt(a, ":")
		if strings.Contains(name, "@sha256") {
			name, ver = splitAt(a, "@")
		}
		return []Ref{{Ecosystem: Docker, Name: name, Version: ver, Runner: runner}}
	}
	return nil
}

func ref(eco, runner, s string, spec func(string) (string, string)) Ref {
	name, ver := spec(s)
	return Ref{Ecosystem: eco, Name: name, Version: ver, Runner: runner}
}

// npmSpec splits "name@1.2.3" and "@scope/name@1.2.3".
func npmSpec(s string) (string, string) {
	if strings.HasPrefix(s, "@") {
		if i := strings.Index(s[1:], "@"); i >= 0 {
			return s[:i+1], s[i+2:]
		}
		return s, ""
	}
	return splitAt(s, "@")
}

// pySpec splits "name==1.2", "name>=1", "name[extra]==1" and "name@1.2".
func pySpec(s string) (string, string) {
	i := strings.IndexAny(s, "=<>~!@;")
	name, ver := s, ""
	if i >= 0 {
		name, ver = s[:i], strings.TrimLeft(s[i:], "=<>~!@ ")
	}
	if j := strings.Index(name, "["); j >= 0 {
		name = name[:j]
	}
	return name, ver
}

func splitAt(s, sep string) (string, string) {
	if i := strings.LastIndex(s, sep); i > 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

var placeholderRe = regexp.MustCompile(`<[A-Za-z_\- ]+>`)

var plausibleRe = regexp.MustCompile(`^@?[A-Za-z0-9][A-Za-z0-9._/\-]*(\[[A-Za-z0-9,._\-]+\])?([=<>~!@:][^\s]*)?$`)

// plausible rejects paths, URLs, files, shell variables and placeholders such
// as <package> or ${NAME}: a skill that says "replace this" is not a reference.
func plausible(s string) bool {
	if strings.ContainsAny(s, "${}*") || placeholderRe.MatchString(s) || strings.HasPrefix(s, "<") || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "/") ||
		strings.HasPrefix(s, "~") || strings.Contains(s, "://") || strings.HasPrefix(s, "git+") {
		return false
	}
	for _, suf := range []string{".txt", ".whl", ".tar.gz", ".tgz", ".zip", ".toml", ".cfg", ".json", ".vsix"} {
		if strings.HasSuffix(s, suf) {
			return false
		}
	}
	if !plausibleRe.MatchString(s) {
		return false
	}
	lower := strings.ToLower(s)
	for _, p := range []string{"your-", "my-package", "package-name", "@acme/", "example-"} {
		if strings.Contains(lower, p) {
			return false
		}
	}
	return true
}

var skipHosts = map[string]bool{
	"localhost": true, "127.0.0.1": true, "0.0.0.0": true,
	"registry.npmjs.org": true, "www.npmjs.com": true, "npmjs.com": true,
	"pypi.org": true, "files.pythonhosted.org": true, "crates.io": true,
	"rubygems.org": true, "hub.docker.com": true, "pkg.go.dev": true,
}

// FromURL turns a URL into a GitHub reference (account/repo, Pages site or
// raw file) or a domain reference.
func FromURL(u string) (Ref, bool) {
	u = strings.TrimRight(u, ".,;:")
	rest := u[strings.Index(u, "://")+3:]
	host, path, _ := strings.Cut(rest, "/")
	host = strings.ToLower(host)
	if i := strings.Index(host, ":"); i >= 0 {
		host = host[:i]
	}
	if host == "" || strings.ContainsAny(host, "<>${}") || skipHosts[host] || !strings.Contains(host, ".") ||
		host == "example.com" || strings.HasSuffix(host, ".example.com") || strings.HasPrefix(host, "example.") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".test") ||
		regexp.MustCompile(`^[0-9.]+$`).MatchString(host) {
		return Ref{}, false
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case host == "github.com" || host == "www.github.com":
		if len(parts) == 0 || parts[0] == "" || ghReserved[parts[0]] {
			return Ref{}, false
		}
		name := parts[0]
		if len(parts) > 1 && parts[1] != "" {
			name += "/" + strings.TrimSuffix(parts[1], ".git")
		}
		return Ref{Ecosystem: GitHub, Name: name}, true
	case host == "raw.githubusercontent.com":
		if len(parts) < 2 {
			return Ref{}, false
		}
		return Ref{Ecosystem: GitHub, Name: parts[0] + "/" + parts[1]}, true
	case strings.HasSuffix(host, ".github.io"):
		return Ref{Ecosystem: GitHub, Name: strings.TrimSuffix(host, ".github.io"), Runner: "pages"}, true
	}
	return Ref{Ecosystem: Domain, Name: registrable(host)}, true
}

var ghReserved = map[string]bool{"orgs": true, "settings": true, "marketplace": true, "topics": true,
	"features": true, "login": true, "about": true, "apps": true, "sponsors": true, "search": true}

// registrable reduces a host to the name someone would register. It handles
// the common two-level public suffixes; it is not a full public suffix list.
func registrable(host string) string {
	host = strings.TrimPrefix(host, "www.")
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	two := labels[len(labels)-2] + "." + labels[len(labels)-1]
	switch two {
	case "co.uk", "com.mx", "com.br", "com.au", "co.jp", "com.ar", "org.uk", "co.in", "com.co",
		// Hosting platforms: the app name is what someone would claim.
		"vercel.app", "netlify.app", "herokuapp.com", "pages.dev", "workers.dev", "fly.dev", "onrender.com", "web.app":
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return two
}
