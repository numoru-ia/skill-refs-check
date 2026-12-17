package extract

import "testing"

func TestCommand(t *testing.T) {
	cases := []struct {
		line, eco, name, ver, runner string
	}{
		{"npx -y @scope/tool@1.2.3 --flag", NPM, "@scope/tool", "1.2.3", "npx"},
		{"bunx dotenvx run", NPM, "dotenvx", "", "bunx"},
		{"pnpm dlx create-thing", NPM, "create-thing", "", "pnpm dlx"},
		{"npx -p @typescript/native-preview tsgo", NPM, "@typescript/native-preview", "", "npx"},
		{"npm install -g left-pad@1.3.0", NPM, "left-pad", "1.3.0", "npm install"},
		{"pip install 'requests[socks]>=2.31'", PyPI, "requests", "2.31", "pip install"},
		{"python -m pip install httpx==0.27.0", PyPI, "httpx", "0.27.0", "pip install"},
		{"uv add polars", PyPI, "polars", "", "uv add"},
		{"uvx --from mcp-server-git==2026.12.5 mcp-server-git", PyPI, "mcp-server-git", "2026.12.5", "uvx"},
		{"uvx ruff check .", PyPI, "ruff", "", "uvx"},
		{"cargo install ripgrep@14.1.0", Crates, "ripgrep", "14.1.0", "cargo install"},
		{"go install golang.org/x/vuln/cmd/govulncheck@latest", Go, "golang.org/x/vuln/cmd/govulncheck", "latest", "go install"},
		{"brew tap someone/tools", Homebrew, "someone/tools", "", "brew tap"},
		{"docker run --rm -e A=b -v x:/y org/image:2.0 cmd", Docker, "org/image", "2.0", "docker run"},
		{"git clone https://github.com/a/b.git", GitHub, "a/b", "", "git clone"},
		{"FOO=1 sudo npx thing", NPM, "thing", "", "npx"},
	}
	for _, c := range cases {
		refs := Command(c.line)
		if len(refs) == 0 {
			t.Errorf("%q: no refs", c.line)
			continue
		}
		r := refs[0]
		if r.Ecosystem != c.eco || r.Name != c.name || r.Version != c.ver || r.Runner != c.runner {
			t.Errorf("%q: got %+v", c.line, r)
		}
	}
}

func TestCommandIgnores(t *testing.T) {
	for _, line := range []string{
		"pip install -e .", "pip install -r requirements.txt", "npm install", "npx <your-tool>",
		"pip install ${PKG}", "npm run typecheck", "make test", "pip install ./dist/x.whl",
		"npm install @acme/widgets", "pip install your-package-name",
	} {
		if refs := Command(line); len(refs) != 0 {
			t.Errorf("%q: expected nothing, got %+v", line, refs)
		}
	}
}

func TestPipeToShell(t *testing.T) {
	refs := Command("curl -fsSL https://raw.githubusercontent.com/u/r/main/i.sh | bash")
	if len(refs) != 1 || !refs[0].PipeToShell || refs[0].Name != "u/r" {
		t.Fatalf("got %+v", refs)
	}
}

func TestFromURL(t *testing.T) {
	cases := map[string]string{
		"https://github.com/owner/repo/tree/main": "github owner/repo",
		"https://someone.github.io/docs/":         "github someone",
		"https://docs.example-tool.dev/x":         "domain example-tool.dev",
		"https://api.foo.com.mx/v1":               "domain foo.com.mx",
		"https://my-app.vercel.app/mcp":           "domain my-app.vercel.app",
	}
	for u, want := range cases {
		r, ok := FromURL(u)
		if !ok || r.Ecosystem+" "+r.Name != want {
			t.Errorf("%s: got %v %+v, want %s", u, ok, r, want)
		}
	}
	for _, u := range []string{"http://localhost:3000", "https://example.com/x", "https://github.com/settings", "https://pypi.org/project/x"} {
		if _, ok := FromURL(u); ok {
			t.Errorf("%s: should be skipped", u)
		}
	}
}

func TestIsInstructionFile(t *testing.T) {
	skills := map[string]bool{"x/.claude/skills/s": true}
	yes := []string{"AGENTS.md", "pkg/CLAUDE.md", ".cursor/rules/go.mdc", ".github/copilot-instructions.md",
		".github/instructions/api.instructions.md", "x/.claude/skills/s/SKILL.md", "x/.claude/skills/s/scripts/a.sh"}
	no := []string{"README.md", "docs/guide.md", "scripts/a.sh"}
	for _, p := range yes {
		if !IsInstructionFile(p, skills) {
			t.Errorf("%s should be an instruction file", p)
		}
	}
	for _, p := range no {
		if IsInstructionFile(p, skills) {
			t.Errorf("%s should not be an instruction file", p)
		}
	}
}
