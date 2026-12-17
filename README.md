# skill-refs-check

Lists what your **agent skills and instruction files** tell an agent to install, clone, pull or read
(`SKILL.md` and the scripts next to it, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursor/rules`,
`.claude/{skills,commands,agents,rules}`, Copilot instruction files) and flags the names that may
have **rotted**: names nobody holds any more, or never did, that anyone can register and that an
agent will then fetch with your permissions.

Companion to the Numoru article
[«Tus skills y tu AGENTS.md apuntan a nombres que cualquiera puede registrar»](https://numoru.com/en/contributions/skills-agents-md-nombres-registrables).

## Why

Bloom Security scanned public skills (["Skill Rotsquatting"](https://bloom.security/blog/skill-rotsquatting),
2026-12-15) and instruction files (["Instructed to Fail"](https://bloom.security/blog/instructed-to-fail),
2026-12-17) and found thousands of references to packages, GitHub accounts and domains that anyone can
register today: deleted accounts, packages that were never published, the project's own package
installed by bare name, binary names used as package names, and invented vendor scopes such as
`@anthropic/` (Anthropic publishes under `@anthropic-ai/`). Bloom published the full list in
[bloom-security/project-dibs](https://github.com/bloom-security/project-dibs). This tool lets you run
the same kind of check on your own repositories, before an agent does.

## What it flags

| Rule | Severity | Meaning |
|---|---|---|
| `wrong-scope` | high | npm scope that looks official and is not (`@anthropic/…`). |
| `local-name` | high | Bare install of a name your own `package.json`, `pyproject.toml` or `Cargo.toml` declares: off the checkout it resolves on the public registry. |
| `placeholder-owner` | high | `OWNER/REPO`-style GitHub paths: `owner`, `user` and `org` are real accounts held by others; `username` was free on 2026-12-17. |
| `listed` | high / medium / low | Name appears in a dataset passed with `-dataset` (Registerable / Owner-controlled / Protected). |
| `missing` | high | With `-resolve`: npm, PyPI, crates.io or GitHub answers 404 for the name today. |
| `binary-name` | medium | `npx tsgo`, `bunx dotenvx`: a command name used where the runner expects a package name. |
| `pipe-to-shell` | medium | `curl … \| bash`: whoever controls the URL controls the code. |
| `unpinned` | low | With `-unpinned`: package install without a version. |

A 404 does not prove a name can be registered (registries block some names), but it does prove the
instruction cannot work as written and that nobody you trust holds the name.

## What it does not do

- It never runs the commands it finds. It is a text parser.
- Offline by default. `-resolve` sends unauthenticated GET requests to `registry.npmjs.org`, `pypi.org`,
  `crates.io` and `api.github.com` (60 requests per hour without a token on GitHub). It sends no
  credentials and reads none from the environment.
- Domains, Docker images, Homebrew taps, Go modules and gems are listed but not resolved: check them by hand
  (RDAP/WHOIS for domains).
- Placeholders such as `<your-package>`, `${PKG}` or `@acme/…` are ignored on purpose.

## Usage

```sh
go install github.com/numoru-ia/skill-refs-check/cmd/skill-refs-check@latest

skill-refs-check -list .                     # inventory of every reference
skill-refs-check .                           # offline findings
skill-refs-check -resolve -ci .              # also ask the public registries; exit 2 on any high finding
skill-refs-check -dataset affected-skills.csv ~/.claude/skills   # cross-check against Bloom's published list
skill-refs-check -md . > refs.md             # Markdown table
```

## Demo

```sh
go build -o bin/ ./cmd/...
./examples/demo.sh
```

Everything under `examples/` is fictitious. The fixture files carry an `.example` suffix so that no agent
opening this repository loads them as real instructions; the demo copies them to a temporary directory
with their real names.

## License

Apache 2.0. See `LICENSE` and `NOTICE`. Not affiliated with Bloom Security or Anthropic.
