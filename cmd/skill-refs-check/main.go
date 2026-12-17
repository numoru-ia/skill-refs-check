// Command skill-refs-check lists what agent skills and instruction files
// (SKILL.md, AGENTS.md, CLAUDE.md, GEMINI.md, .cursor/rules, ...) tell an
// agent to install, clone, pull or read, and flags the names that may have
// rotted. Offline by default; -resolve queries public registries without
// credentials.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/numoru-ia/skill-refs-check/internal/check"
	"github.com/numoru-ia/skill-refs-check/internal/extract"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("skill-refs-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	list := fs.Bool("list", false, "print the inventory of every reference instead of findings")
	md := fs.Bool("md", false, "Markdown table output")
	asJSON := fs.Bool("json", false, "JSON output")
	ci := fs.Bool("ci", false, "exit 2 if there is any high-severity finding")
	dataset := fs.String("dataset", "", "CSV of known rotted references (e.g. Bloom Security's Project Dibs affected-*.csv)")
	resolve := fs.Bool("resolve", false, "look npm, PyPI, crates.io and GitHub names up on the public registries (network, no credentials)")
	unpinned := fs.Bool("unpinned", false, "also report package installs without a version (low)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: skill-refs-check [flags] [dir ...]   (default: .)")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 1
	}
	roots := fs.Args()
	if len(roots) == 0 {
		roots = []string{"."}
	}

	var refs []extract.Ref
	local := map[string]string{}
	nfiles := 0
	for _, root := range roots {
		files, err := extract.Walk(root)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		nfiles += len(files)
		for k, v := range check.LocalNames(root, files) {
			local[k] = v
		}
		for _, f := range files {
			display := filepath.ToSlash(filepath.Join(root, f))
			r, err := extract.File(filepath.Join(root, f), display)
			if err != nil {
				fmt.Fprintln(stderr, "error:", err)
				return 1
			}
			refs = append(refs, r...)
		}
	}

	if *list {
		if *asJSON {
			_ = check.JSON(stdout, refs)
			return 0
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "KIND\tECOSYSTEM\tNAME\tVERSION\tRUNNER\tWHERE")
		for _, r := range refs {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s:%d\n", r.Kind, r.Ecosystem, r.Name, dash(r.Version), dash(r.Runner), r.File, r.Line)
		}
		tw.Flush()
		fmt.Fprintf(stdout, "\n%d references in %d instruction files\n", len(refs), nfiles)
		return 0
	}

	opts := check.Options{LocalNames: local, Unpinned: *unpinned}
	if *dataset != "" {
		f, err := os.Open(*dataset)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		opts.Dataset, err = check.LoadDataset(f)
		f.Close()
		if err != nil {
			fmt.Fprintln(stderr, "error: dataset:", err)
			return 1
		}
	}
	findings := check.Offline(refs, opts)
	if *resolve {
		more, errs := check.NewResolver().Resolve(context.Background(), refs)
		findings = append(findings, more...)
		for _, e := range errs {
			fmt.Fprintln(stderr, "warning: not resolved:", e)
		}
	}
	check.Sort(findings)

	switch {
	case *asJSON:
		_ = check.JSON(stdout, findings)
	case *md:
		fmt.Fprintln(stdout, "| Severity | Rule | Ecosystem | Name | Where | Why |")
		fmt.Fprintln(stdout, "|---|---|---|---|---|---|")
		for _, f := range findings {
			fmt.Fprintf(stdout, "| %s | %s | %s | `%s` | %s:%d | %s |\n", f.Severity, f.Rule, f.Ref.Ecosystem, f.Ref.Name, f.Ref.File, f.Ref.Line, strings.ReplaceAll(f.Message, "|", "\\|"))
		}
	default:
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "SEVERITY\tRULE\tECOSYSTEM\tNAME\tWHERE\tWHY")
		for _, f := range findings {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s:%d\t%s\n", f.Severity, f.Rule, f.Ref.Ecosystem, f.Ref.Name, f.Ref.File, f.Ref.Line, f.Message)
		}
		tw.Flush()
	}
	high := 0
	for _, f := range findings {
		if f.Severity == check.High {
			high++
		}
	}
	if !*asJSON {
		fmt.Fprintf(stdout, "\n%d references in %d instruction files, %d findings (%d high)\n", len(refs), nfiles, len(findings), high)
	}
	if *ci && high > 0 {
		return 2
	}
	return 0
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
