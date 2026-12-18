// SPDX-License-Identifier: Apache-2.0

// Command hookward finds poisoned AI coding agent configs in repositories
// and traces of AI-Hulud style payloads on the machine. It only reads.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/hookward-me/hookward/internal/githook"
	gh "github.com/hookward-me/hookward/internal/github"
	"github.com/hookward-me/hookward/internal/gitremote"
	"github.com/hookward-me/hookward/internal/host"
	"github.com/hookward-me/hookward/internal/model"
	"github.com/hookward-me/hookward/internal/report"
	"github.com/hookward-me/hookward/internal/scan"
)

// Version is set at build time with -ldflags "-X main.Version=...".
var Version = "0.1.0-dev"

// Exit codes.
const (
	exitClean  = 0 // nothing at or above medium
	exitMedium = 1 // highest is medium
	exitHigh   = 2 // high or critical
	exitError  = 3 // the scan itself failed
)

const usage = `Hookward %s - find poisoned AI coding agent configs

Usage:
  hookward repo  [flags] [path ...]   scan repositories under each path (default: .)
  hookward host  [flags]              check this machine and user-level agent configs
  hookward check [flags] [path ...]   repo + host
  hookward remote [--ref R] URL ...   check a remote repo before cloning it (any git host;
                                      fetches git trees and the config files only, checks out nothing)
  hookward github [--org X | --user X | owner/repo ...] [--max-repos N] [--include-forks]
                                      scan GitHub repos via the API (token: GITHUB_TOKEN)
  hookward gitee  [--org X | --user X | owner/repo ...]
                                      same for Gitee (token: GITEE_TOKEN)
  hookward hook install [--global] [path ...]
                                      scan automatically after every pull, checkout and rebase
                                      (--global: in every repo cloned from now on)
  hookward hook uninstall [--global] [path ...]
  hookward guide [--lang zh|en]       print the step-by-step response guide
  hookward rules [--lang zh|en]       list the rules
  hookward version

Flags:
  --format text|json|sarif  output format (default text; sarif for GitHub code scanning)
  --lang zh|en            language (default: from LANG)
  --min-severity LEVEL    hide events below info|medium|high|critical (default info)
  --no-color              plain text output
  --quiet                 print nothing when no event reaches --min-severity

Exit codes: 0 clean, 1 medium, 2 high or critical, 3 error.
Hookward only reads files. It never runs, changes or deletes anything.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintf(stderr, usage, Version)
		return exitError
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "hookward", Version)
		return exitClean
	case "help", "--help", "-h":
		fmt.Fprintf(stdout, usage, Version)
		return exitClean
	case "hook":
		return runHook(rest, stdout, stderr)
	case "repo", "host", "check", "rules", "github", "gitee", "remote", "guide":
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", cmd)
		fmt.Fprintf(stderr, usage, Version)
		return exitError
	}

	fl := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fl.SetOutput(stderr)
	format := fl.String("format", "text", "")
	langFlag := fl.String("lang", "", "")
	minSev := fl.String("min-severity", "info", "")
	noColor := fl.Bool("no-color", false, "")
	quiet := fl.Bool("quiet", false, "")
	org := fl.String("org", "", "")
	user := fl.String("user", "", "")
	maxRepos := fl.Int("max-repos", 0, "")
	forks := fl.Bool("include-forks", false, "")
	apiBase := fl.String("api", "", "")
	ref := fl.String("ref", "", "")
	fl.Usage = func() { fmt.Fprintf(stderr, usage, Version) }
	if err := fl.Parse(rest); err != nil {
		return exitError
	}
	lang := report.Lang(*langFlag, os.Getenv)
	min, err := model.ParseSeverity(*minSev)
	if err != nil {
		fmt.Fprintln(stderr, "hookward:", err)
		return exitError
	}
	if *format != "text" && *format != "json" && *format != "sarif" {
		fmt.Fprintf(stderr, "hookward: unknown format %q\n", *format)
		return exitError
	}

	s, err := scan.New(lang)
	if err != nil {
		fmt.Fprintln(stderr, "hookward:", err)
		return exitError
	}
	if cmd == "guide" {
		fmt.Fprint(stdout, report.Guide(lang))
		return exitClean
	}
	if cmd == "rules" {
		for _, r := range s.Rules.Rules {
			fmt.Fprintf(stdout, "%-8s %-8s %-7s %s\n", r.ID, r.Severity, r.Scope, r.Title.In(lang))
		}
		return exitClean
	}

	if cmd == "remote" {
		if fl.NArg() == 0 {
			fmt.Fprintln(stderr, "hookward: give a repository URL, e.g. hookward remote https://github.com/owner/repo")
			return exitError
		}
		rep := model.Report{Tool: "hookward", Version: Version, ScannedAt: time.Now().UTC().Format(time.RFC3339)}
		for _, raw := range fl.Args() {
			r, err := gitremote.Parse(raw, *ref)
			if err == nil {
				var t model.Target
				if t, err = gitremote.Scan(context.Background(), s, r, gitremote.Options{}); err == nil {
					rep.Targets = append(rep.Targets, t)
					continue
				}
			}
			fmt.Fprintln(stderr, "hookward:", err)
			return exitError
		}
		return output(rep, s, *format, lang, !*noColor && isTerminal(stdout), min, *quiet, stdout, stderr)
	}

	if cmd == "github" || cmd == "gitee" {
		var token string
		var client *gh.Client
		if cmd == "gitee" {
			token = os.Getenv("GITEE_TOKEN")
			client = gh.NewGitee(*apiBase, token)
		} else {
			if token = os.Getenv("GITHUB_TOKEN"); token == "" {
				token = os.Getenv("GH_TOKEN")
			}
			client = gh.NewClient(*apiBase, token)
		}
		o := gh.Options{Kind: "self", MaxRepos: *maxRepos, IncludeForks: *forks, Repos: fl.Args()}
		switch {
		case *org != "":
			o.Kind, o.Name = "org", *org
		case *user != "":
			o.Kind, o.Name = "user", *user
		case token == "" && len(o.Repos) == 0:
			fmt.Fprintln(stderr, "hookward: give --org, --user or owner/repo, or set a token")
			return exitError
		}
		ts, err := gh.Scan(context.Background(), client, s, o)
		if err != nil {
			fmt.Fprintln(stderr, "hookward:", err)
			return exitError
		}
		rep := model.Report{Tool: "hookward", Version: Version, ScannedAt: time.Now().UTC().Format(time.RFC3339), Targets: ts}
		return output(rep, s, *format, lang, !*noColor && isTerminal(stdout), min, *quiet, stdout, stderr)
	}

	rep := model.Report{Tool: "hookward", Version: Version, ScannedAt: time.Now().UTC().Format(time.RFC3339)}
	if cmd == "repo" || cmd == "check" {
		paths := fl.Args()
		if len(paths) == 0 {
			paths = []string{"."}
		}
		ts, err := s.Paths(paths)
		if err != nil {
			fmt.Fprintln(stderr, "hookward:", err)
			return exitError
		}
		rep.Targets = append(rep.Targets, ts...)
	} else if fl.NArg() > 0 {
		fmt.Fprintln(stderr, "hookward: host takes no paths")
		return exitError
	}
	if cmd == "host" || cmd == "check" {
		t, err := host.Check(s, host.Options{})
		if err != nil {
			fmt.Fprintln(stderr, "hookward:", err)
			return exitError
		}
		rep.Targets = append(rep.Targets, t)
	}

	return output(rep, s, *format, lang, !*noColor && isTerminal(stdout), min, *quiet, stdout, stderr)
}

func output(rep model.Report, s *scan.Scanner, format, lang string, color bool, min model.Severity, quiet bool, stdout, stderr io.Writer) int {
	code := exitCode(rep, min)
	if quiet && code == exitClean && !hasWarnings(rep) {
		return code
	}
	var err error
	switch format {
	case "json":
		err = report.JSON(stdout, rep)
	case "sarif":
		err = report.SARIF(stdout, rep, s.Rules, lang)
	default:
		report.Text(stdout, rep, report.TextOptions{Lang: lang, Color: color, MinSeverity: min})
	}
	if err != nil {
		fmt.Fprintln(stderr, "hookward:", err)
		return exitError
	}
	return code
}

func hasWarnings(r model.Report) bool {
	for _, t := range r.Targets {
		if len(t.Warnings) > 0 {
			return true
		}
	}
	return false
}

func exitCode(r model.Report, min model.Severity) int {
	worst, any := model.Info, false
	for _, t := range r.Targets {
		for _, e := range t.Events {
			if e.Severity >= min {
				any = true
				if e.Severity > worst {
					worst = e.Severity
				}
			}
		}
	}
	switch {
	case !any || worst == model.Info:
		return exitClean
	case worst == model.Medium:
		return exitMedium
	default:
		return exitHigh
	}
}

func isTerminal(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

const hookUsage = `Usage:
  hookward hook install   [--global] [path ...]   add the git hooks (default: .)
  hookward hook uninstall [--global] [path ...]   remove them
  hookward hook script                            print the hook script

The hooks run "hookward repo --quiet --min-severity medium" after git
checkout, merge (pull) and rebase, and print a warning when something is
found. They never block git. Existing hooks that hookward did not write
are left alone. --global sets git's init.templateDir, so repositories you
clone or init from now on get the hooks too; existing clones need
"hookward hook install" in each.
`

func runHook(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, hookUsage)
		return exitError
	}
	sub := args[0]
	fl := flag.NewFlagSet("hook "+sub, flag.ContinueOnError)
	fl.SetOutput(stderr)
	global := fl.Bool("global", false, "")
	fl.Usage = func() { fmt.Fprint(stderr, hookUsage) }
	if err := fl.Parse(args[1:]); err != nil {
		return exitError
	}
	bin, err := os.Executable()
	if err == nil {
		bin, _ = filepath.EvalSymlinks(bin)
	}
	if err != nil || bin == "" {
		bin = "hookward"
	}
	cfg, err := os.UserConfigDir()
	if err != nil && *global {
		fmt.Fprintln(stderr, "hookward:", err)
		return exitError
	}

	var res []githook.Result
	switch sub {
	case "script":
		fmt.Fprint(stdout, githook.Script(bin))
		return exitClean
	case "install", "uninstall":
	default:
		fmt.Fprint(stderr, hookUsage)
		return exitError
	}
	if *global {
		if fl.NArg() > 0 {
			fmt.Fprintln(stderr, "hookward: --global takes no paths")
			return exitError
		}
		if sub == "install" {
			res, err = githook.InstallGlobal(cfg, bin)
		} else {
			res, err = githook.UninstallGlobal(cfg)
		}
		if err != nil {
			printHookResults(stdout, stderr, res)
			fmt.Fprintln(stderr, "hookward:", err)
			return exitError
		}
	} else {
		paths := fl.Args()
		if len(paths) == 0 {
			paths = []string{"."}
		}
		for _, p := range paths {
			dir, err := githook.HooksDir(p)
			if err != nil {
				fmt.Fprintln(stderr, "hookward:", err)
				return exitError
			}
			if sub == "install" {
				res = append(res, githook.InstallDir(dir, bin)...)
			} else {
				res = append(res, githook.UninstallDir(dir)...)
			}
		}
	}
	if printHookResults(stdout, stderr, res) {
		return exitError
	}
	if sub == "install" && *global {
		fmt.Fprintln(stdout, "Repositories cloned from now on get the hooks. For existing clones run: hookward hook install <path>")
	}
	return exitClean
}

func printHookResults(stdout, stderr io.Writer, res []githook.Result) (failed bool) {
	for _, r := range res {
		if r.Err != nil {
			failed = true
			fmt.Fprintf(stderr, "%-8s %s: %v\n", r.Action, r.Path, r.Err)
			continue
		}
		fmt.Fprintf(stdout, "%-9s %s\n", r.Action, r.Path)
	}
	return failed
}
