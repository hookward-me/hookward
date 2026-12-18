// SPDX-License-Identifier: Apache-2.0

// Package host checks the local machine for signs that an AI-Hulud style
// payload has run, and checks the user-level agent configs that every
// project inherits. It reads only: it never kills processes or deletes
// files, because the AI-Hulud payload may wipe the home directory when it
// notices a reaction.
package host

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/hookward-me/hookward/internal/extract"
	"github.com/hookward-me/hookward/internal/model"
	"github.com/hookward-me/hookward/internal/rules"
	"github.com/hookward-me/hookward/internal/scan"
	"github.com/hookward-me/hookward/internal/targets"
)

// marker matches AI-Hulud traces in process lines and startup files.
var marker = regexp.MustCompile(`\.cheopis\b|rm -rf ~/;|DontRevokeOrItGoesBoom|abra-cadabra\.(?:cfd|sbs)`)

// Options makes the checks testable. Zero values use the real system.
type Options struct {
	Home      string
	Getenv    func(string) string
	Processes func() ([]string, error) // one line per process: "pid command"
	Crontab   func() (string, error)
}

func (o *Options) defaults() error {
	if o.Home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		o.Home = h
	}
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.Processes == nil {
		o.Processes = listProcesses
	}
	if o.Crontab == nil {
		o.Crontab = userCrontab
	}
	return nil
}

// userConfig is a user-level agent config file and how to parse it.
type userConfig struct {
	rel, tool, parser string
}

var userConfigs = []userConfig{
	{".claude/settings.json", "claude-code", "hooks_json"},
	{".claude.json", "claude-code", "mcp_json"},
	{".codex/config.toml", "codex", "codex_toml"},
	{".codex/hooks.json", "codex", "hooks_json"},
	{".cursor/hooks.json", "cursor", "hooks_json"},
	{".cursor/mcp.json", "cursor", "mcp_json"},
	{".gemini/settings.json", "gemini-cli", "hooks_json"},
	{".codeium/windsurf/hooks.json", "windsurf", "hooks_json"},
	{".codeium/windsurf/mcp_config.json", "windsurf", "mcp_json"},
	{".kiro/settings/mcp.json", "kiro", "mcp_json"},
	{".trae/hooks.json", "trae", "hooks_json"},
	{".trae-cn/hooks.json", "trae", "hooks_json"},
	{".qoder/settings.json", "qoder", "hooks_json"},
	{".qoder-cn/settings.json", "qoder", "hooks_json"},
	{".codebuddy/settings.json", "codebuddy", "hooks_json"},
	{".codebuddy/mcp.json", "codebuddy", "mcp_json"},
}

// startup files where a payload could make itself persistent.
var startupFiles = []string{
	".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".zshenv",
	".config/fish/config.fish",
}

var startupGlobs = []string{
	".config/systemd/user/*.service", ".config/systemd/user/*.timer",
	".config/autostart/*.desktop", "Library/LaunchAgents/*.plist",
}

// Check runs all host checks.
func Check(s *scan.Scanner, o Options) (model.Target, error) {
	if err := o.defaults(); err != nil {
		return model.Target{}, err
	}
	t := model.Target{Kind: "host", Path: o.Home}
	var fs []model.Finding
	b := func(file, detail string) { fs = append(fs, s.Rules.Builtin("IOC-004", file, detail, s.Lang)) }

	// 1. the payload's runtime folder and variable
	if _, err := os.Lstat(filepath.Join(o.Home, ".cheopis")); err == nil {
		b("~/.cheopis", "folder exists (Bun runtime cache used by the AI-Hulud loader)")
	}
	if v := o.Getenv("CHEOPIS_BUN_CACHE"); v != "" {
		b("env:CHEOPIS_BUN_CACHE", "environment variable is set: "+v)
	}

	// 2. running processes
	procs, err := o.Processes()
	if err != nil {
		t.Warnings = append(t.Warnings, "process check skipped: "+err.Error())
	}
	self := fmt.Sprintf("%d ", os.Getpid())
	for _, p := range procs {
		if strings.HasPrefix(strings.TrimSpace(p), self) {
			continue
		}
		if marker.MatchString(p) {
			b("process", clip(p))
		}
	}

	// 3. persistence in startup files and crontab
	var startup []string
	for _, f := range startupFiles {
		startup = append(startup, filepath.Join(o.Home, f))
	}
	for _, g := range startupGlobs {
		m, _ := filepath.Glob(filepath.Join(o.Home, g))
		startup = append(startup, m...)
	}
	for _, f := range startup {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		t.Files++
		if loc := marker.FindIndex(data); loc != nil {
			b(tilde(o.Home, f), "startup file contains: "+clip(lineAt(data, loc[0])))
		}
	}
	if ct, err := o.Crontab(); err == nil {
		if loc := marker.FindStringIndex(ct); loc != nil {
			b("crontab", clip(lineAt([]byte(ct), loc[0])))
		}
	}

	// 4. user-level agent configs: same entry and file rules as repos,
	//    limited to the rules marked for the host.
	for _, uc := range userConfigs {
		abs := filepath.Join(o.Home, filepath.FromSlash(uc.rel))
		st, err := os.Lstat(abs)
		if err != nil || !st.Mode().IsRegular() || st.Size() > scan.MaxReadSize {
			continue
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			t.Warnings = append(t.Warnings, fmt.Sprintf("%s: %v", uc.rel, err))
			continue
		}
		t.Files++
		name := "~/" + uc.rel
		m := targets.Match{Tool: uc.tool, Parser: uc.parser}
		entries, err := extract.Parse(m, name, data)
		if err != nil {
			t.Warnings = append(t.Warnings, fmt.Sprintf("%s: cannot parse: %v", name, err))
		}
		for i := range entries {
			fs = append(fs, s.Rules.EvalEntry(&entries[i], "host", s.Lang)...)
			if strings.Contains(entries[i].Command, ".cheopis") {
				b(name, "agent config runs a program from ~/.cheopis: "+clip(entries[i].Command))
			}
		}
		fi := &rules.FileInfo{Rel: name, Parsers: []string{uc.parser}, Content: data, BlobSHA: rules.GitBlobSHA1(data)}
		fs = append(fs, s.Rules.EvalFile(fi, "host", s.Lang)...)
	}

	t.Events = scan.Group(fs)
	return t, nil
}

func listProcesses() ([]string, error) {
	switch runtime.GOOS {
	case "linux":
		dirs, err := filepath.Glob("/proc/[0-9]*")
		if err != nil {
			return nil, err
		}
		var out []string
		for _, d := range dirs {
			b, err := os.ReadFile(filepath.Join(d, "cmdline"))
			if err != nil || len(b) == 0 {
				continue
			}
			cmd := strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
			out = append(out, filepath.Base(d)+" "+cmd)
		}
		return out, nil
	case "darwin", "freebsd", "openbsd", "netbsd":
		b, err := exec.Command("ps", "-axww", "-o", "pid=,command=").Output()
		if err != nil {
			return nil, err
		}
		return strings.Split(strings.TrimSpace(string(b)), "\n"), nil
	default:
		return nil, fmt.Errorf("not supported on %s yet", runtime.GOOS)
	}
}

func userCrontab() (string, error) {
	if runtime.GOOS == "windows" {
		return "", fmt.Errorf("no crontab on windows")
	}
	b, err := exec.Command("crontab", "-l").Output()
	return string(b), err
}

func lineAt(b []byte, off int) string {
	s := strings.LastIndexByte(string(b[:off]), '\n') + 1
	e := strings.IndexByte(string(b[off:]), '\n')
	if e < 0 {
		return string(b[s:])
	}
	return string(b[s : off+e])
}

func tilde(home, p string) string {
	if rel, err := filepath.Rel(home, p); err == nil && !strings.HasPrefix(rel, "..") {
		return "~/" + filepath.ToSlash(rel)
	}
	return p
}

func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 160 {
		return string(r[:157]) + "..."
	}
	return s
}
