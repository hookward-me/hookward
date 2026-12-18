// SPDX-License-Identifier: Apache-2.0

// Package githook installs git hooks that run hookward after every pull,
// checkout and rebase. Agents trust a project once; configs that a later
// pull brings in are not shown to the user again, so the scan has to run
// on every change, not only on the first clone.
//
// The hooks only warn: post-* hooks cannot undo a pull.
package githook

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Marker identifies hooks written by hookward.
const Marker = "# installed by hookward hook install"

// Hooks are the git hooks hookward installs.
var Hooks = []string{"post-checkout", "post-merge", "post-rewrite"}

// ErrForeignHook means a hook of the same name exists and is not ours.
var ErrForeignHook = errors.New("a hook with this name already exists and was not installed by hookward")

// Script returns the hook body. bin is hookward's absolute path at install
// time; the hook falls back to PATH if the binary has moved.
func Script(bin string) string {
	return `#!/bin/sh
` + Marker + `
# Scans AI agent configs (hooks, rules, MCP, tasks) after git changes them.
# Remove with: hookward hook uninstall
HW=` + shellQuote(bin) + `
[ -x "$HW" ] || HW=$(command -v hookward 2>/dev/null) || exit 0
top=$(git rev-parse --show-toplevel 2>/dev/null) || exit 0
"$HW" repo --quiet --min-severity medium "$top" >&2
case $? in
  1|2) echo "hookward: do not open this repository in an AI coding agent until the findings above are checked." >&2 ;;
esac
exit 0
`
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Result reports what Install or Uninstall did to each hook.
type Result struct {
	Hook   string
	Path   string
	Action string // installed | updated | removed | skipped
	Err    error
}

func git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return "", errors.New(msg)
		}
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// HooksDir returns the repository's hooks directory. It refuses one that
// lies in the working tree (core.hooksPath pointing at, say, .husky): that
// directory is shared through the repository and belongs to its owners.
func HooksDir(repo string) (string, error) {
	if _, err := exec.LookPath("git"); err != nil {
		return "", errors.New("git is not installed or not on PATH")
	}
	abs, err := filepath.Abs(repo)
	if err != nil {
		return "", err
	}
	hooks, err := git(abs, "rev-parse", "--path-format=absolute", "--git-path", "hooks")
	if err != nil {
		return "", fmt.Errorf("%s is not a git repository: %w", repo, err)
	}
	common, err := git(abs, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return "", err
	}
	if !within(hooks, common) {
		return "", fmt.Errorf("hooks directory %s is outside .git (core.hooksPath); add hookward to it by hand: %s repo --quiet --min-severity medium .", hooks, "hookward")
	}
	return hooks, nil
}

func within(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// InstallDir writes the hooks into dir. A hook that exists and is not
// ours is left alone.
func InstallDir(dir, bin string) []Result {
	var out []Result
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return []Result{{Path: dir, Action: "skipped", Err: err}}
	}
	body := []byte(Script(bin))
	for _, h := range Hooks {
		p := filepath.Join(dir, h)
		r := Result{Hook: h, Path: p, Action: "installed"}
		if old, err := os.ReadFile(p); err == nil {
			if !bytes.Contains(old, []byte(Marker)) {
				r.Action, r.Err = "skipped", ErrForeignHook
				out = append(out, r)
				continue
			}
			r.Action = "updated"
		}
		if err := os.WriteFile(p, body, 0o755); err != nil {
			r.Action, r.Err = "skipped", err
		} else {
			os.Chmod(p, 0o755) // WriteFile keeps an existing file's mode
		}
		out = append(out, r)
	}
	return out
}

// UninstallDir removes our hooks from dir and leaves others alone.
func UninstallDir(dir string) []Result {
	var out []Result
	for _, h := range Hooks {
		p := filepath.Join(dir, h)
		old, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if !bytes.Contains(old, []byte(Marker)) {
			out = append(out, Result{Hook: h, Path: p, Action: "skipped", Err: ErrForeignHook})
			continue
		}
		r := Result{Hook: h, Path: p, Action: "removed"}
		r.Err = os.Remove(p)
		out = append(out, r)
	}
	return out
}

// TemplateDir is where --global keeps hooks for new clones.
func TemplateDir(configHome string) string {
	return filepath.Join(configHome, "hookward", "git-template")
}

// InstallGlobal puts the hooks in a git template directory and points
// init.templateDir at it, so every later clone or init gets them. An
// init.templateDir the user already set is not replaced.
func InstallGlobal(configHome, bin string) ([]Result, error) {
	tmpl := TemplateDir(configHome)
	cur, _ := exec.Command("git", "config", "--global", "--get", "init.templateDir").Output()
	if c := strings.TrimSpace(string(cur)); c != "" && c != tmpl {
		return nil, fmt.Errorf("init.templateDir is already set to %s; copy the hooks from `hookward hook script` into its hooks/ folder instead", c)
	}
	res := InstallDir(filepath.Join(tmpl, "hooks"), bin)
	if out, err := exec.Command("git", "config", "--global", "init.templateDir", tmpl).CombinedOutput(); err != nil {
		return res, fmt.Errorf("git config: %v: %s", err, out)
	}
	return res, nil
}

// UninstallGlobal removes the template hooks and the init.templateDir
// setting, if it is ours.
func UninstallGlobal(configHome string) ([]Result, error) {
	tmpl := TemplateDir(configHome)
	res := UninstallDir(filepath.Join(tmpl, "hooks"))
	cur, _ := exec.Command("git", "config", "--global", "--get", "init.templateDir").Output()
	if strings.TrimSpace(string(cur)) == tmpl {
		if out, err := exec.Command("git", "config", "--global", "--unset", "init.templateDir").CombinedOutput(); err != nil {
			return res, fmt.Errorf("git config: %v: %s", err, out)
		}
	}
	return res, nil
}
