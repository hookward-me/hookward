// SPDX-License-Identifier: Apache-2.0

// Package targets says which files to read and how to parse them. The list
// lives in targets.yaml so a new tool or a format change is a data edit.
package targets

import (
	_ "embed"
	"fmt"
	"path"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed targets.yaml
var targetsYAML []byte

// File is one glob of one tool.
type File struct {
	Glob   string `yaml:"glob"`
	Parser string `yaml:"parser"`
	Always bool   `yaml:"always"`
}

// Tool groups the files of one AI tool.
type Tool struct {
	Tool  string `yaml:"tool"`
	Files []File `yaml:"files"`
}

// Spec is the whole target list.
type Spec struct {
	Tools []Tool `yaml:"tools"`
}

// Match is a file that matched a glob.
type Match struct {
	Tool   string
	Parser string
	Always bool
	// ProjectDir is the repo-relative directory the matched glob starts in,
	// for example "packages/web" for "packages/web/.claude/settings.json".
	// Hook commands run there, so local script paths resolve against it.
	ProjectDir string
}

var parsers = map[string]bool{
	"hooks_json": true, "mcp_json": true, "codex_toml": true, "vscode_tasks": true,
	"workflow": true, "action": true, "instruction": true, "raw": true, "readme": true,
	"kiro_hooks": true, "script_hook": true,
}

// Load parses the embedded target list.
func Load() (*Spec, error) {
	var s Spec
	if err := yaml.Unmarshal(targetsYAML, &s); err != nil {
		return nil, fmt.Errorf("targets.yaml: %w", err)
	}
	for _, t := range s.Tools {
		for _, f := range t.Files {
			if !parsers[f.Parser] {
				return nil, fmt.Errorf("targets.yaml: tool %s: unknown parser %q", t.Tool, f.Parser)
			}
			if _, err := path.Match(strings.ReplaceAll(f.Glob, "**", "x"), "x"); err != nil {
				return nil, fmt.Errorf("targets.yaml: tool %s: bad glob %q", t.Tool, f.Glob)
			}
		}
	}
	return &s, nil
}

// MatchAll returns every target the slash-separated, repo-relative path
// matches. A file can belong to several tools.
func (s *Spec) MatchAll(rel string) []Match {
	var out []Match
	for _, t := range s.Tools {
		for _, f := range t.Files {
			if dir, ok := MatchSuffix(f.Glob, rel); ok {
				out = append(out, Match{Tool: t.Tool, Parser: f.Parser, Always: f.Always, ProjectDir: dir})
			}
		}
	}
	return out
}

// MatchSuffix reports whether glob matches rel or a tail of rel that starts
// at a directory boundary. It returns the directory before the matched part.
// A glob that starts with "/" matches at the repository root only.
func MatchSuffix(glob, rel string) (string, bool) {
	rootOnly := strings.HasPrefix(glob, "/")
	gs := strings.Split(strings.TrimPrefix(glob, "/"), "/")
	rs := strings.Split(rel, "/")
	for start := 0; start < len(rs) && (start == 0 || !rootOnly); start++ {
		if matchSegs(gs, rs[start:]) {
			return strings.Join(rs[:start], "/"), true
		}
	}
	return "", false
}

func matchSegs(g, r []string) bool {
	for len(g) > 0 {
		if g[0] == "**" {
			for i := 0; i <= len(r); i++ {
				if matchSegs(g[1:], r[i:]) {
					return true
				}
			}
			return false
		}
		if len(r) == 0 {
			return false
		}
		if ok, _ := path.Match(g[0], r[0]); !ok {
			return false
		}
		g, r = g[1:], r[1:]
	}
	return len(r) == 0
}
