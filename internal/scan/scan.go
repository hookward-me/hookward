// SPDX-License-Identifier: Apache-2.0

// Package scan walks directories, finds repositories and agent config files,
// runs the rules and groups findings into events. It only reads files: it
// never runs, imports or follows anything it finds.
package scan

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hookward-me/hookward/internal/extract"
	"github.com/hookward-me/hookward/internal/ignore"
	"github.com/hookward-me/hookward/internal/model"
	"github.com/hookward-me/hookward/internal/rules"
	"github.com/hookward-me/hookward/internal/targets"
)

// MaxReadSize caps how much of one file is read into memory.
const MaxReadSize = 20 << 20

// skipDirs are never descended into: they are large and are not where agent
// configs live.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"__pycache__": true, ".tox": true, "target": true, ".next": true, ".nuxt": true,
	".cache": true, ".gradle": true, ".terraform": true, "bower_components": true,
	".yarn": true, ".pnpm-store": true,
}

// Scanner holds the loaded targets and rules.
type Scanner struct {
	Targets *targets.Spec
	Rules   *rules.Set
	Lang    string
}

// New loads the embedded targets and rules.
func New(lang string) (*Scanner, error) {
	t, err := targets.Load()
	if err != nil {
		return nil, err
	}
	r, err := rules.Load()
	if err != nil {
		return nil, err
	}
	return &Scanner{Targets: t, Rules: r, Lang: lang}, nil
}

type candidate struct {
	abs     string
	matches []targets.Match
}

// Paths scans each path. Every git repository found under a path becomes
// its own target; a path with no repository is scanned as a plain
// directory.
func (s *Scanner) Paths(paths []string) ([]model.Target, error) {
	var out []model.Target
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		st, err := os.Stat(abs)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			return nil, fmt.Errorf("%s: not a directory", p)
		}
		ts, err := s.walk(abs)
		if err != nil {
			return nil, err
		}
		out = append(out, ts...)
	}
	return out, nil
}

func (s *Scanner) walk(root string) ([]model.Target, error) {
	var (
		repos      []string
		cands      []candidate
		walkErrors []string
	)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			walkErrors = append(walkErrors, err.Error())
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if _, err := os.Lstat(filepath.Join(p, ".git")); err == nil {
				repos = append(repos, p)
			}
			if p != root && skipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil // never follow links out of the tree
		}
		rel, _ := filepath.Rel(root, p)
		if m := s.Targets.MatchAll(filepath.ToSlash(rel)); len(m) > 0 {
			cands = append(cands, candidate{abs: p, matches: m})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Assign each candidate to the deepest repository that contains it.
	kind := "repo"
	if len(repos) == 0 {
		repos, kind = []string{root}, "dir"
	}
	sort.Slice(repos, func(i, j int) bool { return len(repos[i]) > len(repos[j]) })
	byRepo := map[string][]string{}
	for _, c := range cands {
		owner := ""
		for _, r := range repos {
			if within(r, c.abs) {
				owner = r
				break
			}
		}
		if owner == "" {
			continue // outside every repo: belongs to no target
		}
		rel, _ := filepath.Rel(owner, c.abs)
		byRepo[owner] = append(byRepo[owner], filepath.ToSlash(rel))
	}
	sort.Strings(repos)
	var out []model.Target
	for _, r := range repos {
		t := s.ScanSource(localSource{root: r}, s.Candidates(byRepo[r]))
		t.Kind = kind
		out = append(out, t)
	}
	if len(walkErrors) > 0 && len(out) > 0 {
		out[0].Warnings = append(out[0].Warnings, walkErrors...)
	}
	return out, nil
}

// Source is a tree of files to scan: a local directory or a remote
// repository. Paths are slash-separated and relative to the repo root.
type Source interface {
	// Label names the source in reports.
	Label() string
	// Stat returns the size of a regular file, and false for anything else
	// (missing, a directory, a symlink).
	Stat(rel string) (int64, bool)
	// Read returns at most MaxReadSize bytes; errTruncated (wrapped or not)
	// means the start of a larger file was returned.
	Read(rel string) ([]byte, error)
}

// ErrTruncated is returned by Source.Read with the first MaxReadSize bytes.
var ErrTruncated = errTruncated

type localSource struct{ root string }

func (l localSource) Label() string { return l.root }

func (l localSource) abs(rel string) (string, bool) {
	p := filepath.Join(l.root, filepath.FromSlash(rel))
	return p, within(l.root, p)
}

func (l localSource) Stat(rel string) (int64, bool) {
	p, ok := l.abs(rel)
	if !ok {
		return 0, false
	}
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() {
		return 0, false
	}
	return st.Size(), true
}

func (l localSource) Read(rel string) ([]byte, error) {
	p, ok := l.abs(rel)
	if !ok {
		return nil, errors.New("outside the repository")
	}
	return readCapped(p)
}

// Candidates filters a file list down to the files the targets cover,
// skipping vendored and generated directories.
func (s *Scanner) Candidates(rels []string) []string {
	var out []string
	for _, rel := range rels {
		skip := false
		for _, seg := range strings.Split(path.Dir(rel), "/") {
			if skipDirs[seg] {
				skip = true
				break
			}
		}
		if !skip && len(s.Targets.MatchAll(rel)) > 0 {
			out = append(out, rel)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Scanner) existingRefs(src Source, refs []string) []string {
	var out []string
	for _, r := range refs {
		if _, ok := src.Stat(r); !ok {
			continue
		}
		vendored := false
		for _, seg := range strings.Split(r, "/") {
			vendored = vendored || skipDirs[seg]
		}
		if !vendored {
			out = append(out, r)
		}
	}
	return out
}

// ScanSource checks the candidate files of one repository.
func (s *Scanner) ScanSource(src Source, cands []string) model.Target {
	t := model.Target{Path: src.Label()}
	ign := &ignore.List{}
	if _, ok := src.Stat(".hookward-ignore"); ok {
		if data, err := src.Read(".hookward-ignore"); err == nil {
			var warn []string
			ign, warn = ignore.Parse(data)
			t.Warnings = append(t.Warnings, warn...)
		}
	}

	var (
		findings []model.Finding
		refFrom  = map[string][]string{}
		runs     = map[string]bool{} // refs that a hook, task or MCP server runs
		isCand   = map[string]bool{}
	)
	read := func(rel string) ([]byte, bool) {
		content, err := src.Read(rel)
		if err != nil {
			t.Warnings = append(t.Warnings, fmt.Sprintf("%s: %v", rel, err))
			if !errors.Is(err, errTruncated) {
				return nil, false
			}
		}
		t.Files++
		return content, true
	}
	for _, rel := range cands {
		isCand[rel] = true
		content, ok := read(rel)
		if !ok {
			continue
		}
		fi := &rules.FileInfo{Rel: rel, Content: content, BlobSHA: rules.GitBlobSHA1(content)}
		for _, m := range s.Targets.MatchAll(rel) {
			fi.Parsers = append(fi.Parsers, m.Parser)
			entries, err := extract.Parse(m, rel, content)
			if err != nil {
				t.Warnings = append(t.Warnings, fmt.Sprintf("%s: cannot parse as %s: %v", rel, m.Parser, err))
			}
			for i := range entries {
				// Only scripts that exist in the repo count: a path into
				// node_modules or an unbuilt dist/ is not repo content.
				entries[i].Refs = s.existingRefs(src, entries[i].Refs)
				findings = append(findings, s.Rules.EvalEntry(&entries[i], "repo", s.Lang)...)
				for _, ref := range entries[i].Refs {
					refFrom[ref] = appendUnique(refFrom[ref], rel)
					// Only what an agent or editor runs by itself is read:
					// CI run steps and prose mentions are checked by size.
					switch entries[i].Kind {
					case model.KindHook, model.KindTask, model.KindMCP:
						runs[ref] = true
					}
				}
			}
		}
		findings = append(findings, s.Rules.EvalFile(fi, "repo", s.Lang)...)
	}

	// Scripts that entries point to: size, line length, content, IOCs.
	// Scripts only mentioned in instructions are checked by size alone, to
	// keep remote scans cheap.
	for _, ref := range sortedKeys(refFrom) {
		size, _ := src.Stat(ref)
		ri := &rules.RefInfo{Rel: ref, Size: size, From: refFrom[ref]}
		if !runs[ref] {
			findings = append(findings, s.Rules.EvalRef(ri, "repo", s.Lang)...)
			continue
		}
		content, ok := read(ref)
		if !ok {
			continue
		}
		if isCand[ref] {
			t.Files-- // already counted as a candidate
		}
		ri.Content, ri.MaxLineLen = content, rules.MaxLineLen(content)
		findings = append(findings, s.Rules.EvalRef(ri, "repo", s.Lang)...)
		if !isCand[ref] {
			fi := &rules.FileInfo{Rel: ref, Parsers: []string{"ref"}, Content: content, BlobSHA: rules.GitBlobSHA1(content)}
			findings = append(findings, s.Rules.EvalFile(fi, "repo", s.Lang)...)
		}
	}

	var kept []model.Finding
	for _, f := range findings {
		if !ign.Ignored(f.RuleID, f.File) {
			kept = append(kept, f)
		}
	}
	t.Events = Group(kept)
	return t
}

// Group merges findings that share a file (directly or through refs) into
// events. An event with both a trigger and a payload is a chain and is
// raised to critical.
func Group(fs []model.Finding) []model.Event {
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if parent[x] == "" || parent[x] == x {
			parent[x] = x
			return x
		}
		parent[x] = find(parent[x])
		return parent[x]
	}
	union := func(a, b string) { parent[find(a)] = find(b) }
	for _, f := range fs {
		find(f.File)
		for _, r := range f.Refs {
			union(r, f.File)
		}
	}
	groups := map[string]*model.Event{}
	var order []string
	for _, f := range fs {
		k := find(f.File)
		e := groups[k]
		if e == nil {
			e = &model.Event{}
			groups[k] = e
			order = append(order, k)
		}
		e.Findings = append(e.Findings, f)
	}
	var out []model.Event
	for _, k := range order {
		e := groups[k]
		trigger, payload := false, false
		for _, f := range e.Findings {
			if f.Severity > e.Severity {
				e.Severity = f.Severity
			}
			trigger = trigger || f.Role == "trigger"
			payload = payload || f.Role == "payload"
			e.Files = appendUnique(e.Files, f.File)
		}
		if trigger && payload {
			e.Chain, e.Severity = true, model.Critical
		}
		sort.SliceStable(e.Findings, func(i, j int) bool { return e.Findings[i].Severity > e.Findings[j].Severity })
		sort.Strings(e.Files)
		out = append(out, *e)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity > out[j].Severity })
	return out
}

// ---- helpers ----

var errTruncated = errors.New("larger than 20 MB, only the start was read")

func readCapped(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxReadSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxReadSize {
		return b[:MaxReadSize], errTruncated
	}
	return b, nil
}

func within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	rel = filepath.ToSlash(rel)
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, "../") && !path.IsAbs(rel))
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func sortedKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
