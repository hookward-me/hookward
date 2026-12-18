// SPDX-License-Identifier: Apache-2.0

// Package gitremote checks a remote repository before it is cloned. It makes
// a blobless, bare, depth-1 clone into a temporary directory (git trees only,
// no working tree), then fetches just the files the scan needs. It works with
// any git host: GitHub, Gitee, GitCode/AtomGit, GitLab, self-hosted.
//
// Nothing from the repository is checked out or run. Git hooks are disabled,
// the ext:: transport is refused and submodules are never fetched.
package gitremote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/hookward-me/hookward/internal/model"
	"github.com/hookward-me/hookward/internal/scan"
)

// ErrNoGit is returned when the git binary cannot be found.
var ErrNoGit = errors.New("git is not installed or not on PATH")

// Repo is a parsed remote location.
type Repo struct {
	CloneURL string // what git clones
	Label    string // host/path, for reports
	Ref      string // branch or tag; empty = the remote's default branch
	WebBase  string // https://host/path, empty when unknown (ssh, custom)
}

var (
	scpLike   = regexp.MustCompile(`^[\w.-]+@([\w.-]+):(.+)$`)
	shorthand = regexp.MustCompile(`^([\w-]+\.)+[a-z]{2,}/[^\s]+$`)
)

// Parse accepts a clone URL (https, ssh, git@host:path), a web URL with an
// optional /tree/<ref> or /-/tree/<ref>, or host/owner/repo.
func Parse(raw, ref string) (Repo, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "-") {
		return Repo{}, fmt.Errorf("invalid repository %q", raw)
	}
	if strings.HasPrefix(ref, "-") {
		return Repo{}, fmt.Errorf("invalid ref %q", ref)
	}
	if m := scpLike.FindStringSubmatch(raw); m != nil && !strings.Contains(raw, "://") {
		p := strings.TrimSuffix(m[2], ".git")
		return Repo{CloneURL: raw, Label: m[1] + "/" + p, Ref: ref}, nil
	}
	if !strings.Contains(raw, "://") {
		if !shorthand.MatchString(raw) {
			return Repo{}, fmt.Errorf("not a repository URL: %q (want https://host/owner/repo)", raw)
		}
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Repo{}, err
	}
	switch u.Scheme {
	case "https", "http", "ssh", "git":
	default:
		return Repo{}, fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	p := strings.Trim(u.Path, "/")
	// Web URLs: github/gitee/gitcode use /tree/<ref>, GitLab /-/tree/<ref>.
	for _, sep := range []string{"/-/tree/", "/tree/", "/src/branch/"} {
		if i := strings.Index(p, sep); i >= 0 {
			if ref == "" {
				ref = p[i+len(sep):]
			}
			p = p[:i]
			break
		}
	}
	p = strings.TrimSuffix(p, ".git")
	if p == "" {
		return Repo{}, fmt.Errorf("no repository path in %q", raw)
	}
	r := Repo{Label: u.Host + "/" + p, Ref: ref}
	if u.Scheme == "https" || u.Scheme == "http" {
		u.Path = "/" + p + ".git"
		u.RawQuery, u.Fragment = "", ""
		r.CloneURL = u.String()
		r.WebBase = u.Scheme + "://" + u.Host + "/" + p
	} else {
		r.CloneURL = raw
	}
	return r, nil
}

// Options tune a remote scan.
type Options struct {
	Git string // git binary; default "git"
	Dir string // parent for the temporary clone; default os.TempDir()
}

// Scan checks one remote repository.
func Scan(ctx context.Context, s *scan.Scanner, r Repo, o Options) (model.Target, error) {
	if o.Git == "" {
		o.Git = "git"
	}
	if _, err := exec.LookPath(o.Git); err != nil {
		return model.Target{}, ErrNoGit
	}
	tmp, err := os.MkdirTemp(o.Dir, "hookward-remote-*")
	if err != nil {
		return model.Target{}, err
	}
	defer os.RemoveAll(tmp)
	g := &gitDir{ctx: ctx, bin: o.Git, dir: tmp + "/repo"}

	args := []string{"clone", "--quiet", "--bare", "--filter=blob:none", "--depth", "1", "--no-tags"}
	if r.Ref != "" {
		args = append(args, "--branch", r.Ref)
	}
	args = append(args, "--", r.CloneURL, g.dir)
	if _, err := g.run(nil, "", args...); err != nil {
		return model.Target{}, fmt.Errorf("cannot clone %s: %w", r.Label, err)
	}
	ref := r.Ref
	if ref == "" {
		if out, err := g.run(nil, g.dir, "symbolic-ref", "--short", "HEAD"); err == nil {
			ref = strings.TrimSpace(string(out))
		}
	}
	label := r.Label
	if ref != "" {
		label += "@" + ref
	}
	src, err := newSource(g, label)
	if err != nil {
		return model.Target{}, err
	}
	cands := s.Candidates(src.paths())
	src.prefetch(cands)
	t := s.ScanSource(src, cands)
	t.Kind = "remote"
	return t, nil
}

type gitDir struct {
	ctx context.Context
	bin string
	dir string
}

// run executes git with settings that keep a hostile repository inert.
func (g *gitDir) run(stdin []byte, dir string, args ...string) ([]byte, error) {
	base := []string{
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "protocol.ext.allow=never",
		"-c", "submodule.recurse=false",
		"-c", "fetch.recurseSubmodules=false",
		"-c", "core.fsmonitor=false",
	}
	if dir != "" {
		base = append(base, "-C", dir)
	}
	cmd := exec.CommandContext(g.ctx, g.bin, append(base, args...)...)
	cmd.Env = append(os.Environ(), "GIT_LFS_SKIP_SMUDGE=1", "GIT_NO_REPLACE_OBJECTS=1")
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
			msg = msg[i+1:]
		}
		if msg != "" {
			return out, fmt.Errorf("%s", msg)
		}
		return out, err
	}
	return out, nil
}

type entry struct{ sha string }

// source serves files from the blobless clone. Blob contents and sizes are
// fetched on demand: asking git for sizes up front would fetch every blob.
type source struct {
	g     *gitDir
	label string
	files map[string]entry

	mu    sync.Mutex
	have  map[string]bool // shas fetched
	cache map[string][]byte
}

func newSource(g *gitDir, label string) (*source, error) {
	out, err := g.run(nil, g.dir, "ls-tree", "-r", "-z", "--full-tree", "HEAD")
	if err != nil {
		return nil, fmt.Errorf("cannot list files: %w", err)
	}
	files := map[string]entry{}
	for _, rec := range bytes.Split(out, []byte{0}) {
		meta, path, ok := bytes.Cut(rec, []byte{'\t'})
		if !ok {
			continue
		}
		f := strings.Fields(string(meta)) // mode type sha
		// Skip symlinks (120000) and submodules (commit), as local scans do.
		if len(f) == 3 && f[1] == "blob" && f[0] != "120000" {
			files[string(path)] = entry{sha: f[2]}
		}
	}
	return &source{g: g, label: label, files: files, have: map[string]bool{}, cache: map[string][]byte{}}, nil
}

func (s *source) paths() []string {
	out := make([]string, 0, len(s.files))
	for p := range s.files {
		out = append(out, p)
	}
	return out
}

// prefetch fetches the blobs of rels in one request.
func (s *source) prefetch(rels []string) {
	var shas []string
	s.mu.Lock()
	for _, r := range rels {
		if e, ok := s.files[r]; ok && !s.have[e.sha] {
			shas = append(shas, e.sha)
		}
	}
	s.mu.Unlock()
	if len(shas) == 0 {
		return
	}
	_, err := s.g.run([]byte(strings.Join(shas, "\n")+"\n"), s.g.dir,
		"-c", "fetch.negotiationAlgorithm=noop", "fetch", "--quiet", "origin",
		"--no-tags", "--no-write-fetch-head", "--recurse-submodules=no", "--filter=blob:none", "--stdin")
	if err == nil {
		s.mu.Lock()
		for _, sha := range shas {
			s.have[sha] = true
		}
		s.mu.Unlock()
	}
	// On error, reads fall back to git's own on-demand fetch.
}

func (s *source) Label() string { return s.label }

func (s *source) Stat(rel string) (int64, bool) {
	e, ok := s.files[rel]
	if !ok {
		return 0, false
	}
	s.prefetch([]string{rel})
	out, err := s.g.run(nil, s.g.dir, "cat-file", "-s", e.sha)
	if err != nil {
		return 0, true
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	return n, true
}

func (s *source) Read(rel string) ([]byte, error) {
	e, ok := s.files[rel]
	if !ok {
		return nil, os.ErrNotExist
	}
	s.mu.Lock()
	if b, ok := s.cache[rel]; ok {
		s.mu.Unlock()
		return b, nil
	}
	s.mu.Unlock()
	s.prefetch([]string{rel})
	cmd := exec.CommandContext(s.g.ctx, s.g.bin, "-C", s.g.dir, "cat-file", "blob", e.sha)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	b, rerr := io.ReadAll(io.LimitReader(out, int64(scan.MaxReadSize)+1))
	io.Copy(io.Discard, out)
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	if rerr != nil {
		return nil, rerr
	}
	var terr error
	if len(b) > scan.MaxReadSize {
		b, terr = b[:scan.MaxReadSize], scan.ErrTruncated
	}
	s.mu.Lock()
	s.cache[rel] = b
	s.mu.Unlock()
	return b, terr
}
