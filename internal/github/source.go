// SPDX-License-Identifier: Apache-2.0

package github

import (
	"context"
	"sync"

	"github.com/hookward-me/hookward/internal/scan"
)

// remoteSource serves a repository's files from the git tree and blob APIs.
// Symlinks (mode 120000) and submodules are not files and are skipped, as
// in local scans.
type remoteSource struct {
	ctx   context.Context
	c     *Client
	repo  string
	label string
	files map[string]TreeEntry

	mu    sync.Mutex
	cache map[string][]byte
}

func newRemoteSource(ctx context.Context, c *Client, repo, label string, tree []TreeEntry) *remoteSource {
	files := map[string]TreeEntry{}
	for _, e := range tree {
		if e.Type == "blob" && e.Mode != "120000" {
			files[e.Path] = e
		}
	}
	return &remoteSource{ctx: ctx, c: c, repo: repo, label: label, files: files, cache: map[string][]byte{}}
}

func (r *remoteSource) paths() []string {
	out := make([]string, 0, len(r.files))
	for p := range r.files {
		out = append(out, p)
	}
	return out
}

func (r *remoteSource) Label() string { return r.label }

func (r *remoteSource) Stat(rel string) (int64, bool) {
	e, ok := r.files[rel]
	return e.Size, ok
}

func (r *remoteSource) Read(rel string) ([]byte, error) {
	r.mu.Lock()
	if b, ok := r.cache[rel]; ok {
		r.mu.Unlock()
		return b, nil
	}
	r.mu.Unlock()
	e, ok := r.files[rel]
	if !ok {
		return nil, ErrNotFound
	}
	b, err := r.c.Blob(r.ctx, r.repo, e.SHA)
	if err != nil {
		return nil, err
	}
	var rerr error
	if len(b) > scan.MaxReadSize {
		b, rerr = b[:scan.MaxReadSize], scan.ErrTruncated
	}
	r.mu.Lock()
	r.cache[rel] = b
	r.mu.Unlock()
	return b, rerr
}
