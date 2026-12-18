// SPDX-License-Identifier: Apache-2.0

// Package github scans GitHub accounts and repositories through the REST
// API, without cloning. It needs only read access. Gitee's v5 API follows
// GitHub's closely enough to share the code (see NewGitee).
package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ErrNotFound is returned for 404 responses.
var ErrNotFound = errors.New("not found")

// ErrRateLimited is returned once GitHub's rate limit is reached; every
// later call fails fast with it instead of hitting the API again.
var ErrRateLimited = errors.New("API rate limit reached; set GITHUB_TOKEN (GITEE_TOKEN for Gitee) or try again after the reset")

// Client is a minimal GitHub REST client.
type Client struct {
	Base  string // API root, e.g. https://api.github.com
	Token string // optional; without it GitHub allows 60 requests an hour
	HTTP  *http.Client
	Host  string // web host for labels and links, e.g. github.com

	tokenInQuery bool // Gitee: access_token query parameter
	hasActivity  bool // GitHub's repository activity API (push times)

	limited atomic.Bool
	resetAt atomic.Int64
}

// RateLimited reports whether the rate limit was hit, and when it resets.
func (c *Client) RateLimited() (bool, time.Time) {
	return c.limited.Load(), time.Unix(c.resetAt.Load(), 0)
}

// NewClient returns a client for api.github.com or a GitHub Enterprise
// API root.
func NewClient(base, token string) *Client {
	if base == "" {
		base = "https://api.github.com"
	}
	host := "github.com"
	if u, err := url.Parse(base); err == nil && u.Host != "api.github.com" {
		host = strings.TrimPrefix(u.Host, "api.") // GitHub Enterprise: api.example.com or example.com/api/v3
	}
	return &Client{Base: strings.TrimRight(base, "/"), Token: token, HTTP: &http.Client{Timeout: 60 * time.Second},
		Host: host, hasActivity: true}
}

// NewGitee returns a client for Gitee's v5 API. Gitee has no repository
// activity API, so commit dates cannot be checked against push times.
func NewGitee(base, token string) *Client {
	if base == "" {
		base = "https://gitee.com/api/v5"
	}
	return &Client{Base: strings.TrimRight(base, "/"), Token: token, HTTP: &http.Client{Timeout: 60 * time.Second},
		Host: "gitee.com", tokenInQuery: true}
}

var nextLink = regexp.MustCompile(`<([^>]+)>;\s*rel=["']next["']`)

// get fetches one page into v and returns the next page's URL, if any.
func (c *Client) get(ctx context.Context, pathOrURL string, v any) (string, error) {
	if c.limited.Load() {
		return "", ErrRateLimited
	}
	u := pathOrURL
	if !strings.HasPrefix(u, "http") {
		u = c.Base + pathOrURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "hookward")
	if c.Token != "" && c.tokenInQuery {
		q := req.URL.Query()
		q.Set("access_token", c.Token) // next-page links from Gitee do not carry it
		req.URL.RawQuery = q.Encode()
	} else if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return "", ErrNotFound
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests:
		if resp.Header.Get("X-RateLimit-Remaining") == "0" {
			if n, err := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64); err == nil {
				c.resetAt.Store(n)
			}
			c.limited.Store(true)
			return "", ErrRateLimited
		}
		fallthrough
	case resp.StatusCode >= 300:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("GET %s: %s: %s", redact(u), resp.Status, strings.TrimSpace(string(body)))
	}
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		return "", fmt.Errorf("GET %s: %w", redact(u), err)
	}
	if m := nextLink.FindStringSubmatch(resp.Header.Get("Link")); m != nil {
		return m[1], nil
	}
	return "", nil
}

func redact(u string) string {
	if p, err := url.Parse(u); err == nil {
		return p.Path
	}
	return u
}

// getAll follows pagination up to maxPages (0 = no limit).
func getAll[T any](ctx context.Context, c *Client, path string, maxPages int) ([]T, error) {
	var out []T
	next := path
	for page := 0; next != "" && (maxPages == 0 || page < maxPages); page++ {
		var items []T
		n, err := c.get(ctx, next, &items)
		if err != nil {
			return out, err
		}
		out = append(out, items...)
		next = n
	}
	return out, nil
}

// Repo is the part of a repository object hookward uses.
type Repo struct {
	Name          string    `json:"name"`
	FullName      string    `json:"full_name"`
	Description   string    `json:"description"`
	DefaultBranch string    `json:"default_branch"`
	Fork          bool      `json:"fork"`
	Archived      bool      `json:"archived"`
	Size          int       `json:"size"`
	CreatedAt     time.Time `json:"created_at"`
	PushedAt      time.Time `json:"pushed_at"`
}

// ListRepos lists an organization's or user's repositories. With kind
// "self" it lists the repos the token's user can access.
func (c *Client) ListRepos(ctx context.Context, kind, name string) ([]Repo, error) {
	var p string
	switch kind {
	case "org":
		p = "/orgs/" + url.PathEscape(name) + "/repos?type=all&per_page=100"
	case "user":
		p = "/users/" + url.PathEscape(name) + "/repos?type=owner&per_page=100"
	case "self":
		p = "/user/repos?affiliation=owner,organization_member&per_page=100"
	default:
		return nil, fmt.Errorf("unknown account kind %q", kind)
	}
	return getAll[Repo](ctx, c, p, 0)
}

// GetRepo fetches one repository.
func (c *Client) GetRepo(ctx context.Context, fullName string) (Repo, error) {
	var r Repo
	_, err := c.get(ctx, "/repos/"+fullName, &r)
	return r, err
}

// TreeEntry is one path in a git tree.
type TreeEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size int64  `json:"size"`
}

// Tree lists every path at ref. truncated is true when GitHub cut the list
// (very large repositories).
func (c *Client) Tree(ctx context.Context, fullName, ref string) ([]TreeEntry, bool, error) {
	var t struct {
		Truncated bool        `json:"truncated"`
		Tree      []TreeEntry `json:"tree"`
	}
	_, err := c.get(ctx, "/repos/"+fullName+"/git/trees/"+url.PathEscape(ref)+"?recursive=1", &t)
	return t.Tree, t.Truncated, err
}

// Blob downloads a blob's content.
func (c *Client) Blob(ctx context.Context, fullName, sha string) ([]byte, error) {
	var b struct {
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	if _, err := c.get(ctx, "/repos/"+fullName+"/git/blobs/"+sha, &b); err != nil {
		return nil, err
	}
	if b.Encoding != "base64" {
		return []byte(b.Content), nil
	}
	return base64.StdEncoding.DecodeString(strings.ReplaceAll(b.Content, "\n", ""))
}

// Commit is the latest commit that touched a path.
type Commit struct {
	SHA    string
	Date   time.Time // committer date, set by whoever made the commit
	Author string
	Msg    string
}

// LastCommit returns the newest commit on ref that touched path.
func (c *Client) LastCommit(ctx context.Context, fullName, ref, path string) (Commit, error) {
	var list []struct {
		SHA    string `json:"sha"`
		Commit struct {
			Message   string `json:"message"`
			Committer struct {
				Name string    `json:"name"`
				Date time.Time `json:"date"`
			} `json:"committer"`
		} `json:"commit"`
	}
	q := url.Values{"path": {path}, "sha": {ref}, "per_page": {"1"}}
	if _, err := c.get(ctx, "/repos/"+fullName+"/commits?"+q.Encode(), &list); err != nil {
		return Commit{}, err
	}
	if len(list) == 0 {
		return Commit{}, ErrNotFound
	}
	l := list[0]
	return Commit{SHA: l.SHA, Date: l.Commit.Committer.Date, Author: l.Commit.Committer.Name, Msg: l.Commit.Message}, nil
}

// Activity is one repository activity (push, force push ...). Its
// timestamp is set by GitHub, not by the pusher.
type Activity struct {
	After     string    `json:"after"`
	Type      string    `json:"activity_type"`
	Timestamp time.Time `json:"timestamp"`
	Actor     struct {
		Login string `json:"login"`
	} `json:"actor"`
}

// Activities lists recent pushes to a branch, newest first.
func (c *Client) Activities(ctx context.Context, fullName, branch string) ([]Activity, error) {
	q := url.Values{"ref": {"refs/heads/" + branch}, "per_page": {"100"}}
	return getAll[Activity](ctx, c, "/repos/"+fullName+"/activity?"+q.Encode(), 3)
}
