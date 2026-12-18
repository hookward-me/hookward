// SPDX-License-Identifier: Apache-2.0

package github

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hookward-me/hookward/internal/model"
	"github.com/hookward-me/hookward/internal/scan"
)

// Options selects what to scan.
type Options struct {
	Kind            string   // org | user | self
	Name            string   // org or user name
	Repos           []string // owner/name; when set, only these repos
	IncludeForks    bool
	IncludeArchived bool
	MaxRepos        int // 0 = no limit
	Workers         int
	Now             func() time.Time
}

// kit repos the AI-Hulud operator created in victims' accounts (AIR report).
var kitRepos = map[string]string{
	"deploy-pipeline-action": "Shared pipeline deploy hook for CI/CD workflows",
	"deploy-hook-action":     "Shared deploy hook used across CI pipelines",
	"deploy-utils-action":    "Shared deployment utilities for pipelines",
	"ledger-sync":            "Internal ledger reconciliation service",
}

// markerName is the "<word>-<word>-<4 or 5 digits>" pattern of the marker
// repos, e.g. russian-ciphers-<number>.
var markerName = regexp.MustCompile(`^[a-z]+-[a-z]+-\d{4,5}$`)

// pushGap is how much later than its commit date a config change may be
// pushed before hookward calls the date suspicious.
const pushGap = 72 * time.Hour

// Scan checks an account: its repository list, then each repository's
// files, then the dates of the commits that touched flagged files.
func Scan(ctx context.Context, c *Client, s *scan.Scanner, o Options) ([]model.Target, error) {
	if o.Workers <= 0 {
		o.Workers = 4
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	var (
		repos []Repo
		err   error
	)
	var lookupWarn []string
	if len(o.Repos) > 0 {
		// One missing or private repo should not stop the rest.
		for i, full := range o.Repos {
			r, err := c.GetRepo(ctx, full)
			if errors.Is(err, ErrRateLimited) {
				lookupWarn = append(lookupWarn, fmt.Sprintf("%d repositories were not looked up", len(o.Repos)-i))
				break
			}
			if err != nil {
				lookupWarn = append(lookupWarn, fmt.Sprintf("%s: %v", full, err))
				continue
			}
			repos = append(repos, r)
		}
		if len(repos) == 0 {
			return nil, fmt.Errorf("no repository could be read: %s", strings.Join(lookupWarn, "; "))
		}
	} else if repos, err = c.ListRepos(ctx, o.Kind, o.Name); err != nil {
		return nil, err
	}

	label := c.Host + "/" + o.Name
	if o.Kind == "self" || o.Name == "" {
		label = "github.com (token user)"
	}
	account := model.Target{Kind: "account", Path: label}
	account.Warnings = append(account.Warnings, lookupWarn...)
	var accFindings []model.Finding
	var todo []Repo
	for _, r := range repos {
		accFindings = append(accFindings, checkRepoMeta(c.Host, s, r, o.Now())...)
		if (r.Fork && !o.IncludeForks) || (r.Archived && !o.IncludeArchived) || r.Size == 0 && r.DefaultBranch == "" {
			continue
		}
		todo = append(todo, r)
	}
	account.Files = len(repos)
	account.Events = scan.Group(accFindings)
	if o.MaxRepos > 0 && len(todo) > o.MaxRepos {
		account.Warnings = append(account.Warnings, fmt.Sprintf("only the first %d of %d repositories were scanned (--max-repos)", o.MaxRepos, len(todo)))
		todo = todo[:o.MaxRepos]
	}

	results := make([]model.Target, len(todo))
	skipped := make([]bool, len(todo))
	var wg sync.WaitGroup
	jobs := make(chan int)
	for w := 0; w < o.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if limited, _ := c.RateLimited(); limited {
					skipped[i] = true
					continue
				}
				results[i] = scanRepo(ctx, c, s, todo[i])
			}
		}()
	}
	for i := range todo {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	var done []model.Target
	notScanned := 0
	for i, r := range results {
		if skipped[i] {
			notScanned++
			continue
		}
		done = append(done, r)
	}
	if limited, reset := c.RateLimited(); limited {
		account.Warnings = append(account.Warnings, fmt.Sprintf(
			"GitHub API rate limit reached (resets %s): %d repositories were not scanned, results for some others are incomplete",
			reset.Local().Format("15:04"), notScanned))
	}
	sort.SliceStable(done, func(i, j int) bool { return done[i].Path < done[j].Path })
	return append([]model.Target{account}, done...), nil
}

func checkRepoMeta(host string, s *scan.Scanner, r Repo, now time.Time) []model.Finding {
	where := host + "/" + r.FullName
	created := r.CreatedAt.Format("2006-01-02")
	var out []model.Finding
	switch {
	case r.Description == "Abra Teams Live":
		out = append(out, s.Rules.BuiltinSev("IOC-005", model.Critical, where,
			fmt.Sprintf("marker repo: description %q, created %s", r.Description, created), s.Lang))
	case kitRepos[r.Name] != "" && kitRepos[r.Name] == r.Description:
		out = append(out, s.Rules.BuiltinSev("IOC-005", model.Critical, where,
			fmt.Sprintf("AI-Hulud kit repo: description %q, created %s", r.Description, created), s.Lang))
	case kitRepos[r.Name] != "":
		out = append(out, s.Rules.BuiltinSev("IOC-005", model.High, where,
			fmt.Sprintf("same name as an AI-Hulud kit repo, created %s", created), s.Lang))
	case markerName.MatchString(r.Name) && !r.Fork && now.Sub(r.CreatedAt) < 90*24*time.Hour:
		out = append(out, s.Rules.BuiltinSev("IOC-005", model.Medium, where,
			fmt.Sprintf("name matches the marker-repo pattern, created %s: check that you made it", created), s.Lang))
	}
	return out
}

func scanRepo(ctx context.Context, c *Client, s *scan.Scanner, r Repo) model.Target {
	label := c.Host + "/" + r.FullName + "@" + r.DefaultBranch
	tree, truncated, err := c.Tree(ctx, r.FullName, r.DefaultBranch)
	if err != nil {
		if errors.Is(err, ErrNotFound) { // empty repository
			return model.Target{Kind: "remote", Path: label}
		}
		return model.Target{Kind: "remote", Path: label, Warnings: []string{"cannot list files: " + err.Error()}}
	}
	src := newRemoteSource(ctx, c, r.FullName, label, tree)
	t := s.ScanSource(src, s.Candidates(src.paths()))
	t.Kind = "remote"
	if truncated {
		t.Warnings = append(t.Warnings, "the API truncated the file list: some files were not checked; use hookward remote instead")
	}
	if len(t.Events) > 0 {
		checkTriggerCI(ctx, c, r, &t)
	}
	if len(t.Events) > 0 && c.hasActivity {
		checkPushDates(ctx, c, s, r, &t)
	}
	return t
}

// checkTriggerCI raises IOC-006 to high when the README's last commit is
// AI-Hulud's "Trigger CI" commit.
func checkTriggerCI(ctx context.Context, c *Client, r Repo, t *model.Target) {
	for ei := range t.Events {
		e := &t.Events[ei]
		for fi := range e.Findings {
			f := &e.Findings[fi]
			if f.RuleID != "IOC-006" {
				continue
			}
			cm, err := c.LastCommit(ctx, r.FullName, r.DefaultBranch, f.File)
			if err != nil || strings.TrimSpace(firstLine(cm.Msg)) != "Trigger CI" {
				continue
			}
			f.Severity = model.High
			f.Detail += fmt.Sprintf(`; last commit %.7s "Trigger CI" by %s, %s`, cm.SHA, cm.Author, cm.Date.Format("2006-01-02"))
			if e.Severity < model.High {
				e.Severity = model.High
			}
		}
	}
}

// checkPushDates compares, for each flagged config file, the date on the
// commit that last changed it with the time GitHub received the push that
// brought the commit. AI-Hulud reused older commit dates to hide its
// commits; GitHub's push timestamps cannot be set by the pusher.
func checkPushDates(ctx context.Context, c *Client, s *scan.Scanner, r Repo, t *model.Target) {
	var files []string
	seen := map[string]bool{}
	var all []model.Finding
	for _, e := range t.Events {
		for _, f := range e.Findings {
			all = append(all, f)
			// Only files that already look bad: checking every flagged
			// workflow costs API calls and finds ordinary merges.
			serious := f.Role == "ioc" || (f.Role == "trigger" && e.Severity >= model.High)
			if serious && !seen[f.File] && len(files) < 5 {
				seen[f.File] = true
				files = append(files, f.File)
			}
		}
	}
	acts, err := c.Activities(ctx, r.FullName, r.DefaultBranch)
	if err != nil {
		t.Warnings = append(t.Warnings, "push dates not checked: "+err.Error())
		return
	}
	added := false
	for _, file := range files {
		cm, err := c.LastCommit(ctx, r.FullName, r.DefaultBranch, file)
		if err != nil {
			continue
		}
		pushed, ok := pushTime(cm, acts)
		if !ok || pushed.Sub(cm.Date) <= pushGap {
			continue
		}
		days := int(pushed.Sub(cm.Date).Hours() / 24)
		detail := fmt.Sprintf("commit %s dated %s, pushed %s (%d days later): %q",
			cm.SHA[:min(7, len(cm.SHA))], cm.Date.Format("2006-01-02"), pushed.Format("2006-01-02 15:04 MST"), days, firstLine(cm.Msg))
		all = append(all, s.Rules.BuiltinSev("BEH-010", model.Medium, file, detail, s.Lang))
		added = true
	}
	if added {
		t.Events = scan.Group(all)
	}
}

// pushTime finds the direct push whose head is the commit itself. AI-Hulud
// pushes its commit straight to the default branch, so that push exists;
// commits that arrived through a merged pull request or a merge commit
// have no such push and are not flagged.
func pushTime(cm Commit, acts []Activity) (time.Time, bool) {
	for _, a := range acts {
		if a.After == cm.SHA && (a.Type == "push" || a.Type == "force_push") {
			return a.Timestamp, true
		}
	}
	return time.Time{}, false
}

func firstLine(s string) string {
	for i, r := range s {
		if r == '\n' {
			return s[:i]
		}
	}
	return s
}
