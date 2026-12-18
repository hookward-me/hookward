// SPDX-License-Identifier: Apache-2.0

package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hookward-me/hookward/internal/model"
	"github.com/hookward-me/hookward/internal/rules"
)

// SARIF 2.1.0, the subset GitHub code scanning reads.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	ShortDescription sarifText         `json:"shortDescription"`
	Help             sarifText         `json:"help"`
	DefaultConfig    map[string]string `json:"defaultConfiguration"`
	Properties       map[string]any    `json:"properties"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

type sarifLocation struct {
	Physical struct {
		Artifact struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
	} `json:"physicalLocation"`
}

func sarifLevel(s model.Severity) string {
	switch s {
	case model.Critical, model.High:
		return "error"
	case model.Medium:
		return "warning"
	}
	return "note"
}

// securitySeverity is the CVSS-like score GitHub uses to label alerts.
func securitySeverity(s model.Severity) string {
	switch s {
	case model.Critical:
		return "9.5"
	case model.High:
		return "8.0"
	case model.Medium:
		return "5.5"
	}
	return "2.0"
}

// SARIF writes the report for GitHub code scanning. Paths of local targets
// are made relative to the working directory, so a scan of "." in CI maps
// onto the checked-out repository.
func SARIF(w io.Writer, r model.Report, set *rules.Set, lang string) error {
	cwd, _ := os.Getwd()
	run := sarifRun{Tool: sarifTool{Driver: sarifDriver{
		Name: "Hookward", Version: r.Version, InformationURI: "https://github.com/hookward-me/hookward",
	}}}
	used := map[string]bool{}
	for _, t := range r.Targets {
		for _, e := range t.Events {
			for _, f := range e.Findings {
				used[f.RuleID] = true
				msg := f.Title
				if f.Detail != "" {
					msg += ": " + f.Detail
				}
				if e.Chain {
					msg += " (" + i18n[langOr(lang)].chain + ")"
				}
				var loc sarifLocation
				loc.Physical.Artifact.URI = artifactURI(cwd, t, f.File)
				sum := sha256.Sum256([]byte(f.RuleID + "\x00" + loc.Physical.Artifact.URI + "\x00" + f.Detail))
				run.Results = append(run.Results, sarifResult{
					RuleID: f.RuleID, Level: sarifLevel(f.Severity), Message: sarifText{msg},
					Locations:           []sarifLocation{loc},
					PartialFingerprints: map[string]string{"hookward/v1": hex.EncodeToString(sum[:16])},
					Properties:          map[string]any{"severity": f.Severity.String(), "event_severity": e.Severity.String(), "tool": f.Tool},
				})
			}
		}
	}
	for _, rl := range set.Rules {
		if !used[rl.ID] {
			continue
		}
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
			ID: rl.ID, Name: rl.ID, ShortDescription: sarifText{rl.Title.In(lang)},
			Help:          sarifText{rl.Remediation.In(lang)},
			DefaultConfig: map[string]string{"level": sarifLevel(rl.Severity)},
			Properties: map[string]any{"security-severity": securitySeverity(rl.Severity),
				"tags": []string{"security", "supply-chain", "ai-agent"}},
		})
	}
	sort.Slice(run.Tool.Driver.Rules, func(i, j int) bool { return run.Tool.Driver.Rules[i].ID < run.Tool.Driver.Rules[j].ID })
	if run.Results == nil {
		run.Results = []sarifResult{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0", Runs: []sarifRun{run},
	})
}

func langOr(l string) string {
	if _, ok := i18n[l]; ok {
		return l
	}
	return "en"
}

// webHosts use https://host/owner/repo/blob/<branch>/<path> for files.
var webHosts = map[string]bool{"github.com": true, "gitee.com": true, "gitcode.com": true, "atomgit.com": true}

func artifactURI(cwd string, t model.Target, file string) string {
	switch t.Kind {
	case "repo", "dir":
		abs := filepath.Join(t.Path, filepath.FromSlash(file))
		if rel, err := filepath.Rel(cwd, abs); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
		return "file://" + filepath.ToSlash(abs)
	case "remote": // host/owner/repo@branch
		repo, branch, _ := strings.Cut(t.Path, "@")
		if branch == "" || !webHosts[strings.SplitN(repo, "/", 2)[0]] {
			return file // unknown URL layout: keep the repo-relative path
		}
		return "https://" + repo + "/blob/" + branch + "/" + file
	case "account":
		if webHosts[strings.SplitN(file, "/", 2)[0]] {
			return "https://" + file
		}
	}
	return file
}
