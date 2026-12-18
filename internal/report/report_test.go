// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hookward-me/hookward/internal/model"
	"github.com/hookward-me/hookward/internal/rules"
)

func sample(root string) model.Report {
	f := func(id string, sev model.Severity, file string) model.Finding {
		return model.Finding{RuleID: id, Severity: sev, Title: id + " title", File: file, Detail: "d", Remediation: "fix " + id}
	}
	return model.Report{Version: "t", Targets: []model.Target{
		{Kind: "repo", Path: root, Files: 3, Events: []model.Event{
			{Severity: model.Critical, Chain: true, Files: []string{".claude/settings.json"},
				Findings: []model.Finding{f("BEH-001", model.High, ".claude/settings.json"), f("BEH-007", model.High, ".github/setup.js")}},
			{Severity: model.Medium, Findings: []model.Finding{f("BEH-003", model.Medium, ".vscode/tasks.json")}},
		}},
		{Kind: "remote", Path: "github.com/a/b@main", Events: []model.Event{
			{Severity: model.Info, Findings: []model.Finding{f("BEH-005", model.Info, "x/.mcp.json")}},
		}},
	}}
}

func TestSARIF(t *testing.T) {
	cwd, _ := os.Getwd()
	set, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := SARIF(&buf, sample(filepath.Join(cwd, "repo")), set, "en"); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				Level     string `json:"level"`
				Locations []struct {
					Physical struct {
						Artifact struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if log.Version != "2.1.0" || len(run.Results) != 4 || len(run.Tool.Driver.Rules) != 4 {
		t.Fatalf("unexpected: %s", buf.String())
	}
	want := map[string][2]string{
		"BEH-001": {"error", "repo/.claude/settings.json"},
		"BEH-003": {"warning", "repo/.vscode/tasks.json"},
		"BEH-005": {"note", "https://github.com/a/b/blob/main/x/.mcp.json"},
	}
	for _, r := range run.Results {
		if w, ok := want[r.RuleID]; ok && (r.Level != w[0] || r.Locations[0].Physical.Artifact.URI != w[1]) {
			t.Errorf("%s: level %s uri %s, want %v", r.RuleID, r.Level, r.Locations[0].Physical.Artifact.URI, w)
		}
	}
	if run.Tool.Driver.Rules[0].Properties["security-severity"] == nil {
		t.Error("rules need security-severity for GitHub")
	}
}

func TestTextFilterAndGuide(t *testing.T) {
	var buf bytes.Buffer
	Text(&buf, sample("/r"), TextOptions{Lang: "en", MinSeverity: model.Medium})
	out := buf.String()
	if strings.Contains(out, "BEH-005") {
		t.Error("info event shown with min severity medium")
	}
	if !strings.Contains(out, "do not revoke tokens yet") || !strings.Contains(out, "fix BEH-001") {
		t.Errorf("missing guide or fix:\n%s", out)
	}
}

func TestLang(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if Lang("", env(map[string]string{"LANG": "zh_CN.UTF-8"})) != "zh" {
		t.Error("zh locale")
	}
	if Lang("", env(map[string]string{"LC_ALL": "C", "LANG": "zh_CN.UTF-8"})) != "en" {
		t.Error("LC_ALL wins")
	}
	if Lang("zh", env(nil)) != "zh" || Lang("", env(nil)) != "en" {
		t.Error("flag or default")
	}
}

func TestGuide(t *testing.T) {
	for _, l := range []string{"zh", "en", "fr"} {
		g := Guide(l)
		if !strings.Contains(g, "hookward host") || !strings.Contains(g, "rm -rf ~/") {
			t.Errorf("%s guide incomplete", l)
		}
	}
	if !strings.Contains(Guide("zh"), "先不要吊销 token") {
		t.Error("zh guide")
	}
}
