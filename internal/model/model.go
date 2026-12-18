// SPDX-License-Identifier: Apache-2.0

// Package model holds the data types shared by the scanner, the rule engine
// and the reporters.
package model

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Severity of a finding or an event. Order matters: higher is worse.
type Severity int

const (
	Info Severity = iota
	Medium
	High
	Critical
)

var severityNames = []string{"info", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return "unknown"
	}
	return severityNames[s]
}

// ParseSeverity accepts the lower-case names used in rules and flags.
func ParseSeverity(v string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(v, n) {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q (want info, medium, high or critical)", v)
}

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

func (s *Severity) UnmarshalJSON(b []byte) error {
	var v string
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	p, err := ParseSeverity(v)
	*s = p
	return err
}

func (s *Severity) UnmarshalYAML(unmarshal func(any) error) error {
	var v string
	if err := unmarshal(&v); err != nil {
		return err
	}
	p, err := ParseSeverity(v)
	*s = p
	return err
}

// Entry kinds.
const (
	KindHook        = "hook"        // agent hook (Claude Code, Codex, Cursor, Gemini, Trae, Qoder, CodeBuddy ...)
	KindMCP         = "mcp"         // MCP server launch command
	KindTask        = "task"        // editor task (VS Code tasks.json)
	KindAction      = "action"      // `uses:` step in a GitHub workflow
	KindRun         = "run"         // `run:` step in a workflow or composite action
	KindInstruction = "instruction" // natural-language rule / instruction file
)

// Entry is one place where a config file can make an agent or editor run
// something, or inject text into the agent's context. Parsers turn every
// supported config format into entries so rules can stay format-agnostic.
type Entry struct {
	Kind    string `json:"kind"`
	Tool    string `json:"tool"`
	File    string `json:"file"`              // path relative to the repo root
	Event   string `json:"event,omitempty"`   // hook event, MCP server name, task runOn ...
	Matcher string `json:"matcher,omitempty"` // hook matcher
	Command string `json:"command,omitempty"` // command line, `uses:` value or script body
	Body    string `json:"-"`                 // instruction text (without front matter)
	// AlwaysApply is true when the instruction is loaded into every session.
	AlwaysApply bool `json:"always_apply,omitempty"`
	// AlwaysSource is "frontmatter" when the file itself asks to be always
	// applied (alwaysApply: true and the like), "implicit" when the tool
	// always loads files of that name (CLAUDE.md, AGENTS.md ...).
	AlwaysSource string   `json:"always_source,omitempty"`
	Secrets      []string `json:"secrets,omitempty"` // secret names passed to an action
	Refs         []string `json:"refs,omitempty"`    // repo-relative local scripts the entry points to
}

// Finding is one rule hit.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Severity    Severity `json:"severity"`
	Role        string   `json:"role,omitempty"` // trigger | payload | ioc
	Title       string   `json:"title"`
	File        string   `json:"file"`
	Tool        string   `json:"tool,omitempty"`
	Detail      string   `json:"detail,omitempty"`
	Refs        []string `json:"refs,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
}

// Event groups findings that touch the same files, so a trigger and the
// payload it launches are reported once.
type Event struct {
	Severity Severity  `json:"severity"`
	Chain    bool      `json:"chain"` // a trigger and its payload were both found
	Files    []string  `json:"files"`
	Findings []Finding `json:"findings"`
}

// Target is one scanned place: a repository, a directory, or the host.
type Target struct {
	Kind     string   `json:"kind"` // repo | dir | host
	Path     string   `json:"path"`
	Files    int      `json:"files_checked"`
	Events   []Event  `json:"events"`
	Warnings []string `json:"warnings,omitempty"`
}

// MaxSeverity of the events in the target, and whether there are any.
func (t Target) MaxSeverity() (Severity, bool) {
	if len(t.Events) == 0 {
		return Info, false
	}
	m := Info
	for _, e := range t.Events {
		if e.Severity > m {
			m = e.Severity
		}
	}
	return m, true
}

// Report is the result of one run.
type Report struct {
	Tool      string   `json:"tool"`
	Version   string   `json:"version"`
	ScannedAt string   `json:"scanned_at"`
	Targets   []Target `json:"targets"`
}

// MaxSeverity over all targets, and whether there is any event at all.
func (r Report) MaxSeverity() (Severity, bool) {
	m, any := Info, false
	for _, t := range r.Targets {
		if s, ok := t.MaxSeverity(); ok {
			any = true
			if s > m {
				m = s
			}
		}
	}
	return m, any
}
