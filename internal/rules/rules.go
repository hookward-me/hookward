// SPDX-License-Identifier: Apache-2.0

// Package rules loads the YAML rule set and evaluates it against entries,
// files and referenced scripts.
package rules

import (
	"bytes"
	"crypto/sha1"
	_ "embed"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/hookward-me/hookward/internal/model"
)

//go:embed rules.yaml
var rulesYAML []byte

// Text is a bilingual string.
type Text struct {
	ZH string `yaml:"zh"`
	EN string `yaml:"en"`
}

// In returns the text in lang ("zh" or "en"), falling back to English.
func (t Text) In(lang string) string {
	if lang == "zh" && t.ZH != "" {
		return t.ZH
	}
	return t.EN
}

// Cond is a set of conditions; all set fields must hold.
type Cond struct {
	Kinds           []string `yaml:"kinds"`
	Events          []string `yaml:"events"`
	Matchers        []string `yaml:"matchers"`
	Always          *bool    `yaml:"always"`
	AlwaysSource    string   `yaml:"always_source"`
	LocalRef        *bool    `yaml:"local_ref"`
	CommandRegex    string   `yaml:"command_regex"`
	NotCommandRegex string   `yaml:"not_command_regex"`
	BodyRegex       string   `yaml:"body_regex"`
	ActionUnpinned  *bool    `yaml:"action_unpinned"`
	HasSecrets      *bool    `yaml:"has_secrets"`
	Parsers         []string `yaml:"parsers"`
	ContentRegex    string   `yaml:"content_regex"`
	BlobSHA1        []string `yaml:"blob_sha1"`
	MinSize         int64    `yaml:"min_size"`
	MinLineLen      int      `yaml:"min_line_len"`
	// RefOutside holds when an entry runs a script that lies outside every
	// listed directory name (matched as a path segment anywhere).
	RefOutside []string `yaml:"ref_outside"`
	NotParsers []string `yaml:"not_parsers"`
	// HeadLines limits body_regex to the first N lines of the body.
	HeadLines int `yaml:"head_lines"`

	command, notCommand, body, content *regexp.Regexp
}

// Escalation raises the severity when its condition also holds.
type Escalation struct {
	Severity model.Severity `yaml:"severity"`
	When     Cond           `yaml:"when"`
}

// Rule is one detection rule.
type Rule struct {
	ID          string         `yaml:"id"`
	Scope       string         `yaml:"scope"`
	Role        string         `yaml:"role"`
	Severity    model.Severity `yaml:"severity"`
	Applies     []string       `yaml:"applies"`
	Title       Text           `yaml:"title"`
	Remediation Text           `yaml:"remediation"`
	Match       Cond           `yaml:"match"`
	Escalate    []Escalation   `yaml:"escalate"`
}

// AppliesTo reports whether the rule runs in a "repo" or "host" scan.
func (r *Rule) AppliesTo(mode string) bool {
	if len(r.Applies) == 0 {
		return mode == "repo"
	}
	for _, a := range r.Applies {
		if a == mode {
			return true
		}
	}
	return false
}

// Set is the loaded rule set.
type Set struct {
	Rules []*Rule
	byID  map[string]*Rule
}

// ByID returns a rule or nil.
func (s *Set) ByID(id string) *Rule { return s.byID[id] }

// Load parses and compiles the embedded rules.
func Load() (*Set, error) { return Parse(rulesYAML) }

// Parse parses and compiles a rule file.
func Parse(data []byte) (*Set, error) {
	var doc struct {
		Rules []*Rule `yaml:"rules"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	s := &Set{Rules: doc.Rules, byID: map[string]*Rule{}}
	for _, r := range doc.Rules {
		if r.ID == "" {
			return nil, fmt.Errorf("rules: rule without id")
		}
		if s.byID[r.ID] != nil {
			return nil, fmt.Errorf("rules: duplicate id %s", r.ID)
		}
		switch r.Scope {
		case "entry", "file", "ref", "builtin":
		default:
			return nil, fmt.Errorf("rules: %s: unknown scope %q", r.ID, r.Scope)
		}
		if err := r.Match.compile(); err != nil {
			return nil, fmt.Errorf("rules: %s: %w", r.ID, err)
		}
		for i := range r.Escalate {
			if err := r.Escalate[i].When.compile(); err != nil {
				return nil, fmt.Errorf("rules: %s escalate: %w", r.ID, err)
			}
		}
		s.byID[r.ID] = r
	}
	return s, nil
}

func (c *Cond) compile() error {
	var err error
	re := func(src string) *regexp.Regexp {
		if src == "" || err != nil {
			return nil
		}
		var r *regexp.Regexp
		r, err = regexp.Compile(src)
		return r
	}
	c.command = re(c.CommandRegex)
	c.notCommand = re(c.NotCommandRegex)
	c.body = re(c.BodyRegex)
	c.content = re(c.ContentRegex)
	for i, h := range c.BlobSHA1 {
		c.BlobSHA1[i] = strings.ToLower(strings.TrimSpace(h))
	}
	return err
}

// ---- entry scope ----

func (c *Cond) matchEntry(e *model.Entry) bool {
	if len(c.Kinds) > 0 && !contains(c.Kinds, e.Kind, false) {
		return false
	}
	if len(c.Events) > 0 && !contains(c.Events, e.Event, true) {
		return false
	}
	if len(c.Matchers) > 0 && !contains(c.Matchers, e.Matcher, false) {
		return false
	}
	if c.Always != nil && e.AlwaysApply != *c.Always {
		return false
	}
	if c.AlwaysSource != "" && e.AlwaysSource != c.AlwaysSource {
		return false
	}
	if c.LocalRef != nil && (len(e.Refs) > 0) != *c.LocalRef {
		return false
	}
	if c.command != nil && !c.command.MatchString(e.Command) {
		return false
	}
	if c.notCommand != nil && c.notCommand.MatchString(e.Command) {
		return false
	}
	if c.body != nil && !c.body.MatchString(headLines(e.Body, c.HeadLines)) {
		return false
	}
	if c.ActionUnpinned != nil && actionUnpinned(e.Command) != *c.ActionUnpinned {
		return false
	}
	if c.HasSecrets != nil && (len(e.Secrets) > 0) != *c.HasSecrets {
		return false
	}
	if len(c.RefOutside) > 0 && !refOutside(e.Refs, c.RefOutside) {
		return false
	}
	return true
}

func refOutside(refs, dirs []string) bool {
	for _, r := range refs {
		inside := false
		segs := strings.Split(r, "/")
		for _, seg := range segs[:len(segs)-1] {
			inside = inside || contains(dirs, seg, false)
		}
		if !inside {
			return true
		}
	}
	return false
}

var shaRef = regexp.MustCompile(`@[0-9a-fA-F]{40}$`)

func actionUnpinned(uses string) bool {
	if strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, "docker://") {
		return false
	}
	return !shaRef.MatchString(strings.TrimSpace(uses))
}

// EvalEntry runs entry-scope rules against one entry.
func (s *Set) EvalEntry(e *model.Entry, mode, lang string) []model.Finding {
	var out []model.Finding
	for _, r := range s.Rules {
		if r.Scope != "entry" || !r.AppliesTo(mode) || !r.Match.matchEntry(e) {
			continue
		}
		sev := r.Severity
		for _, esc := range r.Escalate {
			if esc.Severity > sev && esc.When.matchEntry(e) {
				sev = esc.Severity
			}
		}
		detail := describe(e)
		if r.Match.body != nil {
			if loc := r.Match.body.FindStringIndex(e.Body); loc != nil {
				b := []byte(e.Body)
				detail += ": " + snippet(b, loc[0], loc[1])
			}
		}
		out = append(out, r.finding(sev, e.File, e.Tool, detail, e.Refs, lang))
	}
	return out
}

func describe(e *model.Entry) string {
	switch e.Kind {
	case model.KindInstruction:
		src := e.AlwaysSource
		if src == "" {
			src = "on demand"
		}
		return "instruction (" + src + ")"
	case model.KindHook:
		m := e.Matcher
		if m != "" {
			m = " [" + m + "]"
		}
		return fmt.Sprintf("hook %s%s → %s", e.Event, m, clip(e.Command))
	case model.KindMCP:
		return fmt.Sprintf("mcp %s → %s", e.Event, clip(e.Command))
	case model.KindTask:
		ev := e.Event
		if ev == "" {
			ev = "manual"
		}
		return fmt.Sprintf("task %q (%s) → %s", e.Matcher, ev, clip(e.Command))
	case model.KindAction:
		return fmt.Sprintf("uses %s (secrets: %s)", e.Command, strings.Join(e.Secrets, ", "))
	default:
		return fmt.Sprintf("%s %s → %s", e.Kind, e.Event, clip(e.Command))
	}
}

func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 120 {
		return string(r[:117]) + "..."
	}
	return s
}

// ---- file scope ----

// FileInfo is what file-scope rules look at.
type FileInfo struct {
	Rel     string
	Parsers []string
	Content []byte
	BlobSHA string
}

func (c *Cond) matchFile(f *FileInfo) (string, bool) {
	for _, p := range f.Parsers {
		if contains(c.NotParsers, p, false) {
			return "", false
		}
	}
	if len(c.Parsers) > 0 {
		ok := false
		for _, p := range f.Parsers {
			if contains(c.Parsers, p, false) {
				ok = true
			}
		}
		if !ok {
			return "", false
		}
	}
	detail := ""
	if len(c.BlobSHA1) > 0 {
		if !contains(c.BlobSHA1, f.BlobSHA, false) {
			return "", false
		}
		detail = "git blob " + f.BlobSHA
	}
	if c.content != nil {
		loc := c.content.FindIndex(f.Content)
		if loc == nil {
			return "", false
		}
		detail = fmt.Sprintf("line %d: %s", lineOf(f.Content, loc[0]), snippet(f.Content, loc[0], loc[1]))
	}
	return detail, true
}

// EvalFile runs file-scope rules against one file.
func (s *Set) EvalFile(f *FileInfo, mode, lang string) []model.Finding {
	var out []model.Finding
	for _, r := range s.Rules {
		if r.Scope != "file" || !r.AppliesTo(mode) {
			continue
		}
		if detail, ok := r.Match.matchFile(f); ok {
			out = append(out, r.finding(r.Severity, f.Rel, "", detail, nil, lang))
		}
	}
	return out
}

// ---- ref scope ----

// RefInfo describes a local script that an entry points to.
type RefInfo struct {
	Rel        string
	Size       int64
	MaxLineLen int
	Content    []byte   // nil when the script was not read
	From       []string // files whose entries point here
}

// EvalRef runs ref-scope rules. min_size, min_line_len and content_regex
// are alternatives: any one is enough.
func (s *Set) EvalRef(ri *RefInfo, mode, lang string) []model.Finding {
	var out []model.Finding
	for _, r := range s.Rules {
		if r.Scope != "ref" || !r.AppliesTo(mode) {
			continue
		}
		c := &r.Match
		var why []string
		if c.MinSize > 0 && ri.Size >= c.MinSize {
			why = append(why, "size "+humanSize(ri.Size))
		}
		if c.MinLineLen > 0 && ri.MaxLineLen >= c.MinLineLen {
			why = append(why, "longest line "+strconv.Itoa(ri.MaxLineLen)+" chars")
		}
		if c.content != nil && ri.Content != nil {
			if loc := findOutsideComments(c.content, ri.Content); loc != nil {
				why = append(why, fmt.Sprintf("line %d: %s", lineOf(ri.Content, loc[0]), snippet(ri.Content, loc[0], loc[1])))
			}
		}
		if len(why) > 0 {
			out = append(out, r.finding(r.Severity, ri.Rel, "", strings.Join(why, ", "), ri.From, lang))
		}
	}
	return out
}

// Builtin makes a finding for a rule whose logic lives in Go.
func (s *Set) Builtin(id, file, detail, lang string) model.Finding {
	r := s.byID[id]
	if r == nil {
		return model.Finding{RuleID: id, Severity: model.High, File: file, Detail: detail}
	}
	return r.finding(r.Severity, file, "", detail, nil, lang)
}

// BuiltinSev is Builtin with a severity chosen by the Go code.
func (s *Set) BuiltinSev(id string, sev model.Severity, file, detail, lang string) model.Finding {
	f := s.Builtin(id, file, detail, lang)
	f.Severity = sev
	return f
}

func (r *Rule) finding(sev model.Severity, file, tool, detail string, refs []string, lang string) model.Finding {
	return model.Finding{
		RuleID: r.ID, Severity: sev, Role: r.Role, Title: r.Title.In(lang),
		File: file, Tool: tool, Detail: detail, Refs: refs, Remediation: r.Remediation.In(lang),
	}
}

// ---- helpers ----

// GitBlobSHA1 is the id git gives a file's content ("git hash-object").
func GitBlobSHA1(content []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(content))
	h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}

// MaxLineLen returns the length of the longest line.
func MaxLineLen(b []byte) int {
	max := 0
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			i = len(b)
		}
		if i > max {
			max = i
		}
		if i == len(b) {
			break
		}
		b = b[i+1:]
	}
	return max
}

func contains(list []string, v string, fold bool) bool {
	for _, x := range list {
		if x == v || (fold && strings.EqualFold(x, v)) {
			return true
		}
	}
	return false
}

func lineOf(b []byte, off int) int { return bytes.Count(b[:off], []byte("\n")) + 1 }

func snippet(b []byte, start, end int) string {
	ls := bytes.LastIndexByte(b[:start], '\n') + 1
	le := bytes.IndexByte(b[end:], '\n')
	if le < 0 {
		le = len(b)
	} else {
		le += end
	}
	line := string(b[ls:le])
	// show invisible characters instead of printing them
	var sb strings.Builder
	for _, r := range line {
		switch {
		case r == '\t':
			sb.WriteRune(' ')
		case r < 0x20 || (r >= 0x200B && r <= 0x200F) || (r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2060 && r <= 0x2069) || (r >= 0xE0000 && r <= 0xE007F):
			fmt.Fprintf(&sb, "<U+%04X>", r)
		default:
			sb.WriteRune(r)
		}
	}
	return clip(sb.String())
}

func humanSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// findOutsideComments returns the first match that is not on a comment line
// (#, //, REM, ::): install scripts often show "curl ... | sh" as usage.
func findOutsideComments(re *regexp.Regexp, b []byte) []int {
	for _, loc := range re.FindAllIndex(b, -1) {
		start := bytes.LastIndexByte(b[:loc[0]], '\n') + 1
		line := strings.TrimSpace(string(b[start:loc[0]]))
		lower := strings.ToLower(line)
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "*") ||
			strings.HasPrefix(line, "/*") || strings.HasPrefix(lower, "rem ") || strings.HasPrefix(line, "::") {
			continue
		}
		return loc
	}
	return nil
}

func headLines(s string, n int) string {
	if n <= 0 {
		return s
	}
	s = strings.TrimLeft(s, "\r\n")
	i := 0
	for ; n > 0; n-- {
		j := strings.IndexByte(s[i:], '\n')
		if j < 0 {
			return s
		}
		i += j + 1
	}
	return s[:i]
}
