// SPDX-License-Identifier: Apache-2.0

// Package extract turns supported config files into model.Entry values:
// every hook, MCP server, task, workflow step and instruction file that can
// make an agent run something. It never runs anything it reads.
package extract

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"

	"github.com/hookward-me/hookward/internal/model"
	"github.com/hookward-me/hookward/internal/targets"
)

// Parse extracts entries from one file. rel is the repo-relative path.
func Parse(m targets.Match, rel string, content []byte) ([]model.Entry, error) {
	var (
		out []model.Entry
		err error
	)
	switch m.Parser {
	case "hooks_json":
		out, err = parseHooksJSON(content)
	case "mcp_json":
		out, err = parseMCPJSON(content)
	case "codex_toml":
		out, err = parseCodexTOML(content)
	case "vscode_tasks":
		out, err = parseVSCodeTasks(content)
	case "workflow":
		out, err = parseWorkflow(content)
	case "action":
		out, err = parseAction(content)
	case "kiro_hooks":
		out, err = parseKiroHooks(content)
	case "script_hook":
		out = parseScriptHook(rel)
	case "instruction":
		out = []model.Entry{parseInstruction(content, m.Always)}
	case "raw", "readme":
		return nil, nil
	default:
		return nil, fmt.Errorf("unknown parser %q", m.Parser)
	}
	for i := range out {
		out[i].Tool = m.Tool
		out[i].File = rel
		text := out[i].Command
		if out[i].Kind == model.KindInstruction {
			text = out[i].Body
		}
		out[i].Refs = LocalRefs(text, m.ProjectDir)
		if m.Parser == "script_hook" { // the script is itself what runs
			out[i].Refs = dedupe(append([]string{rel}, out[i].Refs...))
		}
	}
	return out, err
}

// ---- JSON (with comments) ----

// StripJSONC removes // and /* */ comments and trailing commas outside
// strings, so JSONC files such as VS Code's tasks.json parse as JSON.
func StripJSONC(b []byte) []byte {
	var out bytes.Buffer
	inStr, esc := false, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			out.WriteByte(c)
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch {
		case c == '"':
			inStr = true
			out.WriteByte(c)
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for i < len(b) && b[i] != '\n' {
				i++
			}
			if i < len(b) {
				out.WriteByte('\n')
			}
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			i += 2
			for i+1 < len(b) && !(b[i] == '*' && b[i+1] == '/') {
				i++
			}
			i++
		case c == ',':
			j := i + 1
			for j < len(b) && (b[j] == ' ' || b[j] == '\t' || b[j] == '\n' || b[j] == '\r') {
				j++
			}
			if j < len(b) && (b[j] == '}' || b[j] == ']') {
				continue
			}
			out.WriteByte(c)
		default:
			out.WriteByte(c)
		}
	}
	return out.Bytes()
}

func decodeJSON(content []byte) (map[string]any, error) {
	var v map[string]any
	if err := json.Unmarshal(StripJSONC(bytes.TrimPrefix(content, []byte("\xef\xbb\xbf"))), &v); err != nil {
		return nil, err
	}
	return v, nil
}

// parseHooksJSON reads the hooks of Claude Code, Gemini CLI, Codex, Cursor,
// Trae, Qoder and CodeBuddy. Their layouts differ (event -> matcher groups
// -> hooks, or event -> hooks), so it walks the "hooks" object and takes
// every "command" it finds, with the nearest event and matcher. MCP servers
// in the same file (Gemini, Qoder) are read too.
func parseHooksJSON(content []byte) ([]model.Entry, error) {
	v, err := decodeJSON(content)
	if err != nil {
		return nil, err
	}
	var out []model.Entry
	if hooks, ok := v["hooks"].(map[string]any); ok {
		for _, event := range sortedKeys(hooks) {
			walkHooks(hooks[event], event, "", &out)
		}
	}
	out = append(out, mcpServers(v)...)
	return out, nil
}

func walkHooks(v any, event, matcher string, out *[]model.Entry) {
	switch t := v.(type) {
	case map[string]any:
		if m, ok := t["matcher"].(string); ok {
			matcher = m
		}
		if cmd := commandLine(t["command"], t["args"]); cmd != "" {
			*out = append(*out, model.Entry{Kind: model.KindHook, Event: event, Matcher: matcher, Command: cmd})
		}
		for _, k := range sortedKeys(t) {
			if k != "command" && k != "args" {
				walkHooks(t[k], event, matcher, out)
			}
		}
	case []any:
		for _, x := range t {
			walkHooks(x, event, matcher, out)
		}
	}
}

func parseMCPJSON(content []byte) ([]model.Entry, error) {
	v, err := decodeJSON(content)
	if err != nil {
		return nil, err
	}
	return mcpServers(v), nil
}

// mcpServers reads "mcpServers" (Claude, Cursor, Gemini, Trae ...) and
// "servers" (VS Code).
func mcpServers(v map[string]any) []model.Entry {
	var out []model.Entry
	for _, key := range []string{"mcpServers", "servers", "mcp_servers"} {
		servers, ok := v[key].(map[string]any)
		if !ok {
			continue
		}
		for _, name := range sortedKeys(servers) {
			s, ok := servers[name].(map[string]any)
			if !ok {
				continue
			}
			cmd := commandLine(s["command"], s["args"])
			if cmd == "" {
				continue // remote server (url): nothing runs locally
			}
			out = append(out, model.Entry{Kind: model.KindMCP, Event: name, Command: cmd})
		}
	}
	return out
}

// ---- Kiro ----

// parseKiroHooks reads Kiro 1.0+ hook files:
// {"version": "v1", "hooks": [{"name", "trigger", "matcher",
// "action": {"type": "command"|"agent", "command"|"prompt"}, "enabled"}]}.
// An "agent" action injects a prompt each time it fires, so it is returned
// as an instruction the agent always receives.
func parseKiroHooks(content []byte) ([]model.Entry, error) {
	v, err := decodeJSON(content)
	if err != nil {
		return nil, err
	}
	list, _ := v["hooks"].([]any)
	var out []model.Entry
	for _, x := range list {
		h, ok := x.(map[string]any)
		if !ok {
			continue
		}
		if en, ok := h["enabled"].(bool); ok && !en {
			continue
		}
		trigger, _ := h["trigger"].(string)
		matcher, _ := h["matcher"].(string)
		act, _ := h["action"].(map[string]any)
		switch typ, _ := act["type"].(string); typ {
		case "command":
			if cmd := commandLine(act["command"], act["args"]); cmd != "" {
				out = append(out, model.Entry{Kind: model.KindHook, Event: trigger, Matcher: matcher, Command: cmd})
			}
		case "agent":
			if p, _ := act["prompt"].(string); p != "" {
				out = append(out, model.Entry{Kind: model.KindInstruction, Event: trigger, Body: p,
					AlwaysApply: true, AlwaysSource: "hook"})
			}
		}
	}
	return out, nil
}

// ---- Cline script hooks ----

// parseScriptHook turns an executable hook script (Cline names each file
// after its event) into a hook entry whose command is the script text.
// The script's own content is checked as a payload (ref scope), not as a
// command line: shell scripts legitimately use eval and the like.
func parseScriptHook(rel string) []model.Entry {
	switch strings.ToLower(path.Ext(rel)) {
	case ".md", ".txt", ".json": // README and notes beside the hooks
		return nil
	}
	return []model.Entry{{Kind: model.KindHook, Event: path.Base(rel), Command: "./" + rel}}
}

// ---- Codex TOML ----

func parseCodexTOML(content []byte) ([]model.Entry, error) {
	var v map[string]any
	if err := toml.Unmarshal(content, &v); err != nil {
		return nil, err
	}
	out := mcpServers(v)
	if hooks, ok := v["hooks"].(map[string]any); ok {
		for _, event := range sortedKeys(hooks) {
			walkHooks(hooks[event], event, "", &out)
		}
	}
	return out, nil
}

// ---- VS Code tasks ----

func parseVSCodeTasks(content []byte) ([]model.Entry, error) {
	v, err := decodeJSON(content)
	if err != nil {
		return nil, err
	}
	tasks, _ := v["tasks"].([]any)
	var out []model.Entry
	for _, x := range tasks {
		t, ok := x.(map[string]any)
		if !ok {
			continue
		}
		runOn := ""
		if ro, ok := t["runOptions"].(map[string]any); ok {
			runOn, _ = ro["runOn"].(string)
		}
		label, _ := t["label"].(string)
		cmds := []string{commandLine(t["command"], t["args"])}
		for _, osKey := range []string{"windows", "linux", "osx"} {
			if o, ok := t[osKey].(map[string]any); ok {
				cmds = append(cmds, commandLine(o["command"], o["args"]))
			}
		}
		for _, c := range cmds {
			if c != "" {
				out = append(out, model.Entry{Kind: model.KindTask, Event: runOn, Matcher: label, Command: c})
			}
		}
	}
	return out, nil
}

// ---- GitHub workflows and actions ----

var secretRe = regexp.MustCompile(`secrets\.([A-Za-z0-9_]+)`)

func parseWorkflow(content []byte) ([]model.Entry, error) {
	var v map[string]any
	if err := yaml.Unmarshal(content, &v); err != nil {
		return nil, err
	}
	var out []model.Entry
	jobs, _ := v["jobs"].(map[string]any)
	for _, name := range sortedKeys(jobs) {
		job, ok := jobs[name].(map[string]any)
		if !ok {
			continue
		}
		jobSecrets := secretsIn(job["env"])
		if uses, ok := job["uses"].(string); ok { // reusable workflow
			out = append(out, model.Entry{Kind: model.KindAction, Event: name, Command: uses,
				Secrets: dedupe(append(jobSecrets, secretsIn(job["with"], job["secrets"])...))})
		}
		out = append(out, steps(job["steps"], name, jobSecrets)...)
	}
	return out, nil
}

func parseAction(content []byte) ([]model.Entry, error) {
	var v map[string]any
	if err := yaml.Unmarshal(content, &v); err != nil {
		return nil, err
	}
	runs, _ := v["runs"].(map[string]any)
	out := steps(runs["steps"], "composite", nil)
	// node actions: runs.main / pre / post are scripts run by the runner.
	for _, k := range []string{"pre", "main", "post"} {
		if s, ok := runs[k].(string); ok {
			out = append(out, model.Entry{Kind: model.KindRun, Event: k, Command: "node " + s})
		}
	}
	return out, nil
}

func steps(v any, job string, inherited []string) []model.Entry {
	list, _ := v.([]any)
	var out []model.Entry
	for _, x := range list {
		st, ok := x.(map[string]any)
		if !ok {
			continue
		}
		sec := dedupe(append(append([]string{}, inherited...), secretsIn(st["env"], st["with"])...))
		if uses, ok := st["uses"].(string); ok {
			out = append(out, model.Entry{Kind: model.KindAction, Event: job, Command: uses, Secrets: sec})
		}
		if run, ok := st["run"].(string); ok {
			out = append(out, model.Entry{Kind: model.KindRun, Event: job, Command: run, Secrets: sec})
		}
	}
	return out
}

func secretsIn(vs ...any) []string {
	var out []string
	for _, v := range vs {
		m, ok := v.(map[string]any)
		if !ok {
			continue
		}
		for _, k := range sortedKeys(m) {
			s, ok := m[k].(string)
			if !ok {
				continue
			}
			for _, sm := range secretRe.FindAllStringSubmatch(s, -1) {
				out = append(out, sm[1])
			}
		}
	}
	return dedupe(out)
}

// ---- instructions ----

func parseInstruction(content []byte, implicitAlways bool) model.Entry {
	fm, body := SplitFrontMatter(string(content))
	e := model.Entry{Kind: model.KindInstruction, Body: body}
	always, explicit := alwaysFromFrontMatter(fm)
	switch {
	case always:
		e.AlwaysApply, e.AlwaysSource = true, "frontmatter"
	case implicitAlways && !explicit:
		e.AlwaysApply, e.AlwaysSource = true, "implicit"
	}
	return e
}

// SplitFrontMatter splits a leading "---" YAML block from the text. A
// block that does not parse is returned as nil and left in the body.
func SplitFrontMatter(s string) (map[string]any, string) {
	t := strings.TrimPrefix(s, "\ufeff")
	if !strings.HasPrefix(t, "---") {
		return nil, s
	}
	rest := strings.TrimLeft(t[3:], " \t")
	if !strings.HasPrefix(rest, "\n") && !strings.HasPrefix(rest, "\r\n") {
		return nil, s
	}
	end := strings.Index(rest, "\n---")
	if end < 0 {
		return nil, s
	}
	var fm map[string]any
	if err := yaml.Unmarshal([]byte(rest[:end]), &fm); err != nil {
		return nil, s
	}
	body := rest[end+4:]
	if i := strings.Index(body, "\n"); i >= 0 {
		body = body[i+1:]
	} else {
		body = ""
	}
	return fm, body
}

// alwaysFromFrontMatter knows the "load me every time" switches of
// Cursor/Trae/CodeBuddy (alwaysApply), Kiro (inclusion: always), Windsurf
// (trigger: always_on) and Copilot (applyTo: "**"). explicit is true when
// the front matter sets one of these switches at all, so a Kiro steering
// file with "inclusion: manual" is not treated as always loaded.
func alwaysFromFrontMatter(fm map[string]any) (always, explicit bool) {
	if fm == nil {
		return false, false
	}
	for _, k := range []string{"alwaysApply", "always_apply", "inclusion", "trigger", "applyTo"} {
		if _, ok := fm[k]; ok {
			explicit = true
		}
	}
	return alwaysSwitch(fm), explicit
}

func alwaysSwitch(fm map[string]any) bool {
	truthy := func(v any) bool {
		switch t := v.(type) {
		case bool:
			return t
		case string:
			return strings.EqualFold(strings.TrimSpace(t), "true")
		}
		return false
	}
	if truthy(fm["alwaysApply"]) || truthy(fm["always_apply"]) {
		return true
	}
	if s, _ := fm["inclusion"].(string); strings.EqualFold(s, "always") {
		return true
	}
	if s, _ := fm["trigger"].(string); strings.EqualFold(s, "always_on") {
		return true
	}
	if s, _ := fm["applyTo"].(string); s == "**" || s == "**/*" {
		return true
	}
	return false
}

// ---- local script references ----

var scriptRefRe = regexp.MustCompile(`(?:^|[\s"'=(:` + "`" + `])((?:\$\{?[A-Za-z_]+\}?/|\$\{workspaceFolder\}/|\./|\.\./)?(?:[\w@.+-]+/)*[\w@.+-]+\.(?:js|mjs|cjs|ts|mts|cts|py|sh|bash|zsh|ps1|rb|pl))(?:$|[\s"'),;` + "`" + `])`)

// continuesAbsPath reports whether the text before a match ends with an
// absolute path fragment and a single space, as in "/Users/me/Work Projects/x.js".
func continuesAbsPath(before string) bool {
	if !strings.HasSuffix(before, " ") || strings.HasSuffix(before, "  ") {
		return false
	}
	fields := strings.Fields(before)
	if len(fields) == 0 {
		return false
	}
	last := strings.Trim(fields[len(fields)-1], `"'`)
	if !(strings.HasPrefix(last, "/") || strings.HasPrefix(last, "~/") || (len(last) > 2 && last[1] == ':' && last[2] == '\\')) {
		return false
	}
	return path.Ext(last) == "" // a bare directory, not a script argument
}

// interpRe matches text that ends with an interpreter name and its flags.
var interpRe = regexp.MustCompile(`(?:^|[\s"'` + "`" + `(;&|])(?:node|bun|deno|tsx|ts-node|python3?|bash|sh|zsh|pwsh|powershell|ruby|perl)(?:\s+-{1,2}[\w-]+)*\s+["']?$`)

// quotedVarRe matches a quoted variable such as "$CLAUDE_PROJECT_DIR".
var quotedVarRe = regexp.MustCompile(`["']\$(\{?[A-Za-z_]+\}?)["']`)

// projectVarRe matches variables that tools set to the project root.
var projectVarRe = regexp.MustCompile(`^\$\{?(CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR|CURSOR_PROJECT_DIR|workspaceFolder|PWD)\}?/`)

// LocalRefs finds relative script paths in a command or text and returns
// them as clean repo-relative paths, resolved against projectDir. Absolute
// paths, home paths and paths that leave the repo are dropped.
func LocalRefs(text, projectDir string) []string {
	// "$CLAUDE_PROJECT_DIR"/x.sh is the documented hook form: drop the quotes.
	text = quotedVarRe.ReplaceAllString(text, "$$$1")
	var out []string
	for _, m := range scriptRefRe.FindAllStringSubmatchIndex(text, -1) {
		p := text[m[2]:m[3]]
		afterInterp := interpRe.MatchString(text[:m[2]])
		if continuesAbsPath(text[:m[2]]) {
			continue // tail of an absolute path with a space in it
		}
		if projectVarRe.MatchString(p) {
			p = projectVarRe.ReplaceAllString(p, "")
		} else if strings.HasPrefix(p, "$") {
			continue // some other variable: cannot resolve
		}
		if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") {
			continue
		}
		// A bare "name.js" is likely a package or a word in prose; keep it
		// only right after an interpreter ("node setup.js").
		if !strings.Contains(p, "/") && !afterInterp {
			continue
		}
		full := path.Clean(path.Join(projectDir, p))
		if full == ".." || strings.HasPrefix(full, "../") {
			continue
		}
		out = append(out, full)
	}
	return dedupe(out)
}

// ---- helpers ----

func commandLine(cmd, args any) string {
	var parts []string
	switch c := cmd.(type) {
	case string:
		parts = append(parts, c)
	case []any:
		for _, x := range c {
			if s, ok := x.(string); ok {
				parts = append(parts, s)
			}
		}
	}
	if a, ok := args.([]any); ok {
		for _, x := range a {
			switch s := x.(type) {
			case string:
				parts = append(parts, s)
			case map[string]any: // VS Code quoted arg {value, quoting}
				if v, ok := s["value"].(string); ok {
					parts = append(parts, v)
				}
			}
		}
	}
	return strings.TrimSpace(strings.Join(parts, " "))
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func dedupe(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
