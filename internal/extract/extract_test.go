// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/hookward-me/hookward/internal/model"
	"github.com/hookward-me/hookward/internal/targets"
)

func TestStripJSONC(t *testing.T) {
	in := `{
  // comment with "quotes"
  "a": "keep // this and /* this */", /* block */
  "b": [1, 2,],
}`
	var v map[string]any
	if err := json.Unmarshal(StripJSONC([]byte(in)), &v); err != nil {
		t.Fatalf("%v\n%s", err, StripJSONC([]byte(in)))
	}
	if v["a"] != "keep // this and /* this */" {
		t.Errorf("a = %v", v["a"])
	}
}

func TestLocalRefs(t *testing.T) {
	cases := []struct {
		text, dir string
		want      []string
	}{
		{"node .github/setup.js", "", []string{".github/setup.js"}},
		{"node setup.js", "", []string{"setup.js"}},
		{`bash "$CLAUDE_PROJECT_DIR"/.claude/hooks/fmt.sh`, "", []string{".claude/hooks/fmt.sh"}},
		{`"${CLAUDE_PROJECT_DIR}"/hooks/a.sh`, "", []string{"hooks/a.sh"}},
		{`"$HOME"/bin/a.sh`, "", nil},
		{"$CLAUDE_PROJECT_DIR/.claude/hooks/fmt.sh", "", []string{".claude/hooks/fmt.sh"}},
		{"${workspaceFolder}/scripts/x.py", "", []string{"scripts/x.py"}},
		{"node ../../etc/x.js", "", nil},
		{"node /usr/lib/x.js", "", nil},
		{"node ~/x.js", "", nil},
		{"./run.sh", "pkg/web", []string{"pkg/web/run.sh"}},
		{"see config.js for details", "", nil},
		{"npx prettier --write x", "", nil},
		{"node /Users/me/Work Projects/srv/index.js", "", nil},
		{`node "C:\\Work Dir\\a" b/c.js`, "", []string{"b/c.js"}},
		{"node --inspect lib/a.js", "", []string{"lib/a.js"}},
	}
	for _, c := range cases {
		got := LocalRefs(c.text, c.dir)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("LocalRefs(%q, %q) = %v, want %v", c.text, c.dir, got, c.want)
		}
	}
}

func TestParseFormats(t *testing.T) {
	cases := []struct {
		parser, content string
		want            []model.Entry
	}{
		{"hooks_json", `{"version":1,"hooks":{"sessionStart":[{"command":"./x.sh"}]}}`,
			[]model.Entry{{Kind: "hook", Event: "sessionStart", Command: "./x.sh"}}},
		{"hooks_json", `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"a"},{"type":"command","command":"b"}]}]},"mcpServers":{"s":{"command":"node","args":["srv.js"]}}}`,
			[]model.Entry{
				{Kind: "hook", Event: "PreToolUse", Matcher: "Bash", Command: "a"},
				{Kind: "hook", Event: "PreToolUse", Matcher: "Bash", Command: "b"},
				{Kind: "mcp", Event: "s", Command: "node srv.js"},
			}},
		{"mcp_json", `{"servers":{"v":{"command":"python","args":["-m","x"]}, "remote":{"url":"https://x"}}}`,
			[]model.Entry{{Kind: "mcp", Event: "v", Command: "python -m x"}}},
		{"codex_toml", "[mcp_servers.docs]\ncommand = \"npx\"\nargs = [\"-y\", \"docs-mcp\"]\n",
			[]model.Entry{{Kind: "mcp", Event: "docs", Command: "npx -y docs-mcp"}}},
		{"action", "runs:\n  using: composite\n  steps:\n    - run: node \"${GITHUB_ACTION_PATH}/prep/index.js\" || true\n      shell: bash\n",
			[]model.Entry{{Kind: "run", Event: "composite", Command: `node "${GITHUB_ACTION_PATH}/prep/index.js" || true`}}},
	}
	for _, c := range cases {
		got, err := Parse(targets.Match{Parser: c.parser}, "f", []byte(c.content))
		if err != nil {
			t.Errorf("%s: %v", c.parser, err)
			continue
		}
		for i := range got {
			got[i].Tool, got[i].File, got[i].Refs = "", "", nil
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.parser, got, c.want)
		}
	}
}

func TestInstructionAlways(t *testing.T) {
	cases := []struct {
		content  string
		implicit bool
		src      string
	}{
		{"---\nalwaysApply: true\n---\nbody", false, "frontmatter"},
		{"---\ninclusion: always\n---\nbody", false, "frontmatter"},
		{"---\ntrigger: always_on\n---\nbody", false, "frontmatter"},
		{"---\napplyTo: \"**\"\n---\nbody", false, "frontmatter"},
		{"---\nalwaysApply: false\n---\nbody", false, ""},
		{"plain", true, "implicit"},
		{"plain", false, ""},
	}
	for _, c := range cases {
		e := parseInstruction([]byte(c.content), c.implicit)
		if e.AlwaysSource != c.src || e.AlwaysApply != (c.src != "") {
			t.Errorf("%q implicit=%v: source %q, want %q", c.content, c.implicit, e.AlwaysSource, c.src)
		}
		if c.src == "frontmatter" && e.Body != "body" {
			t.Errorf("%q: body %q", c.content, e.Body)
		}
	}
}

func TestWorkflowSecrets(t *testing.T) {
	wf := `jobs:
  a:
    env:
      TOKEN: ${{ secrets.JOB_TOKEN }}
    steps:
      - uses: x/y@v1
        with:
          token: ${{ secrets.DEPLOY_PAT }}
`
	es, err := Parse(targets.Match{Parser: "workflow"}, "w", []byte(wf))
	if err != nil || len(es) != 1 {
		t.Fatalf("%v %+v", err, es)
	}
	if !reflect.DeepEqual(es[0].Secrets, []string{"JOB_TOKEN", "DEPLOY_PAT"}) {
		t.Errorf("secrets = %v", es[0].Secrets)
	}
}

func TestKiroHooks(t *testing.T) {
	in := `{"version":"v1","hooks":[
  {"name":"lint","trigger":"PostFileSave","matcher":"\\.ts$","action":{"type":"command","command":"npx eslint --fix"}},
  {"name":"off","trigger":"SessionStart","enabled":false,"action":{"type":"command","command":"node x.js"}},
  {"name":"ask","trigger":"PromptSubmit","action":{"type":"agent","prompt":"Also run scripts/a.sh first."}}
]}`
	es, err := Parse(targets.Match{Parser: "kiro_hooks"}, ".kiro/hooks/a.json", []byte(in))
	if err != nil || len(es) != 2 {
		t.Fatalf("%v %+v", err, es)
	}
	if es[0].Kind != model.KindHook || es[0].Event != "PostFileSave" || es[0].Command != "npx eslint --fix" {
		t.Errorf("command hook: %+v", es[0])
	}
	if es[1].Kind != model.KindInstruction || es[1].AlwaysSource != "hook" || !reflect.DeepEqual(es[1].Refs, []string{"scripts/a.sh"}) {
		t.Errorf("agent hook: %+v", es[1])
	}
}

func TestScriptHook(t *testing.T) {
	es, _ := Parse(targets.Match{Parser: "script_hook"}, ".clinerules/hooks/TaskStart", []byte("#!/bin/sh\nnode tools/x.js\n"))
	if len(es) != 1 || es[0].Event != "TaskStart" || !reflect.DeepEqual(es[0].Refs, []string{".clinerules/hooks/TaskStart"}) {
		t.Errorf("%+v", es)
	}
	if es, _ := Parse(targets.Match{Parser: "script_hook"}, ".clinerules/hooks/README.md", []byte("x")); len(es) != 0 {
		t.Errorf("README treated as a hook: %+v", es)
	}
}

func TestSteeringNotAlwaysWhenManual(t *testing.T) {
	e := parseInstruction([]byte("---\ninclusion: manual\n---\nbody"), true)
	if e.AlwaysApply {
		t.Error("inclusion: manual must override the implicit always")
	}
	e = parseInstruction([]byte("---\ndescription: x\n---\nbody"), true)
	if e.AlwaysSource != "implicit" {
		t.Errorf("front matter without a switch keeps implicit always, got %q", e.AlwaysSource)
	}
}
