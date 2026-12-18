// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hookward-me/hookward/internal/model"
)

func TestRepoJSONAndExitCode(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, ".git"), 0o755)
	os.MkdirAll(filepath.Join(dir, ".vscode"), 0o755)
	os.WriteFile(filepath.Join(dir, ".vscode", "tasks.json"),
		[]byte(`{"tasks":[{"label":"x","command":"echo hi","runOptions":{"runOn":"folderOpen"}}]}`), 0o644)

	var out, errb bytes.Buffer
	code := run([]string{"repo", "--format", "json", dir}, &out, &errb)
	if code != exitMedium {
		t.Fatalf("exit = %d, want %d; stderr: %s", code, exitMedium, errb.String())
	}
	var rep model.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Targets) != 1 || rep.Targets[0].Events[0].Findings[0].RuleID != "BEH-003" {
		t.Errorf("unexpected report: %s", out.String())
	}

	// --min-severity high hides the medium event and the exit code follows.
	out.Reset()
	if code := run([]string{"repo", "--min-severity", "high", "--lang", "zh", dir}, &out, &errb); code != exitClean {
		t.Errorf("exit = %d with --min-severity high", code)
	}
	if !strings.Contains(out.String(), "未发现问题") {
		t.Errorf("zh text output: %s", out.String())
	}
}

func TestUsageErrors(t *testing.T) {
	var out, errb bytes.Buffer
	if run(nil, &out, &errb) != exitError {
		t.Error("no args should fail")
	}
	if run([]string{"nope"}, &out, &errb) != exitError {
		t.Error("unknown command should fail")
	}
	if run([]string{"repo", "--format", "xml"}, &out, &errb) != exitError {
		t.Error("bad format should fail")
	}
	if run([]string{"version"}, &out, &errb) != exitClean {
		t.Error("version should succeed")
	}
}
