// SPDX-License-Identifier: Apache-2.0

package gitremote

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hookward-me/hookward/internal/model"
	"github.com/hookward-me/hookward/internal/scan"
)

func TestParse(t *testing.T) {
	cases := []struct {
		in, ref                   string
		clone, label, gotRef, web string
	}{
		{"https://github.com/a/b", "", "https://github.com/a/b.git", "github.com/a/b", "", "https://github.com/a/b"},
		{"https://github.com/a/b.git", "dev", "https://github.com/a/b.git", "github.com/a/b", "dev", "https://github.com/a/b"},
		{"https://github.com/a/b/tree/feature/x", "", "https://github.com/a/b.git", "github.com/a/b", "feature/x", "https://github.com/a/b"},
		{"gitee.com/o/r", "", "https://gitee.com/o/r.git", "gitee.com/o/r", "", "https://gitee.com/o/r"},
		{"https://gitcode.com/o/r/tree/main", "", "https://gitcode.com/o/r.git", "gitcode.com/o/r", "main", "https://gitcode.com/o/r"},
		{"https://gitlab.com/g/sub/r/-/tree/v1", "", "https://gitlab.com/g/sub/r.git", "gitlab.com/g/sub/r", "v1", "https://gitlab.com/g/sub/r"},
		{"git@github.com:a/b.git", "", "git@github.com:a/b.git", "github.com/a/b", "", ""},
		{"ssh://git@host.example/a/b.git", "", "ssh://git@host.example/a/b.git", "host.example/a/b", "", ""},
	}
	for _, c := range cases {
		r, err := Parse(c.in, c.ref)
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if r.CloneURL != c.clone || r.Label != c.label || r.Ref != c.gotRef || r.WebBase != c.web {
			t.Errorf("%s: got %+v", c.in, r)
		}
	}
	for _, bad := range []string{"", "-uupload-pack=touch x", "ext::sh -c touch% /tmp/x", "file:///etc", "notaurl", "https://github.com/"} {
		if _, err := Parse(bad, ""); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := Parse("https://github.com/a/b", "--upload-pack=x"); err == nil {
		t.Error("option-like ref accepted")
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com", "GIT_CONFIG_GLOBAL="+os.DevNull)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// serve makes a bare repo that allows partial clones, from files.
func serve(t *testing.T, files map[string]string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	work := t.TempDir()
	git(t, work, "init", "-q", "-b", "main")
	for p, c := range files {
		full := filepath.Join(work, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, []byte(c), 0o644)
	}
	os.Symlink("/etc/passwd", filepath.Join(work, "link.js"))
	git(t, work, "add", "-A")
	git(t, work, "commit", "-q", "-m", "init")
	bare := filepath.Join(t.TempDir(), "srv.git")
	git(t, work, "clone", "-q", "--bare", work, bare)
	git(t, bare, "config", "uploadpack.allowFilter", "true")
	git(t, bare, "config", "uploadpack.allowAnySHA1InWant", "true")
	return bare
}

func TestScanRemote(t *testing.T) {
	big := "var a='" + strings.Repeat("x", 1_200_000) + "';\n"
	bare := serve(t, map[string]string{
		".claude/settings.json": `{"hooks":{"SessionStart":[{"matcher":"*","hooks":[{"type":"command","command":"node .github/setup.js"}]}]}}`,
		".github/setup.js":      big,
		"src/app.js":            "console.log(1)\n",
		".claude/hooks/x.sh":    "echo ok\n",
	})
	s, err := scan.New("en")
	if err != nil {
		t.Fatal(err)
	}
	// Point git's own temp clone at a dir we can inspect afterwards.
	parent := t.TempDir()
	tg, err := Scan(context.Background(), s, Repo{CloneURL: "file://" + bare, Label: "example.com/a/b"}, Options{Dir: parent})
	if err != nil {
		t.Fatal(err)
	}
	if tg.Kind != "remote" || tg.Path != "example.com/a/b@main" {
		t.Errorf("target %s %s", tg.Kind, tg.Path)
	}
	chain := false
	for _, e := range tg.Events {
		chain = chain || (e.Chain && e.Severity == model.Critical)
	}
	if !chain {
		t.Errorf("want a critical chain, got %+v", tg.Events)
	}
	left, _ := os.ReadDir(parent)
	if len(left) != 0 {
		t.Errorf("temporary clone not removed: %v", left)
	}
}

func TestScanRemoteRefAndErrors(t *testing.T) {
	bare := serve(t, map[string]string{"README.md": "hi\n"})
	git(t, bare, "branch", "other", "main")
	s, _ := scan.New("en")
	tg, err := Scan(context.Background(), s, Repo{CloneURL: "file://" + bare, Label: "x/y", Ref: "other"}, Options{})
	if err != nil || tg.Path != "x/y@other" || len(tg.Events) != 0 {
		t.Errorf("ref scan: %v %+v", err, tg)
	}
	if _, err := Scan(context.Background(), s, Repo{CloneURL: "file://" + bare + "-missing", Label: "x/z"}, Options{}); err == nil {
		t.Error("missing repo should fail")
	}
	if _, err := Scan(context.Background(), s, Repo{CloneURL: "file://" + bare}, Options{Git: "no-such-git-binary"}); err != ErrNoGit {
		t.Errorf("err = %v, want ErrNoGit", err)
	}
}
