// SPDX-License-Identifier: Apache-2.0

// Package report prints results as text (Chinese or English) or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/hookward-me/hookward/internal/model"
)

// JSON writes the report as indented JSON.
func JSON(w io.Writer, r model.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

type strs struct {
	header, clean, issues, event, chain, files, fix, warn, hostClean, summary, guide string
	sev                                                                              map[model.Severity]string
}

var i18n = map[string]strs{
	"zh": {
		header:  "Hookward %s：检查了 %d 个目标",
		clean:   "未发现问题（检查了 %d 个文件）",
		issues:  "%d 个事件，最高级别：%s（检查了 %d 个文件）",
		event:   "事件 %d",
		chain:   "入口和载荷同时出现",
		files:   "涉及文件",
		fix:     "处置",
		warn:    "提示",
		summary: "共 %d 个事件：严重 %d，高危 %d，中危 %d，提示 %d",
		guide: "发现严重问题。处置顺序很重要：\n" +
			"  1. 不要用 AI 编程工具打开相关仓库，也先不要吊销 token：AI-Hulud 可能在 token 失效时删除主目录。\n" +
			"  2. 运行 hookward host 检查本机；如有痕迹，断网并备份重要数据。\n" +
			"  3. 用另一台干净的设备轮换凭据：GitHub PAT 和 OAuth 授权、SSH/部署密钥、仓库和组织 secrets、云凭据、npm/Docker 登录。\n" +
			"  4. 最后再删除被植入的文件、workflow 步骤和陌生仓库。\n" +
			"完整步骤：hookward guide",
		sev: map[model.Severity]string{model.Critical: "严重", model.High: "高危", model.Medium: "中危", model.Info: "提示"},
	},
	"en": {
		header:  "Hookward %s: checked %d target(s)",
		clean:   "no issues found (%d files checked)",
		issues:  "%d event(s), highest: %s (%d files checked)",
		event:   "Event %d",
		chain:   "trigger and payload found together",
		files:   "files",
		fix:     "fix",
		warn:    "note",
		summary: "%d event(s): %d critical, %d high, %d medium, %d info",
		guide: "Critical issues found. Order matters:\n" +
			"  1. Do not open the affected repos in an AI coding tool, and do not revoke tokens yet: AI-Hulud may wipe the home directory when its token stops working.\n" +
			"  2. Run `hookward host` on this machine; if it finds traces, disconnect from the network and back up important data.\n" +
			"  3. From a different, clean device, rotate credentials: GitHub PATs and OAuth grants, SSH and deploy keys, repo and org secrets, cloud credentials, npm and Docker logins.\n" +
			"  4. Only then delete the planted files, workflow steps and unknown repos.\n" +
			"Full steps: hookward guide",
		sev: map[model.Severity]string{model.Critical: "CRITICAL", model.High: "HIGH", model.Medium: "MEDIUM", model.Info: "INFO"},
	},
}

// TextOptions controls text output.
type TextOptions struct {
	Lang        string
	Color       bool
	MinSeverity model.Severity
}

// Text writes a human-readable report.
func Text(w io.Writer, r model.Report, o TextOptions) {
	s, ok := i18n[o.Lang]
	if !ok {
		s = i18n["en"]
	}
	c := colors{on: o.Color}
	fmt.Fprintln(w, c.bold(fmt.Sprintf(s.header, r.Version, len(r.Targets))))
	counts := map[model.Severity]int{}
	total := 0
	for _, t := range r.Targets {
		fmt.Fprintln(w)
		events := filter(t.Events, o.MinSeverity)
		label := t.Path
		if t.Kind == "host" {
			label = "host " + t.Path
		}
		if len(events) == 0 {
			fmt.Fprintf(w, "%s %s  %s\n", c.green("✓"), c.bold(label), c.dim(fmt.Sprintf(s.clean, t.Files)))
		} else {
			max := events[0].Severity
			fmt.Fprintf(w, "%s %s  %s\n", c.sev(max, "●"), c.bold(label),
				fmt.Sprintf(s.issues, len(events), c.sev(max, s.sev[max]), t.Files))
		}
		for i, e := range events {
			total++
			counts[e.Severity]++
			head := fmt.Sprintf("  %s  %s", c.bold(fmt.Sprintf(s.event, i+1)), c.sev(e.Severity, s.sev[e.Severity]))
			if e.Chain {
				head += "  " + c.sev(model.Critical, "⚠ "+s.chain)
			}
			fmt.Fprintln(w, head)
			for _, f := range e.Findings {
				fmt.Fprintf(w, "    %s %s %s\n", c.sev(f.Severity, "["+s.sev[f.Severity]+"]"), c.dim(f.RuleID), f.Title)
				fmt.Fprintf(w, "        %s", f.File)
				if f.Detail != "" {
					fmt.Fprintf(w, "  %s", c.dim(f.Detail))
				}
				fmt.Fprintln(w)
			}
			for _, fix := range uniqueFixes(e.Findings) {
				fmt.Fprintf(w, "    %s %s\n", c.dim(s.fix+":"), fix)
			}
		}
		for _, wn := range t.Warnings {
			fmt.Fprintf(w, "  %s %s\n", c.dim(s.warn+":"), wn)
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, fmt.Sprintf(s.summary, total, counts[model.Critical], counts[model.High], counts[model.Medium], counts[model.Info]))
	if counts[model.Critical] > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, c.sev(model.Critical, s.guide))
	}
}

func filter(es []model.Event, min model.Severity) []model.Event {
	var out []model.Event
	for _, e := range es {
		if e.Severity >= min {
			out = append(out, e)
		}
	}
	return out
}

func uniqueFixes(fs []model.Finding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range fs {
		if f.Remediation != "" && !seen[f.Remediation] {
			seen[f.Remediation] = true
			out = append(out, f.Remediation)
		}
	}
	return out
}

type colors struct{ on bool }

func (c colors) wrap(code, s string) string {
	if !c.on {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}
func (c colors) bold(s string) string  { return c.wrap("1", s) }
func (c colors) dim(s string) string   { return c.wrap("2", s) }
func (c colors) green(s string) string { return c.wrap("32", s) }
func (c colors) sev(v model.Severity, s string) string {
	switch v {
	case model.Critical:
		return c.wrap("1;31", s)
	case model.High:
		return c.wrap("31", s)
	case model.Medium:
		return c.wrap("33", s)
	}
	return c.wrap("36", s)
}

// Lang picks "zh" or "en" from an explicit flag or the locale variables.
func Lang(flag string, getenv func(string) string) string {
	if flag == "zh" || flag == "en" {
		return flag
	}
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"} {
		v := strings.ToLower(getenv(k))
		if v == "" {
			continue
		}
		if strings.HasPrefix(v, "zh") {
			return "zh"
		}
		return "en"
	}
	return "en"
}
