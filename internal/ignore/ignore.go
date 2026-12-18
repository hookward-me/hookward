// SPDX-License-Identifier: Apache-2.0

// Package ignore reads .hookward-ignore files.
//
// Each line is "RULE-ID  path-glob  # reason". RULE-ID may be "*". The glob
// is matched against the repo-relative path and may use "**". A line
// without a reason is not applied: every exception has to say why.
package ignore

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"

	"github.com/hookward-me/hookward/internal/targets"
)

type entry struct {
	rule, glob string
}

// List is a parsed ignore file. The zero value ignores nothing.
type List struct {
	entries []entry
}

// Parse reads the contents of an ignore file. Malformed lines are returned
// as warnings and skipped.
func Parse(data []byte) (*List, []string) {
	l := &List{}
	var warn []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		spec, reason, _ := strings.Cut(line, "#")
		fields := strings.Fields(spec)
		if len(fields) != 2 {
			warn = append(warn, fmt.Sprintf(".hookward-ignore:%d: want \"RULE-ID path-glob # reason\"", n))
			continue
		}
		if strings.TrimSpace(reason) == "" {
			warn = append(warn, fmt.Sprintf(".hookward-ignore:%d: no reason given, line not applied", n))
			continue
		}
		l.entries = append(l.entries, entry{rule: fields[0], glob: strings.TrimPrefix(fields[1], "./")})
	}
	return l, warn
}

// Ignored reports whether a finding of rule on file should be dropped.
func (l *List) Ignored(rule, file string) bool {
	if l == nil {
		return false
	}
	for _, e := range l.entries {
		if e.rule != "*" && !strings.EqualFold(e.rule, rule) {
			continue
		}
		if dir, ok := targets.MatchSuffix(e.glob, file); ok && dir == "" {
			return true
		}
	}
	return false
}
