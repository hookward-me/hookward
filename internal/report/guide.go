// SPDX-License-Identifier: Apache-2.0

package report

import "embed"

//go:embed guide/*.md
var guides embed.FS

// Guide returns the full response guide in lang ("zh" or "en").
func Guide(lang string) string {
	b, err := guides.ReadFile("guide/" + langOr(lang) + ".md")
	if err != nil {
		b, _ = guides.ReadFile("guide/en.md")
	}
	return string(b)
}
