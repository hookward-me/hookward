# Contributing to Hookward / 贡献指南

Thanks for helping. Bug reports, false-positive reports and new rules are all
welcome. 欢迎提交问题、误报反馈和新规则。

## Sign your commits (DCO) / 提交签名

Hookward uses the [Developer Certificate of Origin](https://developercertificate.org/)
(DCO) instead of a CLA. By adding a `Signed-off-by` line to a commit you
certify that you wrote the change, or otherwise have the right to submit it
under the project's license (Apache-2.0).

本项目使用 DCO，不需要签 CLA。在提交里加上 `Signed-off-by`，表示你有权以
Apache-2.0 许可提交这部分代码。

```bash
git commit -s -m "rules: detect X"
```

This adds a line using your git `user.name` and `user.email`:

```
Signed-off-by: Your Name <you@example.com>
```

Every commit in a pull request needs one; CI checks this. To fix commits
already made: `git rebase --signoff main`, then force-push your branch.

PR 中的每个提交都必须带签名，CI 会检查。已提交的可用 `git rebase --signoff main`
补签后强制推送。

## Before you open a pull request / 提交 PR 前

- `go vet ./... && go test -race ./...` passes.
- New rules come with a matching sample and a non-matching sample.
  新规则需同时提供命中样本和不命中样本。
- Samples must be harmless: replace any payload with `echo`. Never commit
  live malware. 样本必须无害，载荷替换为 `echo`，不要提交真实恶意代码。
- New source files start with `// SPDX-License-Identifier: Apache-2.0`.

## Security issues / 安全问题

Please do not open a public issue for a vulnerability in Hookward itself;
report it privately through GitHub Security Advisories on this repository.
Hookward 自身的漏洞请勿公开提 issue，请通过本仓库的 GitHub Security Advisories 私下报告。
