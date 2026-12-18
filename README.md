# Hookward

Find poisoned AI coding agent configs before your agent opens the repo.

AI-Hulud (disclosed by AIR Research Lab on 2026-12-10) spreads by committing
agent config files — a Claude Code / Gemini CLI `SessionStart` hook, an
always-on Cursor rule, a VS Code folder-open task — that make the agent run a
credential stealer as soon as the folder is opened. Hookward reads those files
across Claude Code, Codex, Cursor, Gemini CLI, VS Code / Copilot, GitHub
Actions, Windsurf, Kiro, Cline, Trae, Qoder, CodeBuddy and Lingma, and flags
what would run. It works on GitHub, Gitee, GitCode/AtomGit and any other git
host.

Hookward only reads. It never runs, changes or deletes anything it scans.

## Use

```bash
hookward repo ~/code            # every git repo under ~/code
hookward host                   # this machine + user-level agent configs
hookward check .                # both
hookward remote https://github.com/owner/repo   # before you clone (any git host)
hookward repo --format json .   # for CI (also: --format sarif)
hookward github --org my-org    # every repo of an org via the API (GITHUB_TOKEN)
hookward gitee --org my-org     # same on Gitee (GITEE_TOKEN)
hookward hook install           # scan after every pull, checkout and rebase
hookward guide                  # full step-by-step response guide
hookward rules                  # list the rules
```

Exit codes: `0` clean, `1` medium, `2` high or critical, `3` error.

`remote` makes a blobless, bare, depth-1 clone into a temporary directory,
reads only the config files and the scripts they run, and deletes it. Nothing
is checked out. It uses your own git credentials, so private repos work too.

## Scan every pull

Agents ask you to trust a project once. Hooks and rules that a later
`git pull` brings in run without asking again. So scan every change:

```bash
hookward hook install ~/code/app    # this clone
hookward hook install --global      # every repo you clone from now on
```

The hooks print a warning after `git pull`, `checkout` or `rebase` when
something at medium or above is found; they never block git and stay quiet
otherwise. Existing hooks that hookward did not write are left alone.
`hookward hook uninstall [--global]` removes them.

## If it finds something critical

Order matters, because the AI-Hulud payload may wipe your home directory when
its token stops working:

1. Do not open the repo in an AI coding tool. Do not revoke tokens yet.
2. Run `hookward host`. If it finds traces, disconnect and back up.
3. From a clean device, rotate credentials (GitHub PATs and OAuth grants,
   SSH and deploy keys, repo and org secrets, cloud, npm, Docker).
4. Only then delete the planted files, workflow steps and unknown repos.

## Exceptions

`.hookward-ignore` in the repo root, one per line, a reason is required:

```
BEH-001  .claude/settings.json  # format-on-save hook, reviewed 2026-12
```

## Verify a release

Release archives are signed with Sigstore from the release workflow and carry
a GitHub build provenance attestation. The rules are built into the binary.

```bash
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/hookward-me/hookward/\.github/workflows/release\.yml@refs/tags/v'
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify hookward_*_linux_amd64.tar.gz --repo hookward-me/hookward
```

Builds are reproducible: `scripts/release.sh vX.Y.Z` with the same Go version
gives the same archives.

## Build

```bash
go build ./cmd/hookward
go test ./...
```

Rules live in `internal/rules/rules.yaml`, supported files in
`internal/targets/targets.yaml`.

## GitHub Action

```yaml
name: hookward
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # to upload SARIF to Code Scanning
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4   # pin to a full commit SHA
      - uses: hookward-me/hookward@v0.1.0   # pin to a full commit SHA
        with:
          fail-on: high        # critical | high | medium | none
          upload-sarif: true
```

Outputs: `sarif-file`, `max-severity`.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE); third-party licenses are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Contributions are welcome; commits must be signed off (DCO). See [CONTRIBUTING.md](CONTRIBUTING.md).
