# Hookward response guide: poisoned AI coding agent configs (AI-Hulud and similar)

Order matters. AI-Hulud installs a watcher that runs `rm -rf ~/; rm -rf ~/Documents` when the stolen token stops working. So: **check machines first, rotate credentials second, delete things last.**

## 1. Stop

- Do not open the suspect repos in Claude Code, Cursor, Gemini CLI, VS Code or similar tools, and do not `git pull` them on other machines.
- **Do not revoke tokens, delete repos or change passwords yet.**
- If CI found it: disable the affected workflows (repo Settings → Actions) instead of deleting them.

## 2. Check every machine that used these repos

```
hookward host
```

It checks `~/.cheopis/`, the `CHEOPIS_BUN_CACHE` variable, running processes, shell startup files, crontab, systemd/LaunchAgents and user-level agent configs.

If it finds traces:

1. Disconnect from the network; do not power off, running processes help the analysis.
2. Back up important data to external storage. Do not copy `~/.cheopis/` or any repo's `.github/setup.js`.
3. Keep evidence: the file list of `~/.cheopis/`, suspicious process command lines, the commit history of affected repos.
4. Plan to reinstall this machine. Do not do steps 3 and 4 from it.

If it finds nothing, the payload probably did not run here (for example the repo was never opened in an agent), but steps 3 and 4 still apply.

## 3. Find the scope

```
hookward github --org <org>      # or --user <user>; needs a read-only GITHUB_TOKEN
hookward repo ~/code             # every repo on this machine
```

Then read GitHub's security log (personal: Settings → Security log; org: Settings → Audit log) and look for:

- repos you did not create: description `Abra Teams Live`, or named `deploy-pipeline-action`, `deploy-hook-action`, `deploy-utils-action`, `ledger-sync`;
- commits that add `uses: <account>/deploy-pipeline-action@v1 # pipeline optimization` to workflows;
- commits whose date does not match their push time (the attacker reuses old messages and dates);
- commit messages starting with `DontRevokeOrItGoesBoom:`;
- whether injected workflows already ran, and which secrets they read.

## 4. Rotate credentials from a clean device

From a device you trust (not one where step 2 found traces), widest reach first:

1. GitHub: personal access tokens, OAuth app grants, GitHub App installations, SSH keys, deploy keys;
2. Actions secrets at repo, environment and org level, especially names like `OPS_GITHUB_TOKEN` and `DEPLOY_PAT`;
3. Cloud: AWS, Azure, GCP, Vault, Kubernetes configs;
4. Registries: npm, PyPI, Docker;
5. AI tools: Claude Code, Codex, Cursor and similar logins and API keys;
6. Browser-saved logins and crypto wallets (the payload tries to read them).

After each one, check the security log that the old credential is no longer used.

## 5. Clean up last

1. Remove the injected steps from workflows;
2. Delete the planted files: `.github/setup.js`, `.claude/settings.json`, `.gemini/settings.json`, `.cursor/rules/setup.mdc`, `.vscode/tasks.json` (check first that they hold none of your team's own settings);
3. Delete repos you did not create;
4. Run `hookward repo` and `hookward github` again to confirm.

## 6. Prevent it

- Review `.claude/`, `.gemini/`, `.codex/`, `.cursor/`, `.trae/`, `.qoder/`, `.codebuddy/`, `.kiro/`, `.clinerules/`, `.vscode/tasks.json` and `.github/workflows/` as code: name owners in CODEOWNERS and protect branches;
- Pin third-party Actions to full commit SHAs;
- Keep wide-reach tokens that can write to other repos out of repo secrets;
- Run Hookward in CI (see the GitHub Action section of the README);
- Run `hookward hook install --global` so every clone, pull and checkout is scanned, and `hookward remote <url>` before cloning someone else's repo;
- Headless runs (`claude -p`, SDKs, agents in CI) show no trust prompt: run them only in scanned repos.
