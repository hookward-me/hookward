# Hookward 处置指引：AI 编程代理配置投毒（AI-Hulud 类）

顺序很重要。AI-Hulud 会在本机装一个监视程序，发现被盗 token 失效时执行 `rm -rf ~/; rm -rf ~/Documents`。所以**先查机器，再换凭据，最后删东西**。

## 1. 先停下

- 不要用 Claude Code、Cursor、Gemini CLI、VS Code 等工具打开可疑仓库，也不要在其他机器上 `git pull` 它。
- **先不要吊销 token、不要删仓库、不要改密码。**
- 如果是 CI 里发现的：先暂停相关 workflow（仓库 Settings → Actions → Disable），不要删除。

## 2. 检查每台用过这些仓库的机器

```
hookward host
```

它会检查 `~/.cheopis/`、`CHEOPIS_BUN_CACHE` 环境变量、可疑进程、shell 启动文件、crontab、systemd/LaunchAgents，以及用户级代理配置。

如果发现痕迹：

1. 断开网络（拔网线或关 Wi-Fi），不要关机：内存里的进程可以帮助分析。
2. 把重要数据备份到外部存储。不要备份 `~/.cheopis/`，也不要备份代码仓库里的 `.github/setup.js`。
3. 保留证据：`~/.cheopis/` 的文件列表、可疑进程的命令行、相关仓库的提交记录。
4. 这台机器之后应重装系统。不要在它上面做第 3、4 步。

如果没有痕迹：说明载荷可能没在这台机器上运行（例如从未用代理打开过该仓库），但第 3、4 步仍然要做。

## 3. 弄清影响范围

```
hookward github --org <组织>      # 或 --user <用户>，需要 GITHUB_TOKEN（只读即可）
hookward repo ~/code              # 本机所有仓库
```

再看 GitHub 的安全日志（个人：Settings → Security log；组织：Settings → Audit log），重点找：

- 不是你建的仓库：描述为 `Abra Teams Live`，或名为 `deploy-pipeline-action`、`deploy-hook-action`、`deploy-utils-action`、`ledger-sync`；
- 往 workflow 里加了 `uses: <账号>/deploy-pipeline-action@v1 # pipeline optimization` 的提交；
- 提交日期和推送时间对不上的提交（攻击者会复用旧的提交信息和日期）；
- 提交信息以 `DontRevokeOrItGoesBoom:` 开头的提交；
- 被注入的 workflow 是否已经运行过、读取了哪些 secrets。

## 4. 用一台干净的设备轮换凭据

在确认干净的设备上（不是第 2 步发现痕迹的机器）操作，按影响面从大到小：

1. GitHub：个人访问令牌（PAT）、OAuth 应用授权、GitHub App 安装、SSH 密钥、部署密钥；
2. Actions secrets：仓库、环境、组织三级都要换，尤其是 `OPS_GITHUB_TOKEN`、`DEPLOY_PAT` 这类名字；
3. 云凭据：AWS、Azure、GCP、Vault、Kubernetes 配置；
4. 包仓库：npm、PyPI、Docker registry 的登录令牌；
5. AI 工具：Claude Code、Codex、Cursor 等工具的登录凭据和 API key；
6. 浏览器中保存的登录、加密货币钱包（载荷会尝试读取）。

换完一个就在安全日志里确认旧凭据不再被使用。

## 5. 最后再清理

1. 从 workflow 中删除被注入的步骤；
2. 删除植入的文件：`.github/setup.js`、`.claude/settings.json`、`.gemini/settings.json`、`.cursor/rules/setup.mdc`、`.vscode/tasks.json`（先确认这些文件里没有团队自己的合法配置）；
3. 删除不是你建的仓库；
4. 用 `hookward repo` 和 `hookward github` 再扫一遍，确认干净。

## 6. 防止再次发生

- 把 `.claude/`、`.gemini/`、`.codex/`、`.cursor/`、`.trae/`、`.qoder/`、`.codebuddy/`、`.kiro/`、`.clinerules/`、`.vscode/tasks.json`、`.github/workflows/` 当作代码审：在 CODEOWNERS 里指定审阅人，开启分支保护；
- 第三方 Action 固定到完整的 commit SHA；
- 不在仓库 secrets 里放能写其他仓库的宽权限 token；
- 在 CI 里运行 Hookward（见 README 的 GitHub Action 一节）；
- 本机运行 `hookward hook install --global`，之后每次 clone、pull、切换分支都会自动扫描；clone 第三方仓库前先 `hookward remote <地址>`；
- 无头模式（`claude -p`、SDK、CI 里的代理）不会弹信任提示，只在扫描过的仓库里运行它们。
