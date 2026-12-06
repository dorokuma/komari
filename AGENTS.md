# AGENTS.md
档位：L2｜`origin`=`dorokuma/komari`；`upstream` 禁推（`pushurl=DISABLED`）。
- 检查：`make check`（勿跑全仓 `gofmt -w .`，存量 CRLF）。
- 红线：禁动 `/root/workspace/komari`；仅改 worktree，不动主目录 `/root/workspace/komari-server`。
- 前端：`web/public/defaultTheme/*` 来自 `komari-web`，不入 git。
