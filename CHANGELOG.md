# Changelog

All notable changes to this fork will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [v1.7.3] - 2026-12-26

### Security

- **服务端请求体与超时边界加固**：收窄客户端兼容 token 提取的请求体读取范围（仅客户端 JSON 兼容路径、上限 64KiB 并无损回填请求体），为 `http.Server` 增加 `ReadHeaderTimeout`（10 秒）；`/api/clients/v2/rpc` 对原始请求体与 gzip 解压后请求体均实施 16MiB 硬上限，超限返回 `413`。
- **文件管理上传会话 ID 规范校验**：`filemanager` 在读取/删除会话文件前强制校验 `upload_id` 为规范 UUID，杜绝路径穿越风险。
- **OAuth 状态与绑定 Cookie 安全加固**：收紧 OAuth state/binding Cookie 有效期至 300 秒并设置 `SameSite=Lax`，回调处理即刻清除 Cookie；强制服务端签发一次性 state 与 bind nonce，移除 QQ OAuth 无条件 state 匹配绕过逻辑。
- **备份恢复与 ZIP 解压纵深防护**：备份 `ValidateArchive` 新增路径穿越、符号链接与流式解压校验；`dbcore` 启动期恢复改为暂存目录校验 + 原子切换 + 失败回滚与致命退出，避免损坏库静默启动；`dbcore`、主题与插件 ZIP 解压统一实施流式单文件/总解压上限与安全 `0644` 文件权限。
- **市场下载与 SSRF 默认防护**：GitHub Release API 拉取新增 owner/repo 白名单校验、`PathEscape`、请求超时与响应体上限；临时主题压缩包改用 `0600` 权限的 `os.CreateTemp`；默认启用 SSRF 防护且不覆盖已有数据库配置。

### Changed

- **增量格式检查基线修正**：`Makefile` 的 `fmt-check` 改为基于 `git merge-base HEAD refs/remotes/upstream/main` 计算增量 Go 文件基线。

## [v1.7.2] - 2026-12-17

### Fixed

- **JS 运行时网络读协程关闭死锁与连接交接泄漏修复**：修复 `net.Socket` 读协程在运行循环停止后投递的派发任务被丢弃时永久阻塞在 `delivered` 上导致 `readerDone` 不关闭（`DetachSocket` / TLS 升级挂起、协程泄漏）的问题，新增关闭信号通道并在关闭时快速失败，同时把 socket 关闭注册为运行期资源使其先于运行循环终止执行；并修复 `net.Server` 接受连接与 `net.connect` 拨号在 `AddResource` 与 `RunOnLoop` 之间的交接窗口内运行期已关闭或任务被丢弃导致的 FD 泄漏（交接前先挂资源、任务入队失败时释放资源并关闭连接）。
- **JS 运行时文件注册并发关闭竞态修复**：`fs` 的 `registerFile` 改以 `fileMu` 串行化关闭回调与文件表发布（且不跨 `AddResource` 持锁），并以不可变 `fd` 定位，避免并发 `Runtime.Close` 时文件表残留或重复关闭。
- **JS 运行时 TLS 拨号取消托管**：`tls.connect` 将拨号取消函数注册为运行期资源后再启动握手协程，`Runtime.Close` 可立即中止在途拨号与握手，不再阻塞至超时；运行期已关闭时直接标记 `destroyed` 且不再发起无法追踪的拨号。
- **JS 运行时 `fetch` 关闭态拦截**：`Close()` 置位关闭标记，关闭后新建请求在释放互斥锁后立即取消并返回已取消的上下文，避免逃逸取消。
- **JS 运行时 `require` 原生模块注册表并发读加锁**：`loadNative` 读取 `Registry.native` 时持有与 `RegisterNativeModule` 相同的锁，消除并发读写竞态。

### Changed

- **重编工作流对齐与 `:latest` 防倒退**：`rebuild-release.yml` 构建矩阵补齐 `linux/loong64`（与 `release.yml` 一致）；推送镜像前查询所派发 tag 的 `Release.isLatest`，仅当其为当前最新正式版时才推进 `ghcr.io/<repo>:latest`，重跑旧版本或预发布 tag 不再回退 `:latest`。
- **工作流派发输入白名单与前端 Action 加固**：`rebuild-release.yml` 新增 `validate-inputs` 任务对 `release_tag` / `server_ref` / `frontend_ref` 做白名单校验并作为下游任务前置依赖；`build-frontend` Action 改为通过环境变量传参、校验 `ref` / `repository` / `artifact-name` 并以 `--` 分隔 `git clone` 参数，且将 `set -x` 延迟到校验通过之后，避免 xtrace 泄露未校验输入。
- **仓库门禁与文档精简**：`make check` 新增 `guard-check`（存在 `upstream` remote 时 pushurl 必须为 `DISABLED`，`web/public/defaultTheme/` 不得纳入 git 跟踪），`fmt-check` 基线引用改用 `refs/remotes/upstream/main`；精简代理文档至最小 `AGENTS.md` 并移除冗余子目录文档。

## [v1.7.1] - 2026-12-05

### Fixed

- **JS 运行时文件写入与权限修改模式修复**：修复 `fs.writeFile` / `appendFile`（含同步与 Promise 接口）传入字符串编码选项（如 `"utf8"`）时误将新建文件权限设为 `0000` 导致非 root 环境读写报权限拒绝的问题；同步补齐 `chmod` / `chmodSync` 对八进制字符串模式（如 `"0640"`）与参数范围的校验，并在受限根目录模式下屏蔽特殊权限位。
- **JS 运行时子进程管道排空与关闭回收修复**：修复 `child_process.spawn` 未等待标准输出/错误管道读完即提前回收进程导致的偶发丢字与 `close` 事件早于 `data` / `end` 乱序问题，并在运行时关闭时主动断开子进程标准流管道，防止后台孙进程继承句柄阻塞直属子进程回收。

### Changed

- **竞态门禁与重编工作流默认分支加固**：将 `pkg/jsruntime` 全子包纳入 `make check` 的 `-race` 竞态检测范围，并将手动重编工作流（`rebuild-release.yml`）的前端默认分支设为上游活跃分支 `radix`。

## [v1.7.0] - 2026-12-04

### Added

- **本机正向探测支持自定义目标**：延迟监测任务目标新增支持 `local://`（自动双栈，优先 IPv4；纯 IPv6 宿主机建议显式使用 `local6://`）、`local4://`（仅 IPv4）与 `local6://`（仅 IPv6）指定自定义域名或公网单播 IP，覆盖 ICMP、TCP 与 HTTP 探测。
- **TCP 中转入口端到端穿透测速（`+rtt`）**：新增 `local+rtt://`、`local4+rtt://`、`local6+rtt://` 选择器（仅限 TCP 协议），建连后发送轻量探测请求并等待首字节响应或对端静默关闭，穿透转发入口本地握手以测量真实端到端 RTT，并自动拦截写阶段失败或读阶段零字节重置（RST）导致的死后端假活。
- **管理后台四模式探测选择器**：`/admin` 延迟监测弹窗升级为四模式与二级控制栏联动，支持在「本机自定义目标」下切换地址族（自动 / IPv4 / IPv6）与 `+rtt` 穿透模式，切换探测协议时自动恢复默认端口/路径并清理不兼容标记。

### Changed

- **自定义目标安全边界与并发调度加固**：强制 `local*://` 下 IPv6 字面量使用 `[...]` 方括号包裹，创建期即校验公网单播 IP、RFC 1123 域名与保留词，并拦截漏写 `//` 的 `local*+rtt` 异常选择器以防误透传探针；自定义域名 HTTP 探测自动补齐 `Host` 请求头；DNS 解析与探测拨号共享单次 3 秒总超时预算，且同任务绑定多节点时对自定义目标合并执行单次探测（仅占 1 个全局并发槽）。

## [v1.6.2] - 2026-11-25

### Added

- 同步上游变更：
  - 终端 WebSocket 新增文本帧控制协议与挂起会话恢复/终止接口，支持固定挂起窗口、Dead-connection 心跳检测与同标签页关闭保护。
  - 新增服务端可选周期流量账本及配置、校准与重置接口，默认透传节点上报总量并支持切换时保留流量基线。
  - 管理员日志查询支持按关键字（`q`）和消息类型（`msg_type`）过滤。
  - 统一全站管理员审计日志格式，并保留本 Fork 的延迟监测参数严格校验。
  - 修复月末自动续费日期跨月漂移问题。
  - WebSocket 连接独立管理在线状态，断连后更快停止本机正向探测。
  - 修复备份白名单 `plugin-data/` 路径拼写错误。
- 重新构建默认前端主题资源，同步上游 `komari-web` 最新界面。

### Changed

- GPU 温度协议字段由整数扩展为浮点数（`float64`），向后兼容旧探针整数上报并保留小数精度（启用新版 `komari-agent` 的 `--gpu` 采集前请先升级服务端）。
- 成功的非 `/api` 静态资源请求（2xx/304）不再记录访问日志，异常 4xx/5xx 请求仍保留记录。

### Fixed

- 补齐 SQL 预览词法解析方言边界校验（拦截异常可执行注释块）。
- 为终端会话关闭增加代数校验与有限写入超时保护，并禁止流量账本在关闭后继续写入。
- 补强审计日志敏感凭据（DSN / Webhook 密钥）脱敏覆盖。

## [1.6.1-r1] - 2026-11-09

### Added

- **服务端本机正向出站延迟探测**：延迟监测任务目标支持本机选择器 `local4` / `@ipv4` 与 `local6` / `@ipv6`（支持 ICMP/TCP/HTTP），由服务端直接探测节点自报的公网 IP；对自报 IP 强制执行公网单播校验以防止 SSRF，非法地址记为 `-1` 不发包。
- **探测方式选择器**：`/admin` 延迟监测弹窗新增「探测方式」下拉选项，支持节点反向 Ping、本机直连 IPv4、本机直连 IPv6 三选一。
- **权限回退与任务生命周期修复**：ICMP 探测需 `CAP_NET_RAW` 权限，权限不足时自动回退 Linux 非特权 datagram ICMP（仍失败时给出一次性授权提示）；删除监测任务时先取消在途探测并刷盘待写队列，再清除指标历史，避免孤儿数据复活。

[Unreleased]: https://github.com/dorokuma/komari/compare/v1.7.2...HEAD
[v1.7.2]: https://github.com/dorokuma/komari/compare/v1.7.1...v1.7.2
[v1.7.1]: https://github.com/dorokuma/komari/compare/v1.7.0...v1.7.1
[v1.7.0]: https://github.com/dorokuma/komari/compare/v1.6.2...v1.7.0
[v1.6.2]: https://github.com/dorokuma/komari/compare/1.6.1-r1...v1.6.2
[1.6.1-r1]: https://github.com/dorokuma/komari/compare/1.6.1...1.6.1-r1
