# pi-safety-gate

pi 扩展：在 `tool_call` 上拦截危险 bash 命令与受保护路径写入。

它不是沙箱。pi 官方文档的措辞是 `it does not ask for approval before every tool call`，真正的
边界靠容器、VM 或独立用户。这个扩展只做一件事：把不可逆的手滑变成一次确认，并把确认次数
压到可以常开。

---

## 分级

| 级别 | 判定 | 行为 |
|---|---|---|
| `critical` | 出 cwd、≥2 个目标、通配符、系统级目录、单目标 ≥20 项 | 列目标清单 + 两次确认（终端或 Kindle 任一通道） |
| `dangerous` | 语义明确的破坏：强推、`reset --hard`、提权、写裸设备、脚本落地再执行、管道进 shell、内联破坏性代码 | 一次确认；能改写成移入废纸篓则不打扰 |
| `notice` | 无法核验（引号不闭合）/仅提示（git branch -D 是 informational）；常驻进程是 long-running-command | 见上方模式表：standard+UI 只通知；strict 与无 UI 对 unparsed 阻断 |
| `protected-path` | `write`/`edit` 写受保护路径 | 直接阻断，无确认框 |
| `long-running-command` | 前台运行常驻进程（`npm run dev`、`vite`（排除 `vite build/preview`）、`python -m http.server`、`python3 [-u] … fixture.py`、`node [--watch] server.js`、`tail -f/--follow`、`tsc --watch`、`docker compose up` 未 `-d/--detach` 等，按 segment token 判定不误伤 `cat vite.config.ts`） | standard：有 UI 弹确认（提示优先 `bg_run`），无 UI 直接阻断；strict：一律阻断；`bg_run` 本身放行；已 `&` 后台化或 `timeout` 包裹的不拦 |
| `informational` | 只是提示（如 `git branch -D`） | standard 提示放行；strict 阻断；yolo 放行 |

另外，`bash` 调用里出现 `bg_run` 的参数（`isAgent` / `timeoutSeconds` / `name`）时直接阻断并提示改用 `bg_run`——
pi 会忽略这些多出来的字段在前台执行，曾把子 agent 挂死 1h18m。

---

## 拦截模式（对齐 Claude Code 的权限模式）

| 模式 | 行为 | 适用 |
|---|---|---|
| `standard`（默认） | 危险命令弹确认（终端或 Kindle；**无 UI 时无法确认的命中一律阻断**，但废纸篓改写/预授权/notice/git branch -D 等安全路径仍放行；`unparsed` 在无 UI 下 fail-closed 阻断）；`critical` 两次确认；cwd 内 `rm` 自动改写废纸篓后放行；凭据/受保护根/门禁自身文件写入硬阻断 | 日常交互 |
| `strict` | 全部命中规则一律阻断，不弹确认、不改写 | CI / 无人值守 / 敏感项目 |
| `yolo` | 跳过确认，但**规则层仍评估**：仍阻断 ① pi 凭据写入（`auth.json`/eink token/门禁自身状态文件）② `gate-policy.json` 的 `deny` / `denyPaths` 显式规则 ③ `critical` 级别操作（`rm -rf /`、通配/越界删除、磁盘破坏 `dd`/`mkfs`、系统目录 `chmod`、`sudo rm -rf /`、删 `~/.pi/agent` 等受保护根）；其余（含 `dangerous` 如 `git push --force`）放行并写 `gate.log`。yolo 不做废纸篓改写（rm 按原样执行） | 明确要放开时的自动化/临时作业 |

切换方式：
- 快捷键：`shift+tab` 循环 `standard → strict → yolo → standard`（需要把 Pi 内置的 `app.thinking.cycle` 挪开，见下）
- 斜杠命令：`/gate`（查看当前模式）、`/gate standard | strict | yolo`（写 `~/.pi/eink/gate-config.json` 并对当前进程生效）
- 环境变量：`PI_SAFETY_GATE_MODE=standard|strict|yolo`（`PI_SAFETY_GATE_MODE=yolo pi -p ...`）
- 优先级：**进程内 `/gate`/`shift+tab` 覆盖 > 环境变量 > `gate-config.json` > `standard`**（一旦用过 `/gate` 或快捷键，该进程后续不再读 env；新进程仍按 env/文件）
- 配置文件路径可用 `PI_SAFETY_GATE_CONFIG` 覆盖

模式会显示在输入框下方（仅模式名）：`🛡 safety-gate: standard`。

由于 Pi 把 `shift+tab` 默认绑给 `app.thinking.cycle` 且禁止扩展覆盖内置键，要在 `~/.pi/agent/keybindings.json` 把 thinking 循环挪到 `ctrl+q`（macOS 上 Option/Alt 组合常被终端当特殊字符，`ctrl+q` 无冲突、无需配置 Option-as-Meta）：

```json
{
  "$schema": "https://pi.dev/schemas/keybindings.schema.json",
  "app.thinking.cycle": "ctrl+q"
}
```

改完 `/reload`（或重启 Pi）生效；不挪开时 Pi 会警告 `Extension shortcut 'shift+tab' conflicts with built-in shortcut. Skipping.`。

注意：`/gate` 只影响本扩展能看到的工具调用；`yolo` 下除凭据写入与显式 deny 规则外全部放行（含受保护路径如 `.env`、`git push --force` 等），并写 `gate.log` 的 `yolo-allow` 记录。

`gate-policy.json` 里还能配「所有模式都生效」的硬规则（`deny` 与 `denyPaths` 在 yolo 下也阻断，优先级高于 `allow` 与模式；`denyPaths` 会对原始串、展开 `~` 的绝对路径、真实路径分别匹配）：

```json
{
  "deny": [{ "commandRe": "^git push (--force|-f)\\b" }],
  "denyPaths": ["\\.ssh/", "\\.env$"],
  "disableYolo": true
}
```

- `deny` 匹配 bash/bg_run/powershell 命令文本（`powershell` 仅接入 POSIX 规则引擎：可用 deny/凭据/路径规则，不识别 `Remove-Item` 等 PowerShell 原生语法），`denyPaths` 匹配 write/edit 路径（都支持字符串或 `{ "commandRe": "..." }` 写法）
- `disableYolo: true` 时 yolo 退化为 standard（对齐 Gemini CLI 的 `disableYoloMode`），widget 与 `/gate` 显示的是**生效模式**
- 文件路径可用 `PI_SAFETY_GATE_POLICY` 覆盖；另有 `PI_SAFETY_GATE_CONFIG`（模式文件）、`PI_SAFETY_GATE_LOG`（日志文件）

---

## 压低打扰的三种机制

都不降低默认强度。

### 删除改写成移入废纸篓

`rm -rf dist` 这类单条、目标全在 cwd 内、无通配符的删除会被改写成：

```sh
mkdir -p '~/.pi/eink/trash/<timestamp>' && mv -- dist '~/.pi/eink/trash/<timestamp>/'
```

删除因此可恢复，不再询问，只发一条通知。出 cwd、多命令、带通配符、路径含空格的删除不改写，
仍然确认。只要有一段 `rm` 不能安全改写，整条命令都不改写，否则未改写的那段会跟着改写后的
命令一起被静默放行。

### 离开前预授权

`~/.pi/eink/gate-policy.json`：

```json
{
  "allowUntil": "2026-11-02T09:00:00Z",
  "allow": [
    { "commandRe": "^npm (run )?(test|lint|build)\\b" },
    { "commandRe": "^git push origin main$" }
  ]
}
```

- 只对 `dangerous` 生效；`critical`、受保护路径、以及**所有 `rm` 类 finding（含混合废纸篓目标）** 永不自动放行
- **`allowUntil` 必填**：缺失/非法/过期都视为过期（allow 整体不生效）；`deny`/`denyPaths`/`disableYolo` 不受 `allowUntil` 影响
- `deny`/`denyPaths` 在 yolo 下也生效；`bg_run{isAgent:true}` 也先过 deny、凭据 hardBlock 与 yolo 的 critical 边界，再走 background-agent 的确认/放行
- `allowUntil` 过期后整个文件失效，忘了撤也不会永久敞开
- 每次放行写一行到 `~/.pi/eink/gate.log`，回来可逐条核对
- 文件缺失或 JSON 损坏等同于不存在，不静默放行

### 无人应答不再挂死

终端对话框默认等 90s（`EINK_GATE_TIMEOUT_MS` 可调），超时按拒绝处理并通知：这一条命令失败，
会话继续，而不是整个 TUI 卡在确认框上。Kindle 通道本身有 120s 超时。

---

## 受保护内容

目录名命中 `node_modules`、`.git`、`.ssh`、`.aws`、`.gnupg`；绝对前缀命中 `~/.pi/agent/**`
（本扩展自己的源码、`settings.json`、`auth.json`、其它扩展）与 `~/.pi/eink/**`（`token`、
`pin`、`allow_ips`）；文件形状命中 `.env`（模板后缀除外）、私钥与证书。

bash 写入受保护路径走确认流，`write`/`edit` 工具直接阻断。

凭据连确认都不给：`~/.pi/eink/{token,pin,masked_secrets}` 与 `~/.pi/agent/auth.json` 被 `rm`、
`truncate` 或重定向写入时直接阻断，不弹确认框。agent 没有任何正当理由去动它们，需要轮换请
人工操作。

### 零确认

| 路径 | 为什么安全 |
|---|---|
| `~/.pi/eink/trash/**` | 废纸篓本身就是已删内容的暂存区 |
| `~/.pi/eink/*.log`、`*.log.1` | 纯诊断信息 |
| `~/Library/Caches/**`、`~/.cache/**` | 用户级缓存，重建即得 |
| `**/node_modules/.cache/**`、`__pycache__`、`.pytest_cache`、`.mypy_cache`、`.ruff_cache`、`.turbo`、`.parcel-cache`、`.svelte-kit`、`.next/cache` | 构建与测试缓存 |
| `find <上述目录> -delete` | 同一类目标，换了写法 |

刻意不收 `dist`、`build`、`.next` 这类名字，项目里可能有同名源码目录。它们走移入废纸篓，
同样零确认但可恢复。`node_modules` 本身仍受保护，它与 `.git`、`.ssh` 同级敏感。

清理废纸篓本身不拦：`rm -rf ~/.pi/eink/trash`、`~/.pi/eink/trash/*`、某个批次目录都是零确认，
那是它的设计用途。但 `~/.pi/eink/trash/../token` 这类绕法会被 `normalize` 拆穿，仍按受保护路径
处理；混合目标（废纸篓 + 真实路径）仍按真实路径升级。

`npm cache clean`、`pnpm store prune`、`yarn cache clean`、`brew cleanup` 不触发任何规则。

`rm -rf ~/.pi/eink/*` 依然要确认，因为里面有 `token`；`~/.pi/eink/trash/../token` 这类绕法会被
`normalize` 拆穿。

两项自动维护：会话启动时清掉超过 14 天的废纸篓批次（`TRASH_MAX_AGE_MS`）；
`gate.log` 超过 1 MB 轮转成 `gate.log.1`，只保留一代。

---

## 安装

```sh
git clone https://github.com/snowspruce/pi-safety-gate
ln -sfn "$PWD/pi-safety-gate/extensions/safety-gate" ~/.pi/agent/extensions/safety-gate
```

也可以作为 pi package 安装：`pi install ~/pi-safety-gate`。两者不要并存，否则同一命令会问两次。

用符号链接而不是 package，是因为扩展在频繁迭代：松散或软链扩展会在 `/reload` 时重新读取；
新增的 package 不会被已运行会话的 `/reload` 纳入，`pi list` 也看不到软链。稳定后再换成
package。

pi-eink 的 Kindle 远程确认依赖本扩展的 `pending.json` 握手。不装它也能用 pi-eink，只是危险
命令只能在本机终端确认。

---

## 已知边界

1. 执行一个已经存在的脚本（`sh ./x.sh`），脚本内容不在命令文本里
2. 项目脚本内部做什么（`npm run xxx`、`make`）
3. 数据外传（`curl --data @file`）
4. 任何针对命令文本的混淆：分片拼接、多层编码
5. pi 以 `-p` 或 `--mode json` 运行时没有 UI：无法确认的命中一律阻断（`unparsed` 同样阻断）；但废纸篓改写、`policyHit` 预授权、`informational`、`notice` 仍按规则放行，`yolo` 不受影响
6. 人工在输入框直接敲的 `/bg` 斜杠命令（pi-background-tasks）不经过 `tool_call`，本扩展看不到；
   `!` user bash 可以（本扩展未实现）通过 pi 的 `user_bash` 事件拦截；工具侧的 `bg_run` / `bg_run_pi_attested` 已覆盖

---

## 配置

| 变量 | 默认 | 含义 |
|---|---|---|
| `EINK_GATE_TIMEOUT_MS` | `90000` | 终端/Kindle 确认等待时长，超时按拒绝 |
| `PI_SAFETY_GATE_MODE` | — | 强制模式（`standard` / `strict` / `yolo`），优先级高于配置文件 |
| `PI_SAFETY_GATE_CONFIG` | `~/.pi/eink/gate-config.json` | 模式配置文件路径 |
| `PI_SAFETY_GATE_POLICY` | `~/.pi/eink/gate-policy.json` | 预授权/deny 策略文件路径 |
| `PI_SAFETY_GATE_LOG` | `~/.pi/eink/gate.log` | 审计日志路径 |

---

测试、规则调优记录与本机加载方式见 [DEVELOPMENT.md](DEVELOPMENT.md)。
