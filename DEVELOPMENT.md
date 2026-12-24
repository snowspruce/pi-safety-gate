# DEVELOPMENT

维护者笔记。README 只写使用者需要知道的，这里是规则怎么调出来的、怎么验。

## 测试

```sh
npm test          # = rules.test.ts && gate.test.ts
```

规则引擎（`rules.ts`）刻意不 import `pi`，所以能在 agent 之外直接跑。`index.ts` 依赖运行时注入
的 `ExtensionContext`，只能靠真实 pi 会话或 harness 验证。

## 误报调优

用本机历史会话里 2132 条去重 bash 命令跑过规则，逐步压掉误报：

| 问题 | 处理 |
|---|---|
| `curl … \| python3 -c '…'` 被当成执行远程代码（67 条） | 只有管道进 shell、或进解释器但没有 `-c/-e`（即从 stdin 读脚本）才算 |
| `cd /tmp && rm -rf /tmp/x` 的目标被判成 cwd 外（20 条） | 逐段跟踪 `cd`，用它算后续段的 cwd |
| `CH=…; "$CH"` 报命令名是变量（40 条） | 同一条命令里能解析出字面量赋值就代入再判；带 `$` 或反引号的不算 |
| `> $TMP/…`（`TMP=$(mktemp -d)`）报写入是变量（29 条） | `mktemp` 变量的写入直接放过，路径必然在临时目录 |
| `cat > x.py <<'EOF' … EOF; python3 x.py` 全被拦（21 条） | heredoc 写的脚本内容就在命令文本里：递归分析正文，只有正文真有问题才拦 |
| `/tmp` 下的删除被判 critical（16 条） | `/tmp`、`$TMPDIR`、`/private/tmp` 视为一次性内容，不再升级 |
| `sed -i 's\|a\|b\|' <受保护路径>` 被当成写一个叫 `s\|a\|b\|` 的路径 | 原地编辑类命令跳过第一个位置参数，它是脚本不是路径 |
| `git push --force --dry-run` 与真强制推送一样对待 | `--dry-run`、`-n` 明确不写远端，不再拦 |

后续又压掉三类解析噪音：

| 问题 | 处理 |
|---|---|
| heredoc 正文被当成命令逐行解析（写 `.py`/`.sh` 时成片误报） | 先把正文挖掉；`<<` 的结束标记必须行首精确匹配，`<<-` 才允许前导 tab |
| `sed -i '' 's/x/y/' f`（macOS 空备份后缀）把脚本当路径 | 先剔除空串再取第 2 个位置参数 |
| `D="$HOME/…"; cp "$D/a" "$D/b"` 报写入是变量 | 同一条命令内解析字面量赋值（`$HOME` 也展开），支持 `$VAR/后缀` 前缀展开 |

再压掉三类 `rm` 噪音：

| 问题 | 处理 |
|---|---|
| `rm -rf /tmp/x 2>/dev/null` 把 `2>/dev/null` 当成第二个目标（含 `>` 不是安全字符、还凑出「2 个独立目标」）→ critical 两次确认 | 重定向 token 从 rm 参数里剔除（`splitRedirections`）；改写后的 mv 命令把重定向保留在末尾 |
| `D=/tmp/x; rm -rf $D/npm` 的 `$D` 不解析 → 「含通配符」critical | 同命令字面量赋值代入 rm 目标（`resolveLiteral`），`planTrashRewrite` 同样代入后改写 |
| `TMPH=$(mktemp -d); …; rm -rf $TMPH` 被当通配符升级 critical | mktemp 变量视为一次性目录（和写路径的 `tempVars` 规则一致），直接放行 |

结果（同上语料 2132 条）：静默放行 93.4%，改写为移走 28 条，仍然询问 4.9%。剔掉门禁测试
命令后，真实工作命令 1664 条里只有 54 条（3.2%）会询问。

latest 复跑（全量会话 15644 条去重 bash 命令，含改写免询问）：仍会询问 278 条（1.8%）；
剩下的大头是 `~/.pi/eink` / 扩展文件的写入、`git reset --hard`、`python3 -c` 里带破坏性 API、
以及无法核验的变量命令。

剩下会问的基本都是真该问的：`sudo`、`git reset --hard`、写 `~/.pi/eink/*` 这类本机状态、
出 cwd 的删除，以及少数无法核验的变量命令。

## 本机加载方式

开发期用符号链接，不用 pi package：

```sh
ln -sfn ~/Documents/Program/pi-safety-gate/extensions/safety-gate \
        ~/.pi/agent/extensions/safety-gate
```

原因：松散或软链扩展会在 `/reload` 时重新读取，改完 `rules.ts` 直接 reload 就生效；新增的
package 不会被已在运行的会话的 `/reload` 纳入（实测同一个 session 连续两次 reload 后仍无
门禁，而新进程正常）。代价是 `pi list` 里看不到它，那条命令只列 packages。

等稳定了再换成 package：`pi install ~/Documents/Program/pi-safety-gate` 并删掉软链。两者不要
并存，否则同一命令会问两次。


## 拦截模式（2026-12-24）

- 新增 `GateMode`：`standard`（默认）/ `strict`（全阻断不确认）/ `yolo`（全放行留痕）。
- 切换：`/gate [standard|strict|yolo]` 写 `~/.pi/eink/gate-config.json`；环境变量 `PI_SAFETY_GATE_MODE` 优先。
- `standard` 下调整：无 UI 时 cwd 内 `rm` 仍改写废纸篓放行、预授权策略 `policyHit` 也生效（此前被 no-UI 一刀切挡掉）；`long-running-command` 有 UI 时改为弹确认（提示优先 `bg_run`），无 UI 仍阻断。
- 测试：`extensions/safety-gate/gate.test.ts` 增加三种模式与无 UI 改写放行断言。
- 2026-12-24 补充：模式显示在输入框下方（仅模式名，`setWidget("safety-gate-mode", …, { placement: "belowEditor" })`，session_start / /gate / 快捷键时刷新）；`shift+tab` 循环切换（需在 `~/.pi/agent/keybindings.json` 把 `app.thinking.cycle` 挪到 `ctrl+q`，否则 Pi 跳过扩展快捷键）；`/gate` 命令与快捷键都写 `gate-config.json`；配置文件路径可被 `PI_SAFETY_GATE_CONFIG` 覆盖（测试用）。

## yolo 语义收敛（2026-12-24 晚）

- 对齐成熟 harness：Claude Code 的 `bypassPermissions` 仍会走 ask/deny 规则、`--dangerously-skip-permissions` 需显式确认；Codex CLI 把「审批策略」与「沙箱」分成两轴（`--yolo` = 两者都去掉并不推荐）；Gemini CLI 的 YOLO 仍遵守设置里的 hard deny 规则，并支持 `disableYoloMode`。
- 本扩展：`yolo` 不再无条件放行——pi 凭据写入（`isCredentialTarget`）与 `gate-policy.json` 的 `deny`/`denyPaths` 在 yolo 下仍阻断；`disableYolo: true` 会让 yolo 退化为 standard；其余全部放行并写 `yolo-allow` 日志。
- 策略文件路径可用 `PI_SAFETY_GATE_POLICY` 覆盖（测试用临时文件）。
- 测试：`gate.test.ts` 增加 yolo 仍拦凭据写入 / deny / denyPaths、disableYolo 退化等断言。

## 对齐 Claude Code 规则语义（2026-12-24 深夜）

- `allow` 规则（`gate-policy.json`）新增排除：`finding.rm` 一律不由 allow 核准（危险 rm 不被 allow 放行；cwd 内安全 rm 仍由废纸篓改写接管）。
- `yolo` 下规则层仍评估：`critical` 级别命令中止（`rm -rf /`、通配/越界删除、磁盘破坏等），`dangerous` 级别（如 `git push --force`）放行并留痕；凭据写入与 `deny`/`denyPaths` 照旧硬阻断。
- 测试：`gate.test.ts` 增加 yolo 阻断 critical、allow 不放行 rm（改写与越界 rm 两例）。

## 2026-12-25 安全复审修复

- P0：mktemp 变量带 `..` 逃逸（analyzeRm/写目标都按逃逸 critical 处理）；analyzeCommand 改为全段聚合取最高严重度（hardBlock > critical > dangerous > notice），不再首个 finding 早返；`git branch -D` 改用 `informational` kind；路径判定加 realpath（凭据/受保护路径/设备/denyPaths）；cp/mv/install/rsync/ln 检查全部位置参数，sed/perl 识别 `--in-place`/`-pi` 并跳过 `-e` 载荷。
- P1：`$HOME`/未知变量写目标 → critical（yolo 也拦）；`sudo/doas/su/pkexec` 递归分析内层命令；`chmod/chown` 命中系统/home 目录 → critical；dd 设备 / mkfs / diskutil / 设备写入 → critical；删除 `~/.pi/agent`、`~/.pi/eink` 等受保护根 → hardBlock；门禁自身状态文件（allow_ips/gate-config/gate-policy/bridges/pending/answer）加入凭据集；`source`/`.`/`<<<`/进程替换/heredoc 写脚本再执行（含 Python 内联破坏代码）纳入；`curl | env sh` 剥 wrapper；废纸篓改写拒绝 cd 出原始 cwd 且不自动改写 critical；常驻命令改为按 segment token 判定（修 `cat vite.config.ts` 误报，补 `python3 -u …`、`tail --follow` 等漏报）。
- 行为：unparsed 在 strict / 无 UI 下阻断；`allow` 规则排除 `rmTouched`（混合废纸篓目标）；`allowUntil` 必填；`disableYolo` 对 widget/命令生效；`writeMode` 用进程内覆盖，不再改 `process.env`；配置损坏退回 strict 并记日志；`bg_run isAgent:true` 与 `bg_run_pi_attested` 同档；桥接通道也有 90s 超时且无 UI 不再永不 settle；`powershell` 纳入规则；`logGate` 转义换行并支持 `PI_SAFETY_GATE_LOG`。
- 测试：rules 258 → 258（更新分级断言）+ gate 63 → 71（测试隔离 + 一轮修复回归用例）。

## 2026-12-25 复审二轮修复

- `analyzeCommand`：早返回（进程替换/管道进 shell/写脚本再执行）改为进入聚合 `consider`，不再绕过 hardBlock/critical；聚合时合并 `rmTouched`（打平也不丢）；`long-running-command` 参与 rank（避免被 informational 盖住）；常驻命令的 `&`/`| head` 豁免改用 splitCommands 的 separators；`deno eval` 接 extractPayload；`diskutil` 移出 destroyers（只读 list 不再 critical，erase* 才 critical）；chmod 仅对显式系统根/home 判 critical；sed/perl `-i` 脚本粘连与 `-e` 值处理；rsync 取值 flag 跳过；`bash < file` 移出 written 分支；wrapper 支持 nice -n/timeout 时长；`$TMPDIR` 展开；`$HOME` 词边界；进程替换支持 /bin/bash 与无空格；常驻命令修 npm --prefix/tail -F/jest -w。
- `index.ts`：`bg_run{isAgent:true}` 先 deny → hardBlock → yolo critical 再 background-agent（label 带 command）；`denyPaths` 对相对/cwd/realpath 全候选匹配；`policyHit` 用已加载 policy 并排除 long-running；`EINK_GATE_TIMEOUT_MS` 校验；Kindle 提示秒数用 min(REMOTE, TERMINAL)；protected-path 写入阻断与 background no-UI 阻断记 gate.log；头部注释与新矩阵同步。
- 测试：rules 278、gate 75（新增 20 项回归断言与 bg_run/denyPaths/损坏配置用例）。
