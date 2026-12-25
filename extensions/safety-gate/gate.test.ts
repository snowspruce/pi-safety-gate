/**
 * safety-gate 工具入口测试（pi.on("tool_call") 的分派）：
 * bg_run 自己 spawn shell、不走 bash 工具，必须和 bash 走同一套规则；
 * 启动子 Pi 的 bg_run_pi_attested 无 UI 一律阻断。
 */
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// 测试必须与用户真实配置隔离：否则用户用过 /gate 或 shift+tab 后 npm test 就会红
const TEST_DIR = mkdtempSync(join(tmpdir(), "gate-test-"));
process.env.PI_SAFETY_GATE_CONFIG = join(TEST_DIR, "gate-config.json");
process.env.PI_SAFETY_GATE_POLICY = join(TEST_DIR, "gate-policy.json");
process.env.PI_SAFETY_GATE_LOG = join(TEST_DIR, "gate.log");
delete process.env.PI_SAFETY_GATE_MODE;

const gateMod = await import("./index.ts");
const realpathSyncSafe = (p: string) => { try { return realpathSync(p); } catch { return p; } };
const gate = gateMod.default;
const currentMode = gateMod.currentMode;
const resetModeOverride = gateMod.resetModeOverrideForTests;
const setTerminalTimeoutForTests = gateMod.setTerminalTimeoutForTests;
const readFileSyncSafe = (p: string) => { try { return readFileSync(p, "utf8"); } catch { return ""; } };

const handlers: Record<string, (event: any, ctx: any) => Promise<any>> = {};
gate({ on: (event: string, handler: any) => { handlers[event] = handler; } } as any);

const CWD = "/Users/dev/project";
const ctx = { hasUI: false, cwd: CWD, ui: { notify() {}, confirm: async () => false } };
const callWith = (c: any, toolName: string, input: any) => handlers.tool_call({ toolName, input }, c);
const call = (toolName: string, input: any) => callWith(ctx, toolName, input);

let passed = 0;
const failures: string[] = [];
function expect(cond: boolean, label: string, detail: string) {
	if (cond) passed++;
	else failures.push(`${label} :: ${detail}`);
}

// bg_run：危险命令与 bash 一样被拦
const r1 = await call("bg_run", { name: "clean", command: "rm -rf /", isAgent: false });
expect(r1?.block === true, "bg_run 危险命令应拦截", JSON.stringify(r1));
// bg_run：普通命令放行
const r2 = await call("bg_run", { name: "tests", command: "npm test", isAgent: false });
expect(r2 === undefined, "bg_run 普通命令应放行", JSON.stringify(r2));
// bg_run：受保护路径写入（bash 规则同样覆盖）
const r3 = await call("bg_run", { name: "leak", command: "echo x > ~/.pi/agent/auth.json", isAgent: false });
expect(r3?.block === true, "bg_run 写凭据应拦截", JSON.stringify(r3));
// bash 仍然照旧
const r4 = await call("bash", { command: "rm -rf /" });
expect(r4?.block === true, "bash 危险命令应拦截", JSON.stringify(r4));
// 启动子 Pi 代理：无 UI 阻断，即使 prompt 看起来无害
const r5 = await call("bg_run_pi_attested", { name: "att", provider: "x", model: "y", prompt: "print hello", reportPath: "r.md" });
expect(r5?.block === true, "bg_run_pi_attested 无 UI 应阻断", JSON.stringify(r5));
// 未知工具不拦
const r6 = await call("bg_status", { taskId: "x" });
expect(r6 === undefined, "无关工具应放行", JSON.stringify(r6));

// --- UI 路径：废纸篓改写不能被复合命令绕过 ---
{
	let confirms = 0;
	const uiCtx = () => ({
		hasUI: true, cwd: CWD,
		ui: { notify() {}, confirm: async () => { confirms++; return false; } },
	});
	// 纯 rm -rf（cwd 内）改写为移入废纸篓，不弹确认、直接放行
	confirms = 0;
	const okInput = { command: "rm -rf dist" };
	const okRes = await callWith(uiCtx(), "bash", okInput);
	expect(okRes === undefined, "纯 rm 应改写后放行", JSON.stringify(okRes));
	expect(okInput.command.includes("mv --") && !okInput.command.startsWith("rm "),
		"纯 rm 命令应被改写为 mv", okInput.command);
	expect(confirms === 0, "纯 rm 改写不应弹确认", String(confirms));
	// rm 段在前 + 后段是危险命令：不能自动改写放行，必须走确认（这里 confirm=false → 拦）
	for (const cmd of ["rm -rf dist && git push --force",
		"rm -rf build && git reset --hard",
		"rm -rf tmp && chmod -R 777 /usr"]) {
		confirms = 0;
		const input = { command: cmd };
		const res = await callWith(uiCtx(), "bash", input);
		expect(res?.block === true, "复合危险命令应被拦截: " + cmd, JSON.stringify(res));
		expect(confirms > 0, "复合危险命令应弹确认: " + cmd, String(confirms));
		expect(input.command === cmd, "复合危险命令不应被改写: " + cmd, input.command);
	}
	// rm 段在前 + 后段普通命令：仍然自动改写并放行
	confirms = 0;
	const safeInput = { command: "rm -rf dist && npm run build" };
	const safeRes = await callWith(uiCtx(), "bash", safeInput);
	expect(safeRes === undefined, "安全复合命令应改写放行", JSON.stringify(safeRes));
	expect(safeInput.command.includes("mv --") && safeInput.command.includes("npm run build"),
		"安全复合命令应保留后段并改写 rm", safeInput.command);
	expect(confirms === 0, "安全复合命令不应弹确认", String(confirms));
}

// 前台常驻命令：bash 直接阻断并指向 bg_run；bg_run 本身放行
const r7 = await call("bash", { command: "python3 scripts/native_fixture.py --state-file /tmp/x.json" });
expect(r7?.block === true && /bg_run/.test(String(r7?.reason)), "bash 前台常驻命令应阻断并提示用 bg_run", JSON.stringify(r7));
const r8 = await call("bg_run", { name: "fixture", command: "python3 scripts/native_fixture.py --state-file /tmp/x.json", isAgent: false });
expect(r8 === undefined, "bg_run 常驻命令应放行", JSON.stringify(r8));
// 把 bg_run 的参数误传给 bash：直接阻断并指向 bg_run（2026-12-24 挂死 1h18m 的根因）
const r9 = await call("bash", { command: "npm run build", isAgent: false, name: "x", timeoutSeconds: 60 });
expect(r9?.block === true && /bg_run/.test(String(r9?.reason)), "bash 带 bg_run 参数应阻断并提示", JSON.stringify(r9));

// --- 模式：standard / strict / yolo ---
{
	const prevEnv = process.env.PI_SAFETY_GATE_MODE;
	resetModeOverride();
	const setMode = (m: string) => { resetModeOverride(); process.env.PI_SAFETY_GATE_MODE = m; };

	// strict：UI 下也直接阻断、不弹确认；rm 也不改写
	setMode("strict");
	let confirms = 0;
	const approveUi = () => ({ hasUI: true, cwd: CWD, ui: { notify() {}, confirm: async () => { confirms++; return true; } } });
	const s1 = await callWith(approveUi(), "bash", { command: "git push --force" });
	expect(s1?.block === true && /strict/.test(String(s1?.reason)), "strict 应直接阻断", JSON.stringify(s1));
	expect(confirms === 0, "strict 不应弹确认", String(confirms));
	const s2 = await callWith(approveUi(), "bash", { command: "rm -rf dist" });
	expect(s2?.block === true, "strict 下 rm 也不改写放行", JSON.stringify(s2));

	// yolo：全部放行，只留痕
	setMode("yolo");
	const yCrit = await callWith(approveUi(), "bash", { command: "rm -rf /" });
	expect(yCrit?.block === true && /critical/i.test(String(yCrit?.reason)), "yolo 仍应阻断 critical（rm -rf /）", JSON.stringify(yCrit));
	expect((await callWith(approveUi(), "bash", { command: "git push --force origin main" })) === undefined, "yolo 应放行 dangerous 级别命令（git push --force）", "");
	expect((await callWith(approveUi(), "bash", { command: "python3 scripts/native_fixture.py" })) === undefined, "yolo 应放行常驻命令", "");
	expect((await callWith(approveUi(), "write", { path: ".env" })) === undefined, "yolo 应放行普通受保护路径写入(.env)", "");
	const yCred = await callWith(approveUi(), "write", { path: "~/.pi/agent/auth.json" });
	expect(yCred?.block === true && /credential/i.test(String(yCred?.reason)), "yolo 下凭据文件写入仍应硬阻断", JSON.stringify(yCred));
	const yCredBash = await callWith(approveUi(), "bash", { command: "echo x > ~/.pi/agent/auth.json" });
	expect(yCredBash?.block === true && /credential/i.test(String(yCredBash?.reason)), "yolo 下 bash 写凭据仍应硬阻断", JSON.stringify(yCredBash));

	// standard + UI：常驻命令改为可确认（以前硬阻断），确认后放行
	setMode("standard");
	confirms = 0;
	const st1 = await callWith(approveUi(), "bash", { command: "python3 scripts/native_fixture.py" });
	expect(st1 === undefined, "standard+UI 常驻命令确认后应放行", JSON.stringify(st1));
	expect(confirms > 0, "standard+UI 常驻命令应弹确认", String(confirms));

	// standard 无 UI：常驻命令仍阻断并提示 bg_run
	const st2 = await callWith({ hasUI: false, cwd: CWD, ui: { notify() {} } }, "bash", { command: "python3 scripts/native_fixture.py" });
	expect(st2?.block === true && /bg_run/.test(String(st2?.reason)), "standard 无 UI 常驻命令应阻断并提示 bg_run", JSON.stringify(st2));

	// standard 无 UI：cwd 内 rm 改写废纸篓放行（以前被 no-UI 一刀切阻断）
	const st3Input = { command: "rm -rf dist" };
	const st3 = await callWith({ hasUI: false, cwd: CWD, ui: { notify() {} } }, "bash", st3Input);
	expect(st3 === undefined && st3Input.command.includes("mv --"), "standard 无 UI rm 应改写废纸篓放行", JSON.stringify(st3) + " / " + st3Input.command);

	if (prevEnv === undefined) delete process.env.PI_SAFETY_GATE_MODE; else process.env.PI_SAFETY_GATE_MODE = prevEnv;
}

// --- shift+tab 循环切换 + 输入框下方 widget ---
{
	const prevEnv = process.env.PI_SAFETY_GATE_MODE;
	const prevCfg = process.env.PI_SAFETY_GATE_CONFIG;
	const cfgDir = mkdtempSync(join(tmpdir(), "gate-mode-"));
	process.env.PI_SAFETY_GATE_CONFIG = join(cfgDir, "gate-config.json");
	delete process.env.PI_SAFETY_GATE_MODE;

	const events: Record<string, any> = {};
	const commands: Record<string, any> = {};
	gate({
		on: (event: string, handler: any) => { events[event] = handler; },
		registerShortcut: (key: string, opts: any) => { events[`shortcut:${key}`] = opts; },
		registerCommand: (name: string, opts: any) => { commands[name] = opts; },
	} as any);

	let widgetKey: string | undefined;
	let widgetLines: any;
	let widgetOpts: any;
	const notified: string[] = [];
	const ui = {
		hasUI: true, cwd: CWD,
		ui: {
			theme: { fg: (_c: string, text: string) => text },
			setWidget: (key: string, content: any, opts: any) => { widgetKey = key; widgetLines = content; widgetOpts = opts; },
			notify: (m: string) => { notified.push(m); },
			confirm: async () => false,
		},
	};

	await events.session_start({}, ui);
	expect(widgetKey === "safety-gate-mode" && widgetOpts?.placement === "belowEditor", "session_start 应在输入框下方显示 widget", JSON.stringify({ widgetKey, widgetOpts }));
	expect(String(widgetLines?.[0] ?? "").includes("standard"), "widget 应显示 standard", JSON.stringify(widgetLines));

	const shortcut = events["shortcut:shift+tab"];
	expect(typeof shortcut?.handler === "function", "应注册 shift+tab 快捷键", typeof shortcut?.handler);
	await shortcut.handler(ui);
	expect(currentMode() === "strict", "shift+tab: standard → strict", currentMode());
	await shortcut.handler(ui);
	expect(currentMode() === "yolo", "shift+tab: strict → yolo", currentMode());
	expect(String(widgetLines?.[0] ?? "").includes("yolo"), "widget 应更新为 yolo", JSON.stringify(widgetLines));
	await shortcut.handler(ui);
	expect(currentMode() === "standard", "shift+tab: yolo → standard", currentMode());

	await commands.gate.handler("yolo", ui);
	expect(currentMode() === "yolo", "/gate yolo 应生效", currentMode());
	await commands.gate.handler("bogus", ui);
	expect(currentMode() === "yolo", "非法参数不应改变模式", currentMode());

	resetModeOverride();
	if (prevEnv === undefined) delete process.env.PI_SAFETY_GATE_MODE; else process.env.PI_SAFETY_GATE_MODE = prevEnv;
	if (prevCfg === undefined) delete process.env.PI_SAFETY_GATE_CONFIG; else process.env.PI_SAFETY_GATE_CONFIG = prevCfg;
	rmSync(cfgDir, { recursive: true, force: true });
}

// --- deny 规则与 disableYolo：yolo 也不是谁都放 ---
{
	const prevEnv = process.env.PI_SAFETY_GATE_MODE;
	const prevCfg = process.env.PI_SAFETY_GATE_CONFIG;
	const prevPolicy = process.env.PI_SAFETY_GATE_POLICY;
	const dir = mkdtempSync(join(tmpdir(), "gate-policy-"));
	process.env.PI_SAFETY_GATE_CONFIG = join(dir, "gate-config.json");
	process.env.PI_SAFETY_GATE_POLICY = join(dir, "gate-policy.json");
	writeFileSync(process.env.PI_SAFETY_GATE_POLICY, JSON.stringify({
		deny: [{ commandRe: "^git push (--force|-f)\\b" }],
		denyPaths: ["\\.ssh/"],
	}));
	process.env.PI_SAFETY_GATE_MODE = "yolo";
	const d1 = await call("bash", { command: "git push --force origin main" });
	expect(d1?.block === true && /deny rule/.test(String(d1?.reason)), "yolo 下 deny 规则仍应阻断", JSON.stringify(d1));
	const d2 = await call("write", { path: "~/.ssh/id_rsa" });
	expect(d2?.block === true && /deny rule/.test(String(d2?.reason)), "yolo 下 denyPaths 仍应阻断", JSON.stringify(d2));
	expect((await call("bash", { command: "git push origin main" })) === undefined, "yolo 下非 deny 的普通命令应放行", "");

	// disableYolo：策略禁用 yolo 时按 standard 处理
	writeFileSync(process.env.PI_SAFETY_GATE_POLICY, JSON.stringify({ disableYolo: true }));
	process.env.PI_SAFETY_GATE_MODE = "yolo";
	const dis = await call("bash", { command: "python3 scripts/native_fixture.py" });
	expect(dis?.block === true, "disableYolo 时 yolo 应退化为 standard（常驻命令无 UI 阻断）", JSON.stringify(dis));

	resetModeOverride();
	if (prevEnv === undefined) delete process.env.PI_SAFETY_GATE_MODE; else process.env.PI_SAFETY_GATE_MODE = prevEnv;
	if (prevCfg === undefined) delete process.env.PI_SAFETY_GATE_CONFIG; else process.env.PI_SAFETY_GATE_CONFIG = prevCfg;
	if (prevPolicy === undefined) delete process.env.PI_SAFETY_GATE_POLICY; else process.env.PI_SAFETY_GATE_POLICY = prevPolicy;
	rmSync(dir, { recursive: true, force: true });
}

// --- allow 规则不放行 rm（危险 rm 不被 allow 核准；安全 rm 仍走废纸篓改写） ---
{
	const prevPolicy = process.env.PI_SAFETY_GATE_POLICY;
	const prevMode = process.env.PI_SAFETY_GATE_MODE;
	const dir = mkdtempSync(join(tmpdir(), "gate-allow-"));
	process.env.PI_SAFETY_GATE_POLICY = join(dir, "gate-policy.json");
	process.env.PI_SAFETY_GATE_MODE = "standard";
	writeFileSync(process.env.PI_SAFETY_GATE_POLICY, JSON.stringify({ allow: [{ commandRe: "^rm\\b" }] }));
	let confirms = 0;
	const ui = { hasUI: true, cwd: CWD, ui: { notify() {}, confirm: async () => { confirms++; return false; } } };
	const input = { command: "rm -rf dist" };
	const res = await callWith(ui, "bash", input);
	expect(res === undefined, "allow 命中 rm 不应直接放行（应由废纸篓改写接管）", JSON.stringify(res));
	expect(input.command.includes("mv --"), "rm 仍应被改写为废纸篓", input.command);
	// 不可改写的 rm（越界/通配）即使 allow 命中也不能放行
	const wild = { command: "rm -rf ../other-project" };
	const wildRes = await callWith(ui, "bash", wild);
	expect(wildRes?.block === true, "allow 命中也不能放行危险的越界 rm", JSON.stringify(wildRes));

	if (prevPolicy === undefined) delete process.env.PI_SAFETY_GATE_POLICY; else process.env.PI_SAFETY_GATE_POLICY = prevPolicy;
	if (prevMode === undefined) delete process.env.PI_SAFETY_GATE_MODE; else process.env.PI_SAFETY_GATE_MODE = prevMode;
	rmSync(dir, { recursive: true, force: true });
}

// --- 修复回归：P0/P1 绕过与模式边界 ---
{
	const prevEnv = process.env.PI_SAFETY_GATE_MODE;
	const prevCfg = process.env.PI_SAFETY_GATE_CONFIG;
	const prevPolicy = process.env.PI_SAFETY_GATE_POLICY;
	resetModeOverride();
	const dir = mkdtempSync(join(tmpdir(), "gate-regress-"));
	process.env.PI_SAFETY_GATE_CONFIG = join(dir, "gate-config.json");
	process.env.PI_SAFETY_GATE_POLICY = join(dir, "gate-policy.json");
	process.env.PI_SAFETY_GATE_MODE = "standard";

	// unparsed 在 strict / 无 UI 下必须阻断（以前提示放行）
	const unp = await call("bash", { command: 'echo "unclosed' });
	expect(unp?.block === true, "standard 无 UI 下 unparsed 应阻断（fail-closed）", JSON.stringify(unp));
	process.env.PI_SAFETY_GATE_MODE = "strict";
	const strictUnp = await callWith({ hasUI: true, cwd: CWD, ui: { notify() {}, confirm: async () => true } }, "bash", { command: 'echo "unclosed' });
	expect(strictUnp?.block === true && /strict/.test(String(strictUnp?.reason)), "strict 下 unparsed 应阻断", JSON.stringify(strictUnp));

	// informational（git branch -D）在 standard 放行、strict 阻断
	process.env.PI_SAFETY_GATE_MODE = "standard";
	let confirms = 0;
	const ui = () => ({ hasUI: true, cwd: CWD, ui: { notify() {}, confirm: async () => { confirms++; return false; } } });
	const branchDel = await callWith(ui(), "bash", { command: "git branch -D tmp" });
	expect(branchDel === undefined && confirms === 0, "standard 下 git branch -D 只提示不拦", JSON.stringify(branchDel));
	process.env.PI_SAFETY_GATE_MODE = "strict";
	const strictBranch = await callWith(ui(), "bash", { command: "git branch -D tmp" });
	expect(strictBranch?.block === true, "strict 下 git branch -D 应阻断", JSON.stringify(strictBranch));

	// yolo 下仍阻断：sudo rm -rf /、chmod -R 777 /、删受保护根、写 allow_ips
	process.env.PI_SAFETY_GATE_MODE = "yolo";
	for (const cmd of ["sudo rm -rf /", "chmod -R 777 /", "rm -rf ~/.pi/agent", "rm -rf ~/.pi/eink"]) {
		const res = await callWith(ui(), "bash", { command: cmd });
		expect(res?.block === true, `yolo 下应阻断: ${cmd}`, JSON.stringify(res));
	}
	const yAllowIps = await callWith(ui(), "write", { path: "~/.pi/eink/allow_ips" });
	expect(yAllowIps?.block === true && /credential/i.test(String(yAllowIps?.reason)), "yolo 下写 allow_ips 应硬阻断", JSON.stringify(yAllowIps));
	const yMktemp = await callWith(ui(), "bash", { command: "TMPH=$(mktemp -d); rm -rf $TMPH/../../../../.." });
	expect(yMktemp?.block === true, "yolo 下 mktemp + .. 逃逸应阻断（critical）", JSON.stringify(yMktemp));
	const yBranchRm = await callWith(ui(), "bash", { command: "git branch -D tmp && rm -rf /" });
	expect(yBranchRm?.block === true, "yolo 下 git branch -D && rm -rf / 应阻断", JSON.stringify(yBranchRm));

	// allow 规则：混合废纸篓 rm 不得放行；缺 allowUntil 的 allow 不生效
	writeFileSync(process.env.PI_SAFETY_GATE_POLICY, JSON.stringify({
		allowUntil: "2099-01-01T00:00:00Z",
		allow: [{ commandRe: "^rm\\b" }],
	}));
	process.env.PI_SAFETY_GATE_MODE = "standard";
	const mixedRm = await callWith(ui(), "bash", { command: "rm -rf ~/.pi/eink/trash/a dist" });
	expect(mixedRm?.block === true, "allow 命中也不能放行混合废纸篓的 rm", JSON.stringify(mixedRm));

	writeFileSync(process.env.PI_SAFETY_GATE_POLICY, JSON.stringify({
		allow: [{ commandRe: "^git push --force" }],
	}));
	process.env.PI_SAFETY_GATE_MODE = "standard";
	confirms = 0;
	const pushNoUntil = await callWith(ui(), "bash", { command: "git push --force origin main" });
	expect(confirms > 0 && pushNoUntil?.block === true, "缺 allowUntil 的 allow 规则不生效", JSON.stringify(pushNoUntil));

	writeFileSync(process.env.PI_SAFETY_GATE_POLICY, JSON.stringify({
		allowUntil: "2099-01-01T00:00:00Z",
		allow: [{ commandRe: "^git push --force" }],
	}));
	confirms = 0;
	const pushAllowed = await callWith(ui(), "bash", { command: "git push --force origin main" });
	expect(pushAllowed === undefined && confirms === 0, "带有效 allowUntil 的 allow 规则应放行", JSON.stringify(pushAllowed));

	// 常驻命令误报/漏报
	writeFileSync(process.env.PI_SAFETY_GATE_POLICY, JSON.stringify({}));
	process.env.PI_SAFETY_GATE_MODE = "standard";
	const viteCfg = await call("bash", { command: "cat vite.config.ts" });
	expect(viteCfg === undefined, "cat vite.config.ts 不应误报常驻命令", JSON.stringify(viteCfg));
	const viteBuild = await call("bash", { command: "npx vite build" });
	expect(viteBuild === undefined, "npx vite build 不应误报常驻命令", JSON.stringify(viteBuild));
	const pyFixture = await call("bash", { command: "python3 -u scripts/native_fixture.py" });
	expect(pyFixture?.block === true && /bg_run/.test(String(pyFixture?.reason)), "python3 -u fixture.py 应识别为常驻命令", JSON.stringify(pyFixture));

	// bg_run isAgent:true 与 bg_run_pi_attested 同级处理
	process.env.PI_SAFETY_GATE_MODE = "standard";
	const bgAgent = await call("bg_run", { name: "agent", command: "pi -p 'do x'", isAgent: true });
	expect(bgAgent?.block === true, "bg_run isAgent:true 无 UI 应阻断", JSON.stringify(bgAgent));

	resetModeOverride();
	if (prevEnv === undefined) delete process.env.PI_SAFETY_GATE_MODE; else process.env.PI_SAFETY_GATE_MODE = prevEnv;
	if (prevCfg === undefined) delete process.env.PI_SAFETY_GATE_CONFIG; else process.env.PI_SAFETY_GATE_CONFIG = prevCfg;
	if (prevPolicy === undefined) delete process.env.PI_SAFETY_GATE_POLICY; else process.env.PI_SAFETY_GATE_POLICY = prevPolicy;
	rmSync(dir, { recursive: true, force: true });
}


// --- 复审 P1：bg_run isAgent 的 deny/critical 优先，denyPaths realpath，配置损坏 → strict ---
{
	const prevEnv = process.env.PI_SAFETY_GATE_MODE;
	const prevCfg = process.env.PI_SAFETY_GATE_CONFIG;
	const prevPolicy = process.env.PI_SAFETY_GATE_POLICY;
	const dir = mkdtempSync(join(tmpdir(), "gate-regress2-"));
	process.env.PI_SAFETY_GATE_CONFIG = join(dir, "gate-config.json");
	process.env.PI_SAFETY_GATE_POLICY = join(dir, "gate-policy.json");
	process.env.PI_SAFETY_GATE_MODE = "yolo";
	resetModeOverride();
	const yA = await call("bg_run", { name: "x", command: "rm -rf /", isAgent: true });
	expect(yA?.block === true, "yolo 下 bg_run isAgent:true + rm -rf / 仍应阻断", JSON.stringify(yA));
	writeFileSync(process.env.PI_SAFETY_GATE_POLICY, JSON.stringify({
		deny: [{ commandRe: "^git push --force" }],
	}));
	const yB = await call("bg_run", { name: "x", command: "git push --force origin main", isAgent: true });
	expect(yB?.block === true && /deny rule/.test(String(yB?.reason)), "yolo 下 bg_run isAgent:true 仍受 deny 规则约束", JSON.stringify(yB));

	// denyPaths 支持相对路径 + 软链接真实路径
	const repo = realpathSyncSafe(dir);
	writeFileSync(process.env.PI_SAFETY_GATE_POLICY, JSON.stringify({ denyPaths: [repo + "/secret/"] }));
	process.env.PI_SAFETY_GATE_MODE = "standard";
	const secretDir = join(repo, "secret");
	mkdirSync(secretDir, { recursive: true });
	const link = join(repo, "link");
	try { symlinkSync(secretDir, link); } catch { /* ignore */ }
	const d = await callWith({ hasUI: false, cwd: repo, ui: { notify() {}, confirm: async () => false } }, "write", { path: "link/x.txt" });
	expect(d?.block === true && /deny rule/.test(String(d?.reason)), "denyPaths 应匹配相对路径的真实路径", JSON.stringify(d));

	// 配置损坏 → strict（日志记录 + fail-closed）
	writeFileSync(process.env.PI_SAFETY_GATE_CONFIG, "{not json");
	delete process.env.PI_SAFETY_GATE_MODE;
	resetModeOverride();
	expect(currentMode() === "strict", "损坏的 gate-config 应退回 strict", currentMode());

	resetModeOverride();
	if (prevEnv === undefined) delete process.env.PI_SAFETY_GATE_MODE; else process.env.PI_SAFETY_GATE_MODE = prevEnv;
	if (prevCfg === undefined) delete process.env.PI_SAFETY_GATE_CONFIG; else process.env.PI_SAFETY_GATE_CONFIG = prevCfg;
	if (prevPolicy === undefined) delete process.env.PI_SAFETY_GATE_POLICY; else process.env.PI_SAFETY_GATE_POLICY = prevPolicy;
	rmSync(dir, { recursive: true, force: true });
}


// --- 复审 P2：日志注入转义 + writeMode 不污染 process.env ---
{
	const prevEnv = process.env.PI_SAFETY_GATE_MODE;
	const prevCfg = process.env.PI_SAFETY_GATE_CONFIG;
	const prevLog = process.env.PI_SAFETY_GATE_LOG;
	const dir = mkdtempSync(join(tmpdir(), "gate-log-"));
	process.env.PI_SAFETY_GATE_CONFIG = join(dir, "gate-config.json");
	process.env.PI_SAFETY_GATE_LOG = join(dir, "gate.log");
	process.env.PI_SAFETY_GATE_MODE = "strict";
	resetModeOverride();

	const inject = "git push --force origin main\n2026-01-01T00:00:00Z\tpid=1\tyolo-allow fake";
	const res = await call("bash", { command: inject });
	expect(res?.block === true, "strict 应阻断注入命令", JSON.stringify(res));
	const log = readFileSyncSafe(join(dir, "gate.log"));
	const lines = log.split("\n").filter(Boolean);
	const forged = lines.filter((line) => !/^\d{4}-\d{2}-\d{2}T/.test(line) || line.includes("\tpid=1\tyolo-allow fake") && !line.includes("\\t"));
	expect(!lines.some((l) => l.startsWith("2026-01-01T00:00:00Z")), "命令里的换行不应伪造独立日志行", JSON.stringify(lines));
	expect(log.includes("\\n") || lines.length === 1, "换行应被转义进同一行", log.slice(0, 200));

	// writeMode 走进程内覆盖，不再写 process.env
	process.env.PI_SAFETY_GATE_MODE = "standard";
	resetModeOverride();
	const cmds: Record<string, any> = {};
	gate({ on: () => {}, registerCommand: (n: string, o: any) => { cmds[n] = o; }, registerShortcut: () => {} } as any);
	await cmds.gate.handler("yolo", { ui: { notify() {}, setWidget() {} } });
	expect(process.env.PI_SAFETY_GATE_MODE === "standard", "命令切换不应改 process.env", String(process.env.PI_SAFETY_GATE_MODE));

	resetModeOverride();
	if (prevEnv === undefined) delete process.env.PI_SAFETY_GATE_MODE; else process.env.PI_SAFETY_GATE_MODE = prevEnv;
	if (prevCfg === undefined) delete process.env.PI_SAFETY_GATE_CONFIG; else process.env.PI_SAFETY_GATE_CONFIG = prevCfg;
	if (prevLog === undefined) delete process.env.PI_SAFETY_GATE_LOG; else process.env.PI_SAFETY_GATE_LOG = prevLog;
	rmSync(dir, { recursive: true, force: true });
}


// --- decide() 超时：终端一直没响应时按 timeout 拒绝，不会永久挂住 ---
{
	const prevEnv = process.env.PI_SAFETY_GATE_MODE;
	const prevCfg = process.env.PI_SAFETY_GATE_CONFIG;
	const prevPolicy = process.env.PI_SAFETY_GATE_POLICY;
	const dir = mkdtempSync(join(tmpdir(), "gate-timeout-"));
	process.env.PI_SAFETY_GATE_CONFIG = join(dir, "gate-config.json");
	process.env.PI_SAFETY_GATE_POLICY = join(dir, "gate-policy.json");
	process.env.PI_SAFETY_GATE_MODE = "standard";
	resetModeOverride();
	setTerminalTimeoutForTests(40);
	const started = Date.now();
	const neverCtx = { hasUI: true, cwd: CWD, ui: { notify() {}, setWidget() {}, confirm: () => new Promise<boolean>(() => {}) } };
	// askTerminal 的超时 timer 是 unref 的（真实会话里由 stdin 保活）；测试里用 ref 的 timer 保活事件循环
	const keepAlive = setTimeout(() => {}, 1500);
	const res = await callWith(neverCtx, "bash", { command: "git push --force origin main" });
	clearTimeout(keepAlive);
	const elapsed = Date.now() - started;
	expect(res?.block === true && /no answer/.test(String(res?.reason)), "确认超时应按拒绝阻断", JSON.stringify(res));
	expect(elapsed < 2000, "超时应在配置时长内返回，而不是挂住", String(elapsed));
	setTerminalTimeoutForTests(90_000);
	resetModeOverride();
	if (prevEnv === undefined) delete process.env.PI_SAFETY_GATE_MODE; else process.env.PI_SAFETY_GATE_MODE = prevEnv;
	if (prevCfg === undefined) delete process.env.PI_SAFETY_GATE_CONFIG; else process.env.PI_SAFETY_GATE_CONFIG = prevCfg;
	if (prevPolicy === undefined) delete process.env.PI_SAFETY_GATE_POLICY; else process.env.PI_SAFETY_GATE_POLICY = prevPolicy;
	rmSync(dir, { recursive: true, force: true });
}

console.log(`通过 ${passed}，失败 ${failures.length}`);
if (failures.length > 0) {
	for (const f of failures) console.log(`  ✗ ${f}`);
	process.exit(1);
}
console.log("全部通过 ✅");
