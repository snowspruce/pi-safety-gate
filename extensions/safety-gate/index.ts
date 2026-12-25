/**
 * Safety Gate Extension
 *
 * 拦截两类高风险操作，规则实现见 ./rules.ts（纯逻辑，可单测）。
 *   1. 危险 bash 命令 —— rm -rf / 提权 / 强制推送 / 磁盘写入 / 管道执行远程代码 …
 *   2. 敏感路径写入 —— .env / .git/ / node_modules/ / 私钥 / pi 凭据
 *
 * 策略（按评估顺序）：
 *   - deny 规则 / 凭据与受保护根写入（hardBlock）→ 所有模式直接阻断（含 yolo）
 *   - yolo：跳过确认，但 critical 级别（rm -rf /、磁盘破坏、sudo rm -rf / 等）仍阻断
 *   - informational（如 git branch -D）→ standard 提示放行；strict 阻断
 *   - strict → 命中规则一律阻断，不确认、不废纸篓改写
 *   - unparsed（引号不闭合等）→ standard 且有 UI 时提示放行；strict / 无 UI 阻断（fail-closed）
 *   - write/edit 命中受保护路径 → standard/strict 直接阻断（yolo 下仅凭据/deny 阻断）
 *   - bash/bg_run/powershell 其余命中 → 有 UI 弹确认；无 UI 阻断；safety-gate 预授权与 cwd 内 rm 废纸篓改写仍放行
 *   - bg_run_pi_attested / bg_run{isAgent:true} → strict 阻断、yolo 放行并留痕、standard 弹确认
 *   - pi-background-tasks 的 bg_run 也自己 spawn shell、不走 bash 工具 → 走同一套规则；
 *     bg_run_pi_attested 会起可调用工具的子 Pi 进程、参数无法静态核验 → 一律确认
 *
 * pi 本身没有内置沙箱，这是进程内唯一的防线，不是安全边界。
 * 已知边界：无法解析任意脚本内容（`node -e '<代码>'` 检测不到）；
 * 变量间接执行（`R=rm; $R -rf /`）会走「变量命令」分支被拦，但更深的间接无法覆盖；
 * 人工在输入框直接敲的 `/bg` 斜杠命令与 `!` user bash 不经过 tool_call，本扩展看不到
 * （pi 的 input 事件对斜杠命令不触发，没有扩展层的拦截点）。
 */

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { appendFileSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { homedir } from "node:os";
import { dirname, join, isAbsolute, normalize } from "node:path";
import { analyzeCommand, findProtectedPath, isCredentialTarget, planTrashRewrite, resolveRealPath, type Finding } from "./rules.ts";

const EINK_DIR = join(homedir(), ".pi/eink");
const BRIDGES_FILE = join(EINK_DIR, "bridges.json");
const PENDING_FILE = join(EINK_DIR, "pending.json");
const ANSWER_FILE = join(EINK_DIR, "answer.json");
const REMOTE_TIMEOUT_MS = 120_000;
/**
 * 终端对话框等这么久没人答就按「拒绝」收场。
 * 没有它的话，人不在电脑前时工具调用会永远挂着，整个会话卡死在这一步；
 * 按拒绝处理则只是这一条命令失败，可以把工作留给下一次。
 */
const TERMINAL_TIMEOUT_RAW = Number(process.env.EINK_GATE_TIMEOUT_MS);
let TERMINAL_TIMEOUT_MS = Number.isFinite(TERMINAL_TIMEOUT_RAW) && TERMINAL_TIMEOUT_RAW > 0 ? TERMINAL_TIMEOUT_RAW : 90_000;

/** 测试用：把等待确认的超时调到毫秒级，避免真等 90s。 */
export function setTerminalTimeoutForTests(ms: number): void {
	if (Number.isFinite(ms) && ms > 0) TERMINAL_TIMEOUT_MS = ms;
}
/** 删除在这里变成「移动」，留出回头路。 */
const TRASH_ROOT = join(EINK_DIR, "trash");
/** 离开前预授权：见 README / gate.log。 */
const POLICY_FILE = join(EINK_DIR, "gate-policy.json");
/**
 * 拦截模式（对齐 Claude Code 的权限模式思路，但跑在本扩展里）：
 *   standard —— 默认：危险命令弹确认（终端或 Kindle）；无 UI（子 agent / -p）时阻断；
 *   strict   —— 一律阻断，不弹确认（CI / 无人值守 / 不放心的项目）；
 *   yolo     —— 全部放行，只留痕（对应 Claude Code 的 bypassPermissions）。
 * 优先级：环境变量 PI_SAFETY_GATE_MODE > ~/.pi/eink/gate-config.json > standard。
 * 切换：/gate standard | strict | yolo（写入 gate-config.json 并对当前进程生效）。
 */
export type GateMode = "standard" | "strict" | "yolo";
const GATE_MODES: GateMode[] = ["standard", "strict", "yolo"];
function gateConfigPath(): string {
	return process.env.PI_SAFETY_GATE_CONFIG || join(EINK_DIR, "gate-config.json");
}

function parseMode(value: unknown): GateMode | null {
	if (typeof value !== "string") return null;
	const mode = value.trim().toLowerCase();
	return (GATE_MODES as string[]).includes(mode) ? (mode as GateMode) : null;
}

/** 进程内切换（/gate 或 shift+tab）的覆盖值：优先于 env 与配置文件。 */
let processModeOverride: GateMode | null = null;
let invalidConfigLogged = false;

export function currentMode(): GateMode {
	if (processModeOverride) return processModeOverride;
	const fromEnv = parseMode(process.env.PI_SAFETY_GATE_MODE);
	if (fromEnv) return fromEnv;
	let raw: string;
	try {
		raw = readFileSync(gateConfigPath(), "utf8");
	} catch (error) {
		if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return "standard";
		if (!invalidConfigLogged) {
			invalidConfigLogged = true;
			logGate("gate-config.json unreadable; falling back to strict");
		}
		return "strict";
	}
	try {
		const config = JSON.parse(raw) as { mode?: unknown };
		const fromFile = parseMode(config?.mode);
		if (fromFile) return fromFile;
	} catch {
		// 落到下面的损坏处理
	}
	// 配置存在但损坏/模式非法：不能静默退回 standard（strict 用户会被悄悄放宽）
	if (!invalidConfigLogged) {
		invalidConfigLogged = true;
		logGate("gate-config.json invalid; falling back to strict");
	}
	return "strict";
}

/** 测试用：清掉进程内覆盖，回到 env/文件优先级。 */
export function resetModeOverrideForTests(): void {
	processModeOverride = null;
}

function writeMode(mode: GateMode): void {
	processModeOverride = mode;
	try {
		mkdirSync(dirname(gateConfigPath()), { recursive: true });
		writeJsonAtomic(gateConfigPath(), { mode });
	} catch {
		// 写不进去就只对当前进程生效
	}
}

function effectiveMode(): GateMode {
	const mode = currentMode();
	if (mode === "yolo" && loadGatePolicy().disableYolo === true) return "standard";
	return mode;
}

/** 每一次自动放行都留痕，回来可以逐条核对。 */
function gateLogPath(): string {
	return process.env.PI_SAFETY_GATE_LOG || join(EINK_DIR, "gate.log");
}

function logGate(line: string): void {
	try {
		// 换行/制表符转义，防止命令内容伪造日志行
		const safe = String(line).replace(/\\/g, "\\\\").replace(/\r/g, "\\r").replace(/\n/g, "\\n").replace(/\t/g, "\\t");
		appendFileSync(gateLogPath(), `${new Date().toISOString()}\tpid=${process.pid}\t${safe}\n`);
	} catch {
		// logging must never break the gate
	}
}

/** 废纸篓不能无限涨：超过这些天的批次在会话启动时清掉。 */
const TRASH_MAX_AGE_MS = 14 * 24 * 3600_000;
/** gate.log 超过这个大小就轮转成 gate.log.1，只保留一代。 */
const GATE_LOG_MAX_BYTES = 1_000_000;

function pruneTrash(): void {
	let entries: string[];
	try {
		entries = readdirSync(TRASH_ROOT);
	} catch {
		return; // 还没有废纸篓
	}
	const now = Date.now();
	for (const name of entries) {
		const dir = join(TRASH_ROOT, name);
		try {
			if (now - statSync(dir).mtimeMs > TRASH_MAX_AGE_MS) rmSync(dir, { recursive: true, force: true });
		} catch {
			// 单个批次清理失败不影响其它批次
		}
	}
}

function rotateGateLog(): void {
	try {
		const logPath = gateLogPath();
		if (statSync(logPath).size <= GATE_LOG_MAX_BYTES) return;
		renameSync(logPath, `${logPath}.1`);
	} catch {
		// 没有日志文件，或轮转失败：宁可不轮转，也不要丢记录
	}
}

function trashDirFor(): string {
	return join(TRASH_ROOT, new Date().toISOString().replace(/[:.]/g, "-"));
}

/**
 * 预授权策略（可选文件 ~/.pi/eink/gate-policy.json）：
 *   { "allowUntil": "2026-11-02T09:00:00Z",
 *     "allow": [{ "commandRe": "^npm (run )?(test|lint|build)\\b" }] }
 * 只对「语义明确的破坏」生效；critical 和受保护路径永不自动放行。
 */
function gatePolicyPath(): string {
	return process.env.PI_SAFETY_GATE_POLICY || POLICY_FILE;
}

interface GatePolicyFile {
	allowUntil?: unknown;
	allow?: unknown;
	/** 显式 deny 规则：所有模式（含 yolo）都阻断，优先级高于 allow 与模式。 */
	deny?: unknown;
	/** 写/改路径 deny 规则（正则），所有模式（含 yolo）都阻断。 */
	denyPaths?: unknown;
	/** true 时禁止 yolo，按 standard 处理（对齐 Gemini CLI 的 disableYoloMode）。 */
	disableYolo?: unknown;
}

function loadGatePolicy(): GatePolicyFile {
	try {
		const parsed = JSON.parse(readFileSync(gatePolicyPath(), "utf8"));
		return parsed && typeof parsed === "object" ? (parsed as GatePolicyFile) : {};
	} catch {
		return {};
	}
}

function policyExpired(policy: GatePolicyFile): boolean {
	// README 约定：allow 规则必须带 allowUntil，缺失或非法一律当作过期（忘了撤也不会永久敞开）
	if (typeof policy.allowUntil !== "string") return true;
	const until = Date.parse(policy.allowUntil);
	return !Number.isFinite(until) || Date.now() > until;
}

function matchPatterns(entries: unknown, text: string): string | null {
	for (const entry of Array.isArray(entries) ? entries : []) {
		// 允许两种写法：字符串正则，或 { commandRe: "..." }
		const pattern = typeof entry === "string" ? entry : (entry as { commandRe?: unknown })?.commandRe;
		if (typeof pattern !== "string") continue;
		try {
			if (new RegExp(pattern).test(text)) return pattern;
		} catch {
			// 坏正则忽略，不影响其它条目
		}
	}
	return null;
}

/** 显式 deny 规则（所有模式都生效，包括 yolo）。 */
function denyHit(command: string, policy: GatePolicyFile): string | null {
	return matchPatterns(policy.deny, command);
}

function denyPathHit(path: string, policy: GatePolicyFile, cwd?: string): string | null {
	// 原始串、展开 ~ 后的绝对路径、cwd 相对解析、真实路径（拆穿软链接）都试一遍
	const candidates = new Set<string>([path]);
	let absPath: string | null = null;
	if (!isAbsolute(path) && cwd) {
		absPath = join(cwd, path);
		candidates.add(absPath);
	} else if (isAbsolute(path)) {
		absPath = normalize(path);
	} else if (path.startsWith("~/")) {
		absPath = join(homedir(), path.slice(2));
		candidates.add(absPath);
	}
	if (absPath) {
		try {
			candidates.add(resolveRealPath(absPath));
		} catch {
			// ignore
		}
	}
	for (const candidate of candidates) {
		const hit = matchPatterns(policy.denyPaths, candidate);
		if (hit) return hit;
	}
	return null;
}

function policyHit(policy: GatePolicyFile, command: string, finding: Finding): string | null {
	// critical / 受保护路径永不自动放行；只要命令里含 rm 也不由 allow 规则核准；
	// long-running-command 也不能被 allow 放行（否则无 UI 下前台 dev server 会重新挂死）
	if (
		finding.kind === "protected-path" ||
		finding.severity === "critical" ||
		finding.rm ||
		finding.rmTouched ||
		finding.kind === "long-running-command"
	) {
		return null;
	}
	if (policyExpired(policy)) return null; // allowUntil 缺失/非法/过期 → allow 整体不生效
	return matchPatterns(policy.allow, command);
}

/**
 * 终端确认 + 超时。无人应答时返回 "timeout"（按拒绝执行），
 * 这样工具调用失败、会话继续，而不是整场挂在这一步。
 * 定时器在人回答后必须清掉，否则会在几百毫秒后补一条假超时通知。
 */
async function askTerminal(
	ctx: { ui: { confirm: (title: string, message: string) => Promise<boolean>; notify: (m: string, type?: "info" | "warning" | "error") => void } },
	title: string,
	message: string,
): Promise<"approved" | "denied" | "timeout"> {
	const seconds = Math.max(1, Math.round(TERMINAL_TIMEOUT_MS / 1000));
	return new Promise<"approved" | "denied" | "timeout">((resolve) => {
		let settled = false;
		const finish = (verdict: "approved" | "denied" | "timeout") => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			resolve(verdict);
		};
		const timer = setTimeout(() => {
			ctx.ui.notify(`safety-gate: ${seconds}s 无人确认，按拒绝处理（这条命令失败，会话继续）`, "warning");
			finish("timeout");
		}, TERMINAL_TIMEOUT_MS);
		(timer as unknown as { unref?: () => void }).unref?.();
		ctx.ui
			.confirm(title, message)
			.then((yes) => finish(yes ? "approved" : "denied"))
			.catch(() => finish("denied"));
	});
}

/**
 * Write-then-rename: pending.json is read concurrently by the eink viewer and by
 * the pi that parks it, and a half-written file reads as "nothing pending".
 */
function writeJsonAtomic(file: string, value: unknown): void {
	const tmp = `${file}.${process.pid}.tmp`;
	writeFileSync(tmp, JSON.stringify(value));
	renameSync(tmp, file);
}

/** True when the e-ink bridge is up, i.e. the Kindle page can answer for us. */
const STATE_MAX_AGE_MS = 5 * 60_000;
const STALE_ANSWER_MS = 10 * 60_000;

/** A pid can be reused, so liveness alone is not proof: pair it with a fresh timestamp. */
function processAlive(pid: unknown): boolean {
	if (typeof pid !== "number" || !Number.isInteger(pid) || pid <= 0) return false;
	try {
		process.kill(pid, 0);
		return true;
	} catch (err) {
		// EPERM means the process exists but belongs to another user
		return (err as NodeJS.ErrnoException)?.code === "EPERM";
	}
}

function fresh(updatedAt: unknown): boolean {
	if (typeof updatedAt !== "string") return false;
	const age = Date.now() - new Date(updatedAt).getTime();
	return Number.isFinite(age) && age <= STATE_MAX_AGE_MS;
}

/**
 * True when THIS process serves a bridge, so the Kindle page is showing our session.
 * Every session registers in bridges.json; bridge.json only holds whichever
 * session wrote it last, so it cannot answer "am I bridged?" with several pi
 * sessions running.
 */
function bridgeActive(): boolean {
	try {
		const reg = JSON.parse(readFileSync(BRIDGES_FILE, "utf8")) as Record<string, { pid?: number; updatedAt?: string }>;
		for (const entry of Object.values(reg ?? {})) {
			if (entry?.pid === process.pid && fresh(entry.updatedAt)) return true;
		}
		return false;
	} catch {
		return false;
	}
}

function dropIfStale(id?: string): void {
	try {
		const pending = JSON.parse(readFileSync(PENDING_FILE, "utf8")) as { id?: string };
		if (id !== undefined && pending?.id !== id) return;
		unlinkSync(PENDING_FILE);
	} catch {
		// already gone
	}
}

/**
 * A pending request means another command is already waiting — but only while the
 * process that parked it is alive and the request has not expired. A pi killed
 * mid-approval leaves the file behind; without this check every risky command
 * would be refused for the next two minutes with "另一条危险命令正在等待".
 */
function pendingBusy(): boolean {
	try {
		const pending = JSON.parse(readFileSync(PENDING_FILE, "utf8")) as {
			at?: number;
			timeoutMs?: number;
			pid?: number;
		};
		const timeout = pending.timeoutMs ?? REMOTE_TIMEOUT_MS;
		const expired = Date.now() - (pending.at ?? 0) >= timeout + 5000;
		if (expired || !processAlive(pending.pid)) {
			dropIfStale();
			return false;
		}
		return true;
	} catch {
		return false;
	}
}

/**
 * Park the command for the Kindle page and wait for a yes/no there.
 * Returns undefined when the bridge is unavailable so the caller can fall back
 * to the terminal dialog.
 */
async function remoteConfirm(
	ctx: { ui: { notify: (message: string, type?: "info" | "warning" | "error") => void } },
	reason: string,
	command: string,
	signal?: AbortSignal,
): Promise<"approved" | "denied" | "busy" | "cancelled" | undefined> {
	if (signal?.aborted) return "cancelled";
	if (!bridgeActive()) return undefined;

	if (pendingBusy()) return "busy";

	const id = randomUUID();
	try {
		// a leftover answer from a timed-out request must not be mistaken for this one
		try {
			const stale = Date.now() - statSync(ANSWER_FILE).mtimeMs;
			if (stale > STALE_ANSWER_MS) unlinkSync(ANSWER_FILE);
		} catch {
			// no answer file
		}
		writeJsonAtomic(PENDING_FILE, {
			id,
			// pending.json is shared by every pi process; the bridge accepts an answer
			// only for a request parked by its own pid.
			pid: process.pid,
			reason,
			command,
			at: Date.now(),
			timeoutMs: REMOTE_TIMEOUT_MS,
		});
	} catch {
		return undefined;
	}

	ctx.ui.notify(
		`safety-gate: 等待确认（终端或 Kindle 谁先都算，${REMOTE_TIMEOUT_MS / 1000}s 后自动拒绝）: ${reason}`,
		"warning",
	);

	const deadline = Date.now() + REMOTE_TIMEOUT_MS;
	try {
		while (Date.now() < deadline) {
			await new Promise((resolve) => setTimeout(resolve, 400));
			// the terminal dialog may have been answered first
			if (signal?.aborted) return "cancelled";
			try {
				const answer = JSON.parse(readFileSync(ANSWER_FILE, "utf8")) as { id?: string; approved?: boolean };
				if (answer?.id === id) {
					try {
						unlinkSync(ANSWER_FILE);
					} catch {
						// already gone
					}
					return answer.approved === true ? "approved" : "denied";
				}
			} catch {
				// no answer yet
			}
		}
		return "denied"; // timeout denies, never allows
	} finally {
		try {
			const still = JSON.parse(readFileSync(PENDING_FILE, "utf8")) as { id?: string };
			if (still?.id === id) unlinkSync(PENDING_FILE);
		} catch {
			// already cleaned up
		}
	}
}

/**
 * Offer the command on both channels at once and take whichever answers first.
 * The Kindle is the point of this extension, but waiting alone at the terminal
 * for two minutes when nobody picks up the e-reader is worse than useless.
 */
async function decide(
	ctx: { hasUI: boolean; ui: { confirm: (title: string, message: string, opts?: { signal?: AbortSignal }) => Promise<boolean>; notify: (m: string, type?: "info" | "warning" | "error") => void } },
	title: string,
	message: string,
	kindleReason: string,
	command: string,
): Promise<"approved" | "denied" | "busy" | "timeout"> {
	if (!bridgeActive()) {
		if (!ctx.hasUI) return "denied";
		const verdict = await askTerminal(ctx, title, message);
		return verdict;
	}
	if (pendingBusy()) {
		// another command is already on the Kindle page: terminal only
		if (!ctx.hasUI) return "busy";
		return await askTerminal(ctx, title, message);
	}

	const aborter = new AbortController();
	let timer: ReturnType<typeof setTimeout> | undefined;
	// 无论是终端还是 Kindle 通道，都不能无限等：超时返回 "timeout"（按拒绝处理）
	const timeout = new Promise<"timeout">((resolve) => {
		timer = setTimeout(() => resolve("timeout"), TERMINAL_TIMEOUT_MS);
		(timer as { unref?: () => void }).unref?.();
	});
	const terminal: Promise<"approved" | "denied" | "timeout"> = ctx.hasUI
		? ctx.ui.confirm(title, message, { signal: aborter.signal })
			.then((yes): "approved" | "denied" => (yes ? "approved" : "denied"))
			.catch(() => "denied" as const)
		: timeout; // 无 UI：只有 Kindle 通道，超时就是 timeout

	// 桥接临时不可用/忙（TOCTOU 窗口）或超时都不能永久挂住：落到 timeout
	const kindle = remoteConfirm(ctx, kindleReason, command, aborter.signal).then((v) =>
		v === "approved" || v === "denied" || v === "busy" ? v : "timeout" as const);

	const winner = await Promise.race([kindle, terminal]);
	if (timer !== undefined) clearTimeout(timer);
	aborter.abort();  // dismiss the losing dialog / stop the pending poll
	// the Kindle poll loop notices the abort on its next tick; drop the file now so
	// the page never shows a confirmation whose tool call has already been decided
	try {
		const still = JSON.parse(readFileSync(PENDING_FILE, "utf8")) as { pid?: number };
		if (still?.pid === process.pid) unlinkSync(PENDING_FILE);
	} catch {
		// nothing parked, or another session owns it
	}
	if (winner === "approved" || winner === "denied" || winner === "busy" || winner === "timeout") return winner;
	return "denied";  // cancelled or bridge vanished: default deny
}

/** 命令太长时只展示开头，避免把确认框或 Kindle 页面撑爆。 */
function clipCommand(command: string): string {
	return command.length > 400 ? `${command.slice(0, 400)}\u2026` : command;
}

/**
 * 终端里的提示。critical 必须让人看见「要动哪些东西」，
 * 并且第二次确认才说最狠的那句话 —— 第一次就把话说满会让人麻木。
 */
function terminalMessage(finding: Finding, command: string, pass: number, total: number): string {
	const cmd = clipCommand(command);
	if (finding.severity !== "critical") {
		return `${finding.reason}\n\n  ${cmd}\n\n允许这条命令吗？（终端或 Kindle 谁先确认都算）`;
	}
	const lines = [finding.reason, ""];
	if (finding.evidence && finding.evidence.length > 0) {
		lines.push("目标：");
		for (const item of finding.evidence.slice(0, 8)) lines.push(`  \u2022 ${item}`);
		const rest = finding.evidence.length - 8;
		if (rest > 0) lines.push(`  \u2026还有 ${rest} 个`);
		lines.push("");
	}
	lines.push("命令：");
	lines.push(`  ${cmd}`);
	lines.push("");
	lines.push(
		pass === 1
			? "继续？批准后还会再确认一次。"
			: "最后一次确认：不可撤销（不进废纸篓）。执行吗？",
	);
	return lines.join("\n");
}

/** Kindle 页面上只有一行位置，所以这里压成一行。 */
function kindleReason(finding: Finding, pass: number, total: number): string {
	const prefix = total > 1 ? `[${pass}/${total}] ` : "";
	if (finding.severity !== "critical" || !finding.evidence || finding.evidence.length === 0) {
		return prefix + finding.reason;
	}
	const shown = finding.evidence.slice(0, 3).join("；");
	const rest = finding.evidence.length - 3;
	return `${prefix}${finding.reason}｜${shown}${rest > 0 ? `；…另 ${rest} 个` : ""}`;
}


const MODE_WIDGET_KEY = "safety-gate-mode";

interface ModeUiCtx {
	ui?: {
		theme?: { fg?: (color: string, text: string) => string };
		setWidget?: (key: string, content: unknown, options?: { placement?: string }) => void;
		notify?: (message: string, level?: string) => void;
	};
}

function modeLabel(mode: GateMode): string {
	if (mode === "strict") return "strict（全部阻断，不弹确认）";
	if (mode === "yolo") return "yolo（跳过确认，仍拦凭据/deny/critical）";
	return "standard（危险命令弹确认）";
}

/** 把当前模式显示在输入框下方（belowEditor widget）。 */
function refreshModeWidget(ctx: ModeUiCtx | undefined): void {
	const ui = ctx?.ui;
	if (typeof ui?.setWidget !== "function") return;
	const mode = effectiveMode();
	const color = mode === "yolo" ? "error" : mode === "strict" ? "warning" : "dim";
	const paint = typeof ui.theme?.fg === "function" ? (text: string) => ui.theme!.fg!(color, text) : (text: string) => text;
	const line = paint(`🛡 safety-gate: ${mode}`);
	try {
		ui.setWidget(MODE_WIDGET_KEY, [line], { placement: "belowEditor" });
	} catch {
		// 非 TUI 模式（-p / json）忽略
	}
}

/** shift+tab：standard → strict → yolo → standard（disableYolo 时在 standard/strict 之间循环）。 */
function cycleMode(): GateMode {
	const current = effectiveMode();
	const order: GateMode[] = loadGatePolicy().disableYolo === true ? ["standard", "strict"] : ["standard", "strict", "yolo"];
	return order[(order.indexOf(current) + 1) % order.length];
}

export default function (pi: ExtensionAPI) {
	if (typeof (pi as { registerCommand?: unknown }).registerCommand === "function") {
		pi.registerCommand("gate", {
			description: "查看或切换 safety-gate 模式：/gate [standard|strict|yolo]",
			handler: async (args: string, cmdCtx: ModeUiCtx & { ui?: { notify?: (msg: string, level?: string) => void } }) => {
				const arg = String(args ?? "").trim().toLowerCase();
				const notify = cmdCtx?.ui?.notify?.bind(cmdCtx.ui);
				if (!arg) {
					notify?.(`safety-gate 当前模式：${effectiveMode()}（可选 /gate standard | strict | yolo）`, "info");
					refreshModeWidget(cmdCtx);
					return;
				}
				const mode = parseMode(arg);
				if (!mode) {
					notify?.("用法：/gate [standard|strict|yolo]", "warning");
					return;
				}
				writeMode(mode);
				logGate(`mode -> ${mode}`);
				notify?.(`safety-gate 模式切换为：${modeLabel(mode)}`, "info");
				refreshModeWidget(cmdCtx);
			},
		});
	}

	if (typeof (pi as { registerShortcut?: unknown }).registerShortcut === "function") {
		pi.registerShortcut("shift+tab", {
			description: "切换 safety-gate 模式（standard → strict → yolo）",
			handler: async (ctx: ModeUiCtx) => {
				const mode = cycleMode();
				writeMode(mode);
				logGate(`mode -> ${mode} (shift+tab)`);
				ctx?.ui?.notify?.(`safety-gate 模式：${modeLabel(mode)}`, mode === "yolo" ? "warning" : "info");
				refreshModeWidget(ctx);
			},
		});
	}

	pi.on("session_start", async (_event, ctx) => {
		pruneTrash();
		rotateGateLog();
		refreshModeWidget(ctx as unknown as ModeUiCtx);
	});

	pi.on("tool_call", async (event, ctx) => {
		const cwd = ctx.cwd ?? process.cwd();
		const policy = loadGatePolicy();
		// yolo 可被策略禁用（disableYolo），禁用时按 standard 处理
		const requestedMode = currentMode();
		const mode: GateMode = requestedMode === "yolo" && policy.disableYolo === true ? "standard" : requestedMode;
		if (requestedMode !== mode) logGate("yolo disabled by policy; using standard");

		// 不因模式豁免的两类：pi 凭据写入、显式 deny 规则（对齐 Claude Code 的 deny 规则恒生效 /
		// Gemini CLI「YOLO 也遵守 hard deny」）。
		if (event.toolName === "write" || event.toolName === "edit") {
			const path = event.input.path as string;
			if (typeof path !== "string") return undefined;

			const deniedPath = denyPathHit(path, policy, cwd);
			if (deniedPath) {
				logGate(`deny-block (path ${deniedPath}) :: ${path}`);
				return { block: true, reason: `Blocked by deny rule (${deniedPath}): ${path}` };
			}
			if (isCredentialTarget(path, cwd)) {
				logGate(`hard-block (write credentials) :: ${path}`);
				return { block: true, reason: `Blocked (credentials): "${path}" is a pi credential file (even yolo does not touch it)` };
			}
			if (mode === "yolo") {
				logGate(`yolo-allow ${event.toolName} :: ${path.slice(0, 300)}`);
				return undefined;
			}

			const hit = findProtectedPath(path, cwd);
			if (!hit) return undefined;

			logGate(`protected-path-block :: ${path}`);
			if (ctx.hasUI) {
				ctx.ui.notify(`Blocked write to protected path: ${path}`, "warning");
			}
			return { block: true, reason: `Path "${path}" is protected (${hit})` };
		}

		// 启动子 Pi 代理/LLM 进程：无法静态核验，三模式各有处理。
		const backgroundAgentFinding = (label: string): Promise<{ block: boolean; reason: string } | undefined> | { block: boolean; reason: string } | undefined => {
			const finding: Finding = {
				kind: "background-agent",
				severity: "dangerous",
				reason: `${label} 会启动可调用工具的 LLM/Agent 子进程，无法静态核验其行为`,
			};
			if (mode === "yolo") {
				logGate(`yolo-allow ${label}`);
				return undefined;
			}
			if (mode === "strict") {
				logGate(`strict-block (${label})`);
				return { block: true, reason: `Blocked by safety-gate strict mode: ${finding.reason}` };
			}
			if (!ctx.hasUI) {
				logGate(`background-agent-block :: ${label.slice(0, 200)}`);
				return { block: true, reason: `Blocked with no UI to confirm: ${finding.reason}` };
			}
			ctx.ui.notify(`\u26a0\ufe0f safety-gate: ${finding.reason}`, "warning");
			return decide(ctx, "\u26a0\ufe0f safety-gate", terminalMessage(finding, label, 1, 1), finding.reason, label).then((verdict) => {
				if (verdict === "approved") return undefined;
				if (verdict === "timeout") return { block: true, reason: `Blocked (no answer in ${Math.max(1, Math.round(TERMINAL_TIMEOUT_MS / 1000))}s, treated as deny): ${finding.reason}` };
				return { block: true, reason: `Blocked: ${finding.reason}` };
			});
		};

		// pi-background-tasks 的 bg_run 自己 spawn shell，不走 bash 工具 —— 同样过规则。
		if (event.toolName === "bash" || event.toolName === "bg_run" || event.toolName === "powershell") {
			const command = event.input.command as string;
			if (typeof command !== "string") return undefined;

			// bash 收到 bg_run 的参数：pi 会忽略这些字段在前台执行，直接给出正确指引。
			if (event.toolName === "bash") {
				const leaked = ["isAgent", "timeoutSeconds", "name"].filter((key) => key in event.input);
				if (leaked.length > 0) {
					return {
						block: true,
						reason: `bash 不接受 ${leaked.join("/")}（那是 bg_run 的参数）；常驻进程/长命令请改用 bg_run 工具启动`,
					};
				}
			}
			// bg_run 带 isAgent:true 等价于起 LLM 子进程，与 bg_run_pi_attested 同档处理；
			// 但 deny 规则 / 凭据 hardBlock / yolo 的 critical 边界先照常生效
			if (event.toolName === "bg_run" && event.input.isAgent === true) {
				const deniedAgent = denyHit(command, policy);
				if (deniedAgent) {
					logGate(`deny-block (${deniedAgent}) :: ${command}`);
					return { block: true, reason: `Blocked by deny rule (${deniedAgent}): ${command.slice(0, 160)}` };
				}
				const agentCmd = analyzeCommand(command, cwd);
				if (agentCmd?.hardBlock) {
					logGate(`hard-block :: ${command}`);
					return { block: true, reason: `Blocked (credentials): ${agentCmd.reason}` };
				}
				if (mode === "yolo" && agentCmd?.severity === "critical") {
					logGate(`yolo-critical-block :: ${command}`);
					return { block: true, reason: `Blocked in yolo: critical severity operation (${agentCmd.reason})` };
				}
				return await backgroundAgentFinding(`bg_run(isAgent=true) :: ${command.slice(0, 200)}`);
			}

			// 显式 deny 与凭据硬阻断在 yolo 下也生效
			const denied = denyHit(command, policy);
			if (denied) {
				logGate(`deny-block (${denied}) :: ${command}`);
				return { block: true, reason: `Blocked by deny rule (${denied}): ${command.slice(0, 160)}` };
			}
			const finding = analyzeCommand(command, cwd);
			if (finding?.hardBlock) {
				logGate(`hard-block :: ${command}`);
				if (ctx.hasUI) ctx.ui.notify(`safety-gate: 拒绝触碰 pi 凭据（${finding.reason}）`, "error");
				return { block: true, reason: `Blocked (credentials): ${finding.reason}` };
			}

			// yolo：跳过确认，但规则层仍评估——灾难性（critical）操作仍阻断，
			// 其余（含 dangerous 如 git push --force）放行并留痕
			if (mode === "yolo") {
				if (finding?.severity === "critical") {
					logGate(`yolo-critical-block :: ${command}`);
					return { block: true, reason: `Blocked in yolo: critical severity operation (${finding.reason})` };
				}
				logGate(`yolo-allow ${event.toolName} :: ${command.slice(0, 300)}`);
				return undefined;
			}
			if (!finding) return undefined;

			// 常驻进程只有 bg_run 才是正确用法：bg_run 一律放行。
			if (finding.kind === "long-running-command" && event.toolName === "bg_run") return undefined;

			// 提示类（如 git branch -D）：standard 提示放行；strict 一律阻断
			if (finding.kind === "informational") {
				if (mode === "strict") {
					logGate(`strict-block (${finding.kind}) :: ${command}`);
					return { block: true, reason: `Blocked by safety-gate strict mode (${finding.kind}): ${finding.reason}` };
				}
				if (ctx.hasUI) ctx.ui.notify(`safety-gate: ${finding.reason}（已放行）`, "info");
				return undefined;
			}

			// strict：不确认，直接阻断（无人值守 / CI / 敏感项目）
			if (mode === "strict") {
				logGate(`strict-block (${finding.kind}) :: ${command}`);
				return { block: true, reason: `Blocked by safety-gate strict mode (${finding.kind}): ${finding.reason}` };
			}

			// unparsed（引号不闭合等无法核验）：有 UI 的 standard 才提示放行；
			// strict 已在上面阻断；无 UI（子 agent / -p）按 fail-closed 阻断。
			if (finding.kind === "unparsed") {
				if (!ctx.hasUI) {
					return { block: true, reason: `Blocked with no UI to confirm (${finding.kind}): ${finding.reason}` };
				}
				ctx.ui.notify(`safety-gate: ${finding.reason}（已放行）`, "info");
				return undefined;
			}

			// 1) 离开前预授权过的命令，不打扰（无 UI 也生效）
			const allowed = policyHit(policy, command, finding);
			if (allowed !== null) {
				logGate(`policy-allow ${allowed} :: ${command}`);
				if (ctx.hasUI) ctx.ui.notify(`safety-gate: 预授权放行（${allowed}）`, "info");
				return undefined;
			}

			// 2) cwd 内的简单删除改写成「移入废纸篓」：可恢复，就不必问（无 UI 也放行）。
			//    改写会保留同一命令里的其他段（`&& git push --force` 之类），而
			//    analyzeCommand 只返回第一个 finding（rm 段在前时后面的危险段没机会
			//    被检查）——所以改写后的整条命令必须重新过一遍规则，仍有风险就不改写、
			//    交回人工确认。
			if (finding.rm && finding.severity !== "critical") {
				const plan = planTrashRewrite(command, cwd, trashDirFor());
				if (plan && !analyzeCommand(plan.command, cwd)) {
					event.input.command = plan.command;
					logGate(`trash ${plan.targets.join(" ")} -> ${plan.command}`);
					if (ctx.hasUI) {
						ctx.ui.notify(`safety-gate: 删除已改写为移入废纸篓（可恢复）：${plan.targets.join(" ")}`, "info");
					}
					return undefined;
				}
			}

			// 3) 没有 UI（子 agent / -p）：无法确认就阻断；常驻命令的 reason 已提示用 bg_run
			if (!ctx.hasUI) {
				if (finding.kind === "long-running-command") logGate(`long-running-block :: ${command}`);
				return { block: true, reason: `Blocked with no UI to confirm (${finding.kind}): ${finding.reason}` };
			}

			const total = finding.severity === "critical" ? 2 : 1;
			ctx.ui.notify(
				finding.severity === "critical"
					? `⚠️ safety-gate: 高危（需 ${total} 次确认）— ${finding.reason}`
					: `⚠️ safety-gate: ${finding.reason}`,
				"warning",
			);
			for (let pass = 1; pass <= total; pass++) {
				const title = `⚠️ safety-gate${total > 1 ? ` · ${pass}/${total}` : ""}`;
				const verdict = await decide(
					ctx,
					title,
					terminalMessage(finding, command, pass, total),
					kindleReason(finding, pass, total),
					command,
				);
				if (verdict === "busy") {
					return { block: true, reason: `Blocked: 另一条危险命令正在等待 Kindle 确认（${finding.reason}）` };
				}
				if (verdict === "timeout") {
					return {
						block: true,
						reason: `Blocked (no answer in ${Math.max(1, Math.round(TERMINAL_TIMEOUT_MS / 1000))}s, treated as deny)${total > 1 ? ` at pass ${pass}/${total}` : ""}: ${finding.reason}`,
					};
				}
				if (verdict !== "approved") {
					return {
						block: true,
						reason: `Blocked by user${total > 1 ? ` (pass ${pass}/${total})` : ""}: ${finding.reason}`,
					};
				}
			}
			return undefined;
		}

		// 启动子 Pi 代理的工具：它调用的工具无法从参数静态核验，一律确认。
		if (event.toolName === "bg_run_pi_attested") {
			const prompt = typeof event.input.prompt === "string" ? event.input.prompt : "(\u65e0 prompt)";
			return await backgroundAgentFinding(`bg_run_pi_attested :: ${prompt.slice(0, 200)}`);
		}

		return undefined;
	});
}
