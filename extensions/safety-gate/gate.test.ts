/**
 * safety-gate 工具入口测试（pi.on("tool_call") 的分派）：
 * bg_run 自己 spawn shell、不走 bash 工具，必须和 bash 走同一套规则；
 * 启动子 Pi 的 bg_run_pi_attested 无 UI 一律阻断。
 */
import gate from "./index.ts";

const handlers: Record<string, (event: any, ctx: any) => Promise<any>> = {};
gate({ on: (event: string, handler: any) => { handlers[event] = handler; } } as any);

const CWD = "/Users/dev/project";
const ctx = { hasUI: false, cwd: CWD, ui: { notify() {}, confirm: async () => false } };
const call = (toolName: string, input: any) => handlers.tool_call({ toolName, input }, ctx);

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

console.log(`通过 ${passed}，失败 ${failures.length}`);
if (failures.length > 0) {
	for (const f of failures) console.log(`  ✗ ${f}`);
	process.exit(1);
}
console.log("全部通过 ✅");
