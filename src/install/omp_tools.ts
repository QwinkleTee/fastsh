
// fastsh install supplies "installation" and "tools" above. No PATH fallback,
// project-local config, model calls or synchronous child startup on discovery.
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import { lookup } from "@oh-my-pi/pi-coding-agent/config/registry";

// OMP 19.x routes the first positional as a possible subcommand, even
// after global flags. Only infer prompt boundaries for known launch forms:
// an unfamiliar flag could itself consume the next token (including "--").
const valueFlags = new Set([
  "--system-prompt", "--append-system-prompt", "--system-prompt-template",
  "--prompt-cache-key", "--model", "--provider", "--cwd", "--profile", "--approval-mode", "--config",
]);
const switches = new Set(["--print", "-p", "--no-session", "--no-ui", "--continue", "-c"]);

function permitsLaunch(args: string[]): boolean {
  let known = true;
  let first = true;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if ((first && arg === "acp") || /^--(acp|no-mcp|no-tools)(=|$)/.test(arg)) return false;
    if (arg === "--mode" || arg.startsWith("--mode=")) {
      const mode = arg === "--mode" ? args[++i] : arg.slice(7);
      if (!["text", "json", "rpc", "rpc-ui"].includes(mode)) return false;
      continue;
    }
    if (!known) continue;
    if (arg === "--") break;
    if (!arg.startsWith("-")) {
      first = false;
      continue;
    }
    if (switches.has(arg) || (arg.startsWith("--") && arg.includes("="))) continue;
    const next = args[i + 1];
    const prompt = arg === "--system-prompt" || arg === "--append-system-prompt";
    if (valueFlags.has(arg) && next !== undefined && !next.startsWith("-")) i++;
    else if (prompt && (next === "--no-mcp" || next === "--acp")) i++;
    else known = false;
  }
  return true;
}

function enabled(pi: ExtensionAPI): boolean {
  // The extension must not turn a session-scoped MCP restriction into access.
  // Earlier 19.x versions predate mcp.allowedServers.
  const allowed = lookup("mcp.allowedServers")?.get(pi.pi.settings);
  if (Array.isArray(allowed) && allowed.length && !allowed.includes("fastsh")) return false;
  // OMP 19.x's public ExtensionMode omits ACP; also guard the CLI spelling.
  if (!permitsLaunch(process.argv.slice(2))) return false;
  try {
    const file = new URL("../mcp.json", import.meta.url);
    const cfg = JSON.parse(readFileSync(file, "utf8"));
    return Array.isArray(cfg.disabledServers) && cfg.disabledServers.includes("fastsh")
      && !cfg.enabledServers?.includes("fastsh")
      && isDeepStrictEqual(cfg.mcpServers?.fastsh, installation.server);
  } catch {
    return false;
  }
}

type Reply = { content: Array<{ type: "text"; text: string }>; isError?: boolean };
type Pending = { finish(error?: Error, result?: Reply): void };

// One persistent stdio child per OMP session keeps fastsh_session and caches
// alive. All callbacks belong to this child; never replay a failed command.
function connect() {
  const { command, args } = installation.server;
  const child = spawn(command, args, { stdio: "pipe", windowsHide: true });
  const pending = new Map<number, Pending>();
  let closed = false;
  let nextId = 0;
  let buffer = "";
  const running = () => child.exitCode === null && !child.signalCode;
  const kill = () => { if (running()) child.kill(); };
  function stop(error = new Error("fastsh mcp closed")) {
    if (closed) return;
    closed = true;
    for (const call of pending.values()) call.finish(error);
    child.stdin.end();
    if (!running()) return;
    const timer = setTimeout(kill, 900);
    timer.unref();
    child.once("close", () => clearTimeout(timer));
  }
  process.once("exit", kill);
  child.once("close", () => {
    process.removeListener("exit", kill);
    stop(new Error("fastsh mcp exited"));
  });
  child.on("error", stop);
  child.stdin.on("error", stop);
  child.stdout.on("error", stop);
  child.stderr.resume();
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk: string) => {
    buffer += chunk;
    for (;;) {
      const end = buffer.indexOf("\n");
      if ((end < 0 ? buffer.length : end) > 4 * 1024 * 1024) {
        return stop(new Error("fastsh response too long; lower max_output_bytes"));
      }
      if (end < 0) return;
      const line = buffer.slice(0, end);
      buffer = buffer.slice(end + 1);
      if (!line.trim()) continue;
      try {
        const { id, result, error } = JSON.parse(line);
        pending.get(id)?.finish(error ? new Error(error.message) : undefined, result);
      } catch {
        return stop(new Error("Invalid fastsh response"));
      }
    }
  });

  function send(message: object) {
    if (closed || !child.stdin.writable) throw new Error("fastsh mcp unavailable");
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", ...message }) + "\n");
  }

  function request(method: string, params: unknown, signal?: AbortSignal): Promise<Reply> {
    return new Promise((resolve, reject) => {
      signal?.throwIfAborted();
      if (pending.size >= 64) throw new Error("fastsh queue full");
      const id = ++nextId;
      const abort = () => {
        if (!pending.delete(id)) return;
        reject(new Error("Cancelled"));
        try {
          send({ method: "notifications/cancelled", params: { requestId: id } });
        } catch { /* already closed */ }
      };
      pending.set(id, {
        finish(error, result) {
          pending.delete(id);
          signal?.removeEventListener("abort", abort);
          if (error || !result) reject(error ?? new Error("Missing fastsh result"));
          else resolve(result);
        },
      });
      signal?.addEventListener("abort", abort, { once: true });
      try { send({ id, method, params }); }
      catch (error) { pending.get(id)?.finish(error as Error); }
    });
  }

  const timer = setTimeout(() => stop(new Error("fastsh initialization timed out")), 10000);
  timer.unref();
  let initialized = false;
  const ready = request("initialize", {
    protocolVersion: "2024-11-05", capabilities: {},
    clientInfo: { name: "oh-my-pi", version: "1" },
  }).then(() => {
    send({ method: "notifications/initialized" });
    initialized = true;
  })
    .catch(error => { stop(error); throw error; })
    .finally(() => clearTimeout(timer));

  return {
    get closed() { return closed; },
    stop,
    async call(name: string, args: object, signal?: AbortSignal) {
      if (!initialized && signal) {
        // Initialization belongs to the session, not its first caller. A
        // cancelled waiter sends no request and never cancels a sibling.
        await new Promise<void>((resolve, reject) => {
          const abort = () => reject(new Error("Cancelled"));
          if (signal.aborted) abort();
          else signal.addEventListener("abort", abort, { once: true });
          // Observe failure even if all callers have already cancelled.
          ready.finally(() => signal.removeEventListener("abort", abort)).then(resolve, reject);
        });
      } else {
        await ready;
      }
      return request("tools/call", { name, arguments: args }, signal);
    },
  };
}

export default function fastshTools(pi: ExtensionAPI) {
  // getAllTools/getActiveTools are not available in an OMP extension factory.
  if (!enabled(pi)) return;
  let client: ReturnType<typeof connect> | undefined;
  pi.on("session_shutdown", () => { client?.stop(); client = undefined; });
  for (const tool of tools) {
    pi.registerTool({
      name: "fastsh_" + tool.name,
      label: "fastsh " + tool.name,
      description: tool.description,
      parameters: pi.typebox.Type.Unsafe<Record<string, unknown>>(tool.inputSchema),
      loadMode: "essential",
      approval: "exec",
      legacyName: "mcp__fastsh_" + tool.name,
      mcpServerName: "fastsh",
      mcpToolName: tool.name,
      async execute(_id, params, signal, _update, ctx) {
        signal?.throwIfAborted();
        if (!["tui", "rpc", "json", "print"].includes(ctx.mode)
          || ctx.agent?.id?.startsWith("acp:") || !ctx.isProjectTrusted() || !enabled(pi)) {
          throw new Error("fastsh unavailable: check OMP settings and restart");
        }
        const needsCwd = tool.name !== "session" || params.action === "start";
        const args = needsCwd && !params.cwd ? { ...params, cwd: ctx.cwd } : params;
        if (!client || client.closed) client = connect();
        const result = await client.call(tool.name, args, signal);
        return { ...result, details: { mcpToolName: tool.name } };
      },
    });
  }
}
