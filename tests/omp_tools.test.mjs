// node --test tests/omp_tools.test.mjs (Node 22.18+). Like the installer,
// prepend the launch contract and schemas. Stub OMP, stdio and the clock;
// no client installation, external process or real profile is required.
import assert from "node:assert/strict";
import { EventEmitter, getEventListeners } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { test } from "node:test";
import { setImmediate as tick } from "node:timers/promises";
import { pathToFileURL } from "node:url";

async function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "fastsh-omp-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const server = { command: "fixture-only", args: ["mcp", "--root", dir] };
  const config = { disabledServers: ["fastsh"], mcpServers: { fastsh: server } };
  const save = () => writeFileSync(join(dir, "mcp.json"), JSON.stringify(config));
  save();
  mkdirSync(join(dir, "extensions"));
  const entry = join(dir, "extensions", "fastsh-tools.mts");
  const source = readFileSync(new URL("../src/install/omp_tools.ts", import.meta.url), "utf8")
    .replace(/^import \{ (spawn|lookup) \} from .*;$/gm, "");
  writeFileSync(entry, [
    "const installation = " + JSON.stringify({ server }) + ";",
    'const tools = [{ name: "run", inputSchema: {} }];',
    "let spawn, lookup, process, setTimeout, clearTimeout;",
    "export function bind(host) { ({ spawn, lookup, process, setTimeout, clearTimeout } = host); }",
    source,
  ].join("\n"));
  const mod = await import(pathToFileURL(entry).href);
  const process = new EventEmitter();
  const timers = new Map();
  const sent = [];
  const child = Object.assign(new EventEmitter(), {
    exitCode: null, signalCode: null, stdout: new PassThrough(), stderr: new PassThrough(),
    stdin: Object.assign(new EventEmitter(), {
      writable: true,
      write(line) { sent.push(JSON.parse(line)); },
      end() { this.writable = false; },
    }),
  });
  let started = false, shutdown;
  mod.bind({
    process,
    lookup: () => ({ get: settings => settings.allowed }),
    spawn(command, args) {
      assert.equal(started, false);
      assert.equal(command, server.command);
      assert.deepEqual(args, server.args);
      started = true;
      return child;
    },
    setTimeout(fn, ms) {
      const timer = { fn, ms, unref() { this.detached = true; } };
      timers.set(ms, timer);
      return timer;
    },
    clearTimeout(timer) { timers.delete(timer.ms); },
  });
  const settings = {};
  function launch(...args) {
    process.argv = ["bun", "omp", ...args];
    let tool;
    mod.default({
      pi: { settings },
      typebox: { Type: { Unsafe: value => value } },
      on(event, fn) { if (event === "session_shutdown") shutdown = fn; },
      registerTool(value) { tool = value; },
    });
    return tool;
  }
  function reply(frame, result = {}) {
    child.stdout.write(JSON.stringify({ id: frame.id, result }) + "\n");
  }
  t.after(() => {
    shutdown?.();
    child.exitCode = 0;
    child.emit("close");
    assert.equal(timers.size, 0);
    assert.equal(process.listenerCount("exit"), 0);
  });
  return { launch, settings, timers, sent, child, reply, config, save };
}

test("only unambiguous prompt text is exempt from OMP launch restrictions", async t => {
  const { launch, settings } = await fixture(t);
  for (const args of [
    ["--system-prompt", "acp"], ["--append-system-prompt", "--no-mcp"],
    ["--mode", "rpc", "--no-session", "--model", "fixture", "--system-prompt", "--acp"],
    ["-p", "--", "--no-mcp", "--mode", "acp"], ["explain", "acp"], ["launch", "-p", "acp"],
  ]) assert.ok(launch(...args), args.join(" "));
  for (const args of [
    ["acp"], ["-p", "acp"], ["--profile", "work", "--model", "fixture", "acp"],
    ["--system-prompt", "acp", "acp"], ["--system-prompt", "--", "--no-mcp"],
    ["explain", "--mode", "acp"], ["--mode=acp"], ["--mode=future"],
    ["--no-mcp"], ["--acp"], ["--no-tools"], ["--unknown", "--", "acp"],
  ]) assert.equal(launch(...args), undefined, args.join(" "));
  settings.allowed = ["other"];
  assert.equal(launch("--", "acp"), undefined);
});

const run = (tool, signal, ctx) => tool.execute("id", { cmd: "pwd" }, signal, undefined,
  { mode: "rpc", isProjectTrusted: () => true, cwd: ".", ...ctx });

test("execution rechecks access and never starts a stale launch contract", async t => {
  const { launch, settings, sent, config, save } = await fixture(t);
  const tool = launch("--system-prompt", "acp");
  for (const ctx of [{ agent: { id: "acp:fixture" } }, { mode: "acp" }, { isProjectTrusted: () => false }]) {
    await assert.rejects(run(tool, undefined, ctx), /unavailable/);
  }
  settings.allowed = ["other"];
  await assert.rejects(run(tool), /unavailable/);
  settings.allowed = ["fastsh"];
  config.mcpServers.fastsh.env = { FASTSH_NO_CACHE: "1" };
  save();
  await assert.rejects(run(tool), /unavailable/);
  assert.deepEqual(sent, []);
});

test("cancelling one initialization waiter leaves the sibling and shared session alive", async t => {
  const { launch, timers, sent, child, reply } = await fixture(t);
  const tool = launch("--mode", "rpc");
  const a = new AbortController(), b = new AbortController();
  const cancelled = assert.rejects(run(tool, a.signal), /Cancelled/);
  const sibling = run(tool, b.signal);
  assert.ok(timers.get(10000).detached);
  a.abort();
  await cancelled;
  assert.equal(getEventListeners(a.signal, "abort").length, 0);
  assert.equal(child.stdin.writable, true);
  assert.deepEqual(sent.map(x => x.method), ["initialize"]);
  reply(sent[0]);
  await tick();
  assert.equal(timers.size, 0);
  assert.deepEqual(sent.map(x => x.method), ["initialize", "notifications/initialized", "tools/call"]);
  reply(sent[2], { content: [] });
  assert.deepEqual((await sibling).content, []);
  assert.equal(getEventListeners(b.signal, "abort").length, 0);

  const c = new AbortController();
  const active = assert.rejects(run(tool, c.signal), /Cancelled/);
  await tick();
  c.abort();
  await active;
  assert.equal(sent[3].method, "tools/call");
  assert.equal(sent[4].method, "notifications/cancelled");
  assert.equal(sent[4].params.requestId, sent[3].id);
});

test("a later initialization timeout is handled even after the only waiter cancelled", async t => {
  const { launch, timers, child, sent } = await fixture(t);
  const controller = new AbortController();
  const cancelled = assert.rejects(run(launch(), controller.signal), /Cancelled/);
  controller.abort();
  await cancelled;
  timers.get(10000).fn();
  await tick();
  assert.ok(!timers.has(10000) && timers.get(900).detached);
  assert.equal(child.stdin.writable, false);
  assert.deepEqual(sent.map(x => x.method), ["initialize"]);
});

test("early child exit rejects initialization and leaves no deadline or kill timer", async t => {
  const { launch, child, timers } = await fixture(t);
  const failed = assert.rejects(run(launch()), /exited/);
  child.exitCode = 1;
  child.emit("close");
  await failed;
  assert.equal(timers.size, 0);
});
