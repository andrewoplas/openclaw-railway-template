#!/usr/bin/env node

import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const STATE_DIR =
  process.env.OPENCLAW_STATE_DIR?.trim() || path.join(os.homedir(), ".openclaw");
const LOG_FILE =
  process.env.OPENCLAW_HOOK_LOG_FILE?.trim() ||
  path.join(STATE_DIR, "logs", "hook-processes.log");
const LOCK_DIR =
  process.env.OPENCLAW_HOOK_LOCK_DIR?.trim() ||
  path.join(STATE_DIR, "state", "hook-locks");
const MAX_CONCURRENCY = Math.max(
  1,
  Number.parseInt(process.env.OPENCLAW_HOOK_MAX_CONCURRENCY || "1", 10) || 1,
);
const LOCK_WAIT_MS = Math.max(
  1000,
  Number.parseInt(process.env.OPENCLAW_HOOK_LOCK_WAIT_MS || "10000", 10) || 10000,
);

function parseArgs(argv) {
  const out = { event: "unknown", relayId: "unknown", timeout: "unknown", command: [] };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--") {
      out.command = argv.slice(i + 1);
      break;
    }
    if (arg === "--event") out.event = argv[++i] || out.event;
    else if (arg === "--relay-id") out.relayId = argv[++i] || out.relayId;
    else if (arg === "--timeout") out.timeout = argv[++i] || out.timeout;
  }
  return out;
}

function readText(file) {
  try {
    return fs.readFileSync(file, "utf8").trim();
  } catch {
    return null;
  }
}

function readProcStatus(pid) {
  const status = readText(`/proc/${pid}/status`);
  if (!status) return {};
  const out = {};
  for (const line of status.split("\n")) {
    const match = line.match(/^([^:]+):\s+(.+)$/);
    if (!match) continue;
    const [, key, value] = match;
    if (key === "Name") out.name = value;
    if (key === "State") out.state = value;
    if (key === "VmRSS") out.rssKb = Number.parseInt(value, 10);
    if (key === "VmHWM") out.hwmKb = Number.parseInt(value, 10);
    if (key === "VmSize") out.vmsizeKb = Number.parseInt(value, 10);
    if (key === "PPid") out.ppid = Number.parseInt(value, 10);
  }
  return out;
}

function readCgroupMemory() {
  const current = Number(readText("/sys/fs/cgroup/memory.current"));
  const peak = Number(readText("/sys/fs/cgroup/memory.peak"));
  return {
    current: Number.isFinite(current) ? current : null,
    peak: Number.isFinite(peak) ? peak : null,
    max: readText("/sys/fs/cgroup/memory.max"),
    events: readText("/sys/fs/cgroup/memory.events"),
  };
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) return "unknown";
  return `${(bytes / 1024 / 1024).toFixed(1)}MiB`;
}

function logLine(record) {
  const line = JSON.stringify({ ts: new Date().toISOString(), ...record });
  try {
    fs.mkdirSync(path.dirname(LOG_FILE), { recursive: true });
    fs.appendFileSync(LOG_FILE, `${line}\n`);
  } catch {}
  console.log(`[hook-wrapper] ${line}`);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function acquireSlot() {
  fs.mkdirSync(LOCK_DIR, { recursive: true });
  const deadline = Date.now() + LOCK_WAIT_MS;
  while (Date.now() < deadline) {
    for (let i = 0; i < MAX_CONCURRENCY; i++) {
      const slot = path.join(LOCK_DIR, `slot-${i}.lock`);
      try {
        fs.mkdirSync(slot);
        fs.writeFileSync(path.join(slot, "pid"), String(process.pid));
        return slot;
      } catch (err) {
        if (err.code !== "EEXIST") throw err;
      }
    }
    await sleep(100);
  }
  return null;
}

function releaseSlot(slot) {
  if (!slot) return;
  try {
    fs.rmSync(slot, { recursive: true, force: true });
  } catch {}
}

const parsed = parseArgs(process.argv.slice(2));
if (parsed.command.length === 0) {
  logLine({ phase: "error", error: "missing command", pid: process.pid, ppid: process.ppid });
  process.exit(127);
}

const queuedAt = Date.now();
const slot = await acquireSlot();
const waitMs = Date.now() - queuedAt;
if (!slot) {
  logLine({
    phase: "lock-timeout",
    pid: process.pid,
    ppid: process.ppid,
    event: parsed.event,
    relayId: parsed.relayId,
    waitMs,
    maxConcurrency: MAX_CONCURRENCY,
  });
  process.exit(124);
}

const [command, ...args] = parsed.command;
const startedAt = Date.now();
let child;
let peakRssKb = 0;
let peakHwmKb = 0;
let peakCgroupCurrent = 0;

try {
  child = childProcess.spawn(command, args, {
    stdio: "inherit",
    env: process.env,
  });
} catch (error) {
  releaseSlot(slot);
  logLine({
    phase: "spawn-error",
    pid: process.pid,
    ppid: process.ppid,
    event: parsed.event,
    relayId: parsed.relayId,
    command: parsed.command,
    error: error.message,
  });
  process.exit(127);
}

logLine({
  phase: "start",
  pid: child.pid,
  wrapperPid: process.pid,
  ppid: process.ppid,
  event: parsed.event,
  relayId: parsed.relayId,
  timeout: parsed.timeout,
  waitMs,
  maxConcurrency: MAX_CONCURRENCY,
  command: parsed.command.join(" "),
  cgroup: readCgroupMemory(),
});

const monitor = setInterval(() => {
  const stat = readProcStatus(child.pid);
  if (stat.rssKb) peakRssKb = Math.max(peakRssKb, stat.rssKb);
  if (stat.hwmKb) peakHwmKb = Math.max(peakHwmKb, stat.hwmKb);
  const cgroup = readCgroupMemory();
  if (cgroup.current) peakCgroupCurrent = Math.max(peakCgroupCurrent, cgroup.current);
}, 100);
monitor.unref?.();

const forwardSignal = (signal) => {
  try {
    child.kill(signal);
  } catch {}
};
process.once("SIGTERM", () => forwardSignal("SIGTERM"));
process.once("SIGINT", () => forwardSignal("SIGINT"));

child.on("error", (error) => {
  clearInterval(monitor);
  releaseSlot(slot);
  logLine({
    phase: "error",
    pid: child.pid,
    wrapperPid: process.pid,
    ppid: process.ppid,
    event: parsed.event,
    relayId: parsed.relayId,
    durationMs: Date.now() - startedAt,
    error: error.message,
  });
  process.exit(127);
});

child.on("exit", (code, signal) => {
  clearInterval(monitor);
  const finalStat = readProcStatus(child.pid);
  releaseSlot(slot);
  logLine({
    phase: "exit",
    pid: child.pid,
    wrapperPid: process.pid,
    ppid: process.ppid,
    event: parsed.event,
    relayId: parsed.relayId,
    durationMs: Date.now() - startedAt,
    code,
    signal,
    peakRss: formatBytes(peakRssKb * 1024),
    peakHwm: formatBytes(peakHwmKb * 1024),
    peakCgroupCurrent: formatBytes(peakCgroupCurrent),
    final: finalStat,
    cgroup: readCgroupMemory(),
  });
  if (signal) process.exit(signal === "SIGKILL" ? 137 : signal === "SIGTERM" ? 143 : 1);
  process.exit(code ?? 0);
});
