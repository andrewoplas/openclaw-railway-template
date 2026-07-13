#!/usr/bin/env node

import fs from "node:fs";
import path from "node:path";
import childProcess from "node:child_process";

function resolveOpenClawRoot() {
  const candidates = [
    process.env.OPENCLAW_PACKAGE_ROOT?.trim(),
    "/usr/local/lib/node_modules/openclaw",
  ].filter(Boolean);
  try {
    const npmRoot = childProcess.execFileSync("npm", ["root", "-g"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    if (npmRoot) candidates.push(path.join(npmRoot, "openclaw"));
  } catch {}
  for (const candidate of candidates) {
    if (fs.existsSync(path.join(candidate, "package.json"))) return candidate;
  }
  throw new Error("Could not resolve global openclaw package root");
}

const openclawRoot = resolveOpenClawRoot();
const relayFile = path.join(openclawRoot, "dist", "native-hook-relay-BqNuR7H8.js");

let source = fs.readFileSync(relayFile, "utf8");

if (source.includes("OPENCLAW_HOOK_WRAPPER_PATH")) {
  console.log(`[patch-openclaw-native-hooks] already patched: ${relayFile}`);
  process.exit(0);
}

const target = `\treturn shellQuoteArgs([
\t\t...resolveNativeHookRelayNicePrefix(params.nice),
\t\t...argv,
\t\t"hooks",
\t\t"relay",
\t\t"--provider",
\t\tparams.provider,
\t\t"--relay-id",
\t\tparams.relayId,
\t\t...params.generation ? ["--generation", params.generation] : [],
\t\t"--event",
\t\tparams.event,
\t\t...params.event === "pre_tool_use" && params.preToolUseUnavailable ? ["--pre-tool-use-unavailable", params.preToolUseUnavailable] : [],
\t\t"--timeout",
\t\tString(timeoutMs)
\t]);`;

const replacement = `\tconst hookCommand = [
\t\t...resolveNativeHookRelayNicePrefix(params.nice),
\t\t...argv,
\t\t"hooks",
\t\t"relay",
\t\t"--provider",
\t\tparams.provider,
\t\t"--relay-id",
\t\tparams.relayId,
\t\t...params.generation ? ["--generation", params.generation] : [],
\t\t"--event",
\t\tparams.event,
\t\t...params.event === "pre_tool_use" && params.preToolUseUnavailable ? ["--pre-tool-use-unavailable", params.preToolUseUnavailable] : [],
\t\t"--timeout",
\t\tString(timeoutMs)
\t];
\tconst hookWrapper = process.env.OPENCLAW_HOOK_WRAPPER_PATH?.trim();
\tif (hookWrapper) return shellQuoteArgs([
\t\tprocess.execPath,
\t\thookWrapper,
\t\t"--event",
\t\tparams.event,
\t\t"--relay-id",
\t\tparams.relayId,
\t\t"--timeout",
\t\tString(timeoutMs),
\t\t"--",
\t\t...hookCommand
\t]);
\treturn shellQuoteArgs(hookCommand);`;

if (!source.includes(target)) {
  throw new Error(`Could not find native hook command block in ${relayFile}`);
}

source = source.replace(target, replacement);
fs.writeFileSync(relayFile, source);
console.log(`[patch-openclaw-native-hooks] patched: ${relayFile}`);
