#!/usr/bin/env node
import { runGate, formatHuman, clean, VERSION, IoError } from "../src/gate.mjs";

function onPipeError(err) {
  if (err && err.code === "EPIPE") return;
  process.exitCode = 1;
}
process.stdout.on("error", onPipeError);
process.stderr.on("error", onPipeError);

function usage() {
  return [
    "agentphone-preflight " + VERSION,
    "Usage: agentphone-preflight <path> [--json]",
    "",
    "Offline check of local AgentPhone MCP config, tool definitions, webhook deliveries, and call receipts.",
    "Reads local files only and never contacts a server.",
    "",
    "Exit codes: 0 PASS, 2 BLOCKED, 1 usage or IO error.",
    "",
  ].join("\n");
}

function safeOption(arg) {
  const text = String(arg);
  if (/whsec_|Bearer\s|sk-|AKIA|ASIA|gh[pousr]_|xox[baprs]-|PRIVATE KEY/i.test(text)) return "<redacted>";
  return text;
}

const args = process.argv.slice(2);
let json = false;
let target = null;
let stop = false;
let endOpts = false;

function failUsage(message) {
  process.exitCode = 1;
  const text = "agentphone-preflight: " + clean(message) + "\n";
  if (json || args.includes("--json")) {
    process.stdout.write(clean(JSON.stringify({
      tool: "agentphone-preflight",
      version: VERSION,
      error: clean(message),
      exit_code: 1,
      verdict: "ERROR",
    })) + "\n");
  } else {
    process.stderr.write(text);
  }
  stop = true;
}

for (let i = 0; i < args.length && !stop; i++) {
  const arg = args[i];
  if (!endOpts && arg === "--") {
    endOpts = true;
    continue;
  }
  if (!endOpts && (arg === "--help" || arg === "-h")) {
    process.exitCode = 0;
    process.stdout.write(usage());
    stop = true;
  } else if (!endOpts && (arg === "--version" || arg === "-v")) {
    process.exitCode = 0;
    process.stdout.write(VERSION + "\n");
    stop = true;
  } else if (!endOpts && arg === "--json") {
    json = true;
  } else if (!endOpts && arg.startsWith("-")) {
    failUsage("unknown option " + safeOption(arg));
  } else if (target === null) {
    target = arg;
  } else {
    failUsage("only one path is accepted");
  }
}

if (!stop) {
  if (target === null) {
    failUsage("missing path");
  } else if (target.includes("\0")) {
    failUsage("path contains a NUL byte");
  } else {
    try {
      const report = runGate(target);
      process.exitCode = report.exit_code;
      const out = json ? JSON.stringify(report, null, 2) + "\n" : formatHuman(report);
      process.stdout.write(cleanReport(out, json));
    } catch (err) {
      const message = err instanceof IoError ? err.message : (err && err.message ? err.message : "read failed");
      process.exitCode = 1;
      if (json) {
        process.stdout.write(clean(JSON.stringify({
          tool: "agentphone-preflight",
          version: VERSION,
          error: clean(message),
          exit_code: 1,
          verdict: "ERROR",
        })) + "\n");
      } else {
        process.stderr.write("agentphone-preflight: " + clean(message) + "\n");
      }
    }
  }
}

function cleanReport(text, isJson) {
  if (!isJson) return text;
  return text.replace(/[\u007f-\u009f\u061c\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2069\ufeff]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}
