import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const cli = path.join(root, "bin", "agentphone-preflight.mjs");
const passFixture = path.join(root, "fixtures", "pass-bundle.json");

function tmpdir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "apg-"));
}

function run(args, opts = {}) {
  return spawnSync(process.execPath, [cli, ...args], {
    encoding: "utf8",
    env: { ...process.env, ...(opts.env || {}) },
    timeout: 20000,
  });
}

function writeJson(dir, name, value) {
  const p = path.join(dir, name);
  fs.writeFileSync(p, typeof value === "string" ? value : JSON.stringify(value));
  return p;
}

test("pass fixture exits 0", () => {
  const res = run([passFixture, "--json"]);
  assert.equal(res.status, 0, res.stdout + res.stderr);
  const report = JSON.parse(res.stdout);
  assert.equal(report.verdict, "PASS");
  assert.equal(report.findings.length, 0);
});

test("help and version exit 0", () => {
  assert.equal(run(["--help"]).status, 0);
  assert.equal(run(["--version"]).status, 0);
});

test("missing path is usage error", () => {
  const res = run([]);
  assert.equal(res.status, 1);
});

test("unknown flag is usage error", () => {
  const res = run(["--definitely-not-a-flag", passFixture]);
  assert.equal(res.status, 1);
});

test("malformed JSON is blocked", () => {
  const dir = tmpdir();
  const p = writeJson(dir, "bad.json", "{not json");
  const res = run([p, "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.match(res.stdout, /malformed JSON/);
});

test("missing call id is blocked", () => {
  const dir = tmpdir();
  const p = writeJson(dir, "call.json", {
    id: "",
    fromNumber: "+14155550100",
    toNumber: "+14155550199",
    direction: "outbound",
    status: "completed",
    startedAt: "2026-12-21T15:00:00Z",
    endedAt: "2026-12-21T15:02:00Z",
    endReason: "completed",
    recordingAvailable: true,
    transcripts: [{ transcript: "hi", response: "hello" }],
  });
  const res = run([p, "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.match(res.stdout, /missing call id/);
});

test("unsigned webhook is blocked", () => {
  const dir = tmpdir();
  const body = {
    event: "agent.message",
    channel: "sms",
    agentId: "agent_123",
    data: { conversationId: "conv_1", from: "+14155550100", to: "+14155550199", message: "hello" },
  };
  const p = writeJson(dir, "hook.json", {
    headers: {
      "X-Webhook-Timestamp": "1790000000",
      "X-Webhook-ID": "evt_1",
      "X-Webhook-Event": "agent.message",
    },
    body,
    now: 1790000000,
    url: "https://hooks.example.com/agentphone",
  });
  const res = run([p, "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.match(res.stdout, /unsigned webhook/);
});

test("signed customer webhook passes when secret matches", () => {
  const dir = tmpdir();
  const body = {
    event: "agent.message",
    channel: "sms",
    agentId: "agent_123",
    data: { conversationId: "conv_1", from: "+14155550100", to: "+14155550199", message: "hello" },
  };
  const raw = JSON.stringify(body);
  const ts = "1790000000";
  const signingKey = "whsec_" + Buffer.from("fixture-verification-key").toString("base64");
  const sig = "sha256=" + crypto.createHmac("sha256", signingKey).update(ts + "." + raw).digest("hex");
  const p = writeJson(dir, "hook.json", {
    headers: {
      "X-Webhook-Signature": sig,
      "X-Webhook-Timestamp": ts,
      "X-Webhook-ID": "evt_1",
      "X-Webhook-Event": "agent.message",
    },
    rawBody: raw,
    body,
    secret: signingKey,
    now: 1790000000,
    url: "https://hooks.example.com/agentphone",
  });
  const res = run([p, "--json"]);
  assert.equal(res.status, 0, res.stdout + res.stderr);
});

test("unsafe callback URL is blocked", () => {
  const dir = tmpdir();
  const body = {
    event: "agent.message",
    channel: "sms",
    agentId: "agent_123",
    data: { conversationId: "conv_1", from: "+14155550100", to: "+14155550199", message: "hello" },
  };
  const raw = JSON.stringify(body);
  const ts = "1790000000";
  const signingKey = ["local", "fixture", "key"].join("-");
  const sig = "sha256=" + crypto.createHmac("sha256", signingKey).update(ts + "." + raw).digest("hex");
  const p = writeJson(dir, "hook.json", {
    headers: {
      "x-webhook-signature": sig,
      "x-webhook-timestamp": ts,
      "x-webhook-id": "evt_1",
      "x-webhook-event": "agent.message",
    },
    rawBody: raw,
    body,
    secret: signingKey,
    now: 1790000000,
    url: "http://127.0.0.1/callback",
  });
  const res = run([p, "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.match(res.stdout, /https|loopback/);
});

test("missing transcript and recording fields are blocked", () => {
  const dir = tmpdir();
  const p = writeJson(dir, "call.json", {
    id: "call_9",
    fromNumber: "+14155550100",
    toNumber: "+14155550199",
    direction: "inbound",
    status: "completed",
    startedAt: "2026-12-21T15:00:00Z",
    endedAt: "2026-12-21T15:02:00Z",
  });
  const res = run([p, "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.match(res.stdout, /transcript/);
  assert.match(res.stdout, /recordingAvailable/);
  assert.match(res.stdout, /disposition/);
});

test("call event id mismatch is blocked", () => {
  const dir = tmpdir();
  const base = JSON.parse(fs.readFileSync(passFixture, "utf8"));
  const body = {
    event: "agent.call_ended",
    data: { id: "call_other", transcript: [{ transcript: "hi" }], summary: "done" },
  };
  const raw = JSON.stringify(body);
  const ts = "1790000000";
  const signingKey = ["local", "fixture", "key"].join("-");
  const sig = "sha256=" + crypto.createHmac("sha256", signingKey).update(ts + "." + raw).digest("hex");
  base.webhook = {
    headers: {
      "X-Webhook-Signature": sig,
      "X-Webhook-Timestamp": ts,
      "X-Webhook-ID": "evt_2",
      "X-Webhook-Event": "agent.call_ended",
    },
    rawBody: raw,
    body,
    secret: signingKey,
    now: 1790000000,
    url: "https://hooks.example.com/agentphone",
  };
  const p = writeJson(dir, "bundle.json", base);
  const res = run([p, "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.match(res.stdout, /does not match/);
});

test("anonymous MCP fallback is blocked", () => {
  const dir = tmpdir();
  const p = writeJson(dir, "mcp.json", {
    mcpServers: {
      agentphone: {
        command: "npx",
        args: ["-y", "agentphone-mcp"],
        env: { AGENTPHONE_API_KEY: "your_api_key_here", AGENTPHONE_ALLOW_ANONYMOUS: "true" },
      },
    },
  });
  const res = run([p, "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.match(res.stdout, /ANONYMOUS/);
});
