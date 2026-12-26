import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const cli = path.join(root, "bin", "agentphone-preflight.mjs");
const passFixture = path.join(root, "fixtures", "pass-bundle.json");

function tmpdir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "apg-adv-"));
}

function run(args) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", timeout: 20000 });
}

test("oversized input fails closed", () => {
  const dir = tmpdir();
  const p = path.join(dir, "big.json");
  fs.writeFileSync(p, "{\"pad\":\"" + "a".repeat(1_000_050) + "\"}");
  const res = run([p]);
  assert.equal(res.status, 1, res.stdout + res.stderr);
  assert.match(res.stderr, /byte cap/);
});

test("symlink is rejected", () => {
  const dir = tmpdir();
  const link = path.join(dir, "link.json");
  fs.symlinkSync(passFixture, link);
  const res = run([link]);
  assert.equal(res.status, 1, res.stdout + res.stderr);
  assert.match(res.stderr, /symlink/);
});

test("symlink directory component is rejected", () => {
  const dir = tmpdir();
  const real = path.join(dir, "real");
  fs.mkdirSync(real);
  fs.copyFileSync(passFixture, path.join(real, "pass.json"));
  const link = path.join(dir, "alias");
  fs.symlinkSync(real, link);
  const res = run([path.join(link, "pass.json")]);
  assert.equal(res.status, 1, res.stdout + res.stderr);
  assert.match(res.stderr, /symlink/);
});

test("hardlink is rejected", () => {
  const dir = tmpdir();
  const a = path.join(dir, "a.json");
  const b = path.join(dir, "b.json");
  fs.copyFileSync(passFixture, a);
  fs.linkSync(a, b);
  const res = run([a]);
  assert.equal(res.status, 1, res.stdout + res.stderr);
  assert.match(res.stderr, /hardlink/);
});

test("unreadable mode 000 fails closed", () => {
  const dir = tmpdir();
  const p = path.join(dir, "locked.json");
  fs.copyFileSync(passFixture, p);
  fs.chmodSync(p, 0o000);
  const res = run([p]);
  fs.chmodSync(p, 0o644);
  assert.equal(res.status, 1, res.stdout + res.stderr);
  assert.match(res.stderr, /unreadable/);
});

test("ANSI escape in filename is stripped from output", () => {
  const dir = tmpdir();
  const p = path.join(dir, "bad\u001b[31mname.json");
  fs.writeFileSync(p, "{");
  const res = run([p]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.equal(res.stdout.includes("\u001b"), false);
  assert.equal(res.stderr.includes("\u001b"), false);
  assert.match(res.stdout + res.stderr, /\\u001b/);
});

test("prototype pollution keys are blocked and do not pollute", () => {
  const dir = tmpdir();
  const p = path.join(dir, "proto.json");
  fs.writeFileSync(p, '{"__proto__": {"polluted": true}, "mcpServers": {"agentphone": {"command": "npx", "args": ["-y", "agentphone-mcp"], "env": {"AGENTPHONE_API_KEY": "your_api_key_here"}}}}');
  const res = run([p, "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.match(res.stdout, /prototype pollution/);
  assert.equal({}.polluted, undefined);
});

test("CLI flag injection as path is not treated as option after separator", () => {
  const dir = tmpdir();
  const p = path.join(dir, "--json");
  fs.copyFileSync(passFixture, p);
  const res = run(["--", p]);
  assert.equal(res.status, 0, res.stdout + res.stderr);
});

test("unknown option that looks like injection exits 1", () => {
  const res = run(["--json;touch", passFixture]);
  assert.equal(res.status, 1);
});

test("deep JSON is blocked", () => {
  const dir = tmpdir();
  const p = path.join(dir, "deep.json");
  fs.writeFileSync(p, "[".repeat(80) + "0" + "]".repeat(80));
  const res = run([p, "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.match(res.stdout, /depth cap/);
});

test("source has no network, shell, or eval", () => {
  const files = ["src/gate.mjs", "bin/agentphone-preflight.mjs"].map((f) => fs.readFileSync(path.join(root, f), "utf8")).join("\n");
  for (const needle of ["node:net", "node:http", "node:https", "node:dgram", "node:dns", "node:tls", "node:child_process", "child_process", "eval(", "new Function"]) {
    assert.equal(files.includes(needle), false, needle);
  }
});

test("network blocked runtime still passes local fixture", () => {
  const res = spawnSync(process.execPath, [cli, passFixture], {
    encoding: "utf8",
    timeout: 20000,
    env: { ...process.env, NODE_OPTIONS: "" },
  });
  assert.equal(res.status, 0, res.stdout + res.stderr);
});

test("duplicate keys are blocked", () => {
  const dir = tmpdir();
  const p = path.join(dir, "dup.json");
  fs.writeFileSync(p, '{"id":"call_1","id":"call_2","status":"completed","direction":"outbound","fromNumber":"+14155550100","toNumber":"+14155550199","startedAt":"2026-12-21T15:00:00Z"}');
  const res = run([p, "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.match(res.stdout, /duplicate JSON keys/);
});

test("dot dot tool id is blocked", () => {
  const dir = tmpdir();
  const p = path.join(dir, "call.json");
  fs.writeFileSync(p, JSON.stringify({
    kind: "agentphone-preflight",
    toolCalls: [{ name: "attach_number", arguments: { agent_id: "..", number_id: "num_1" } }],
  }));
  const res = run([p, "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.match(res.stdout, /dot dot/);
});
