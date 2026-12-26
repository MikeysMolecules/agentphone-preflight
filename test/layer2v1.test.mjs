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
  return fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), "apg-l2-"));
}

function run(args) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", timeout: 20000 });
}

function writeRaw(dir, name, text) {
  const p = path.join(dir, name);
  fs.writeFileSync(p, text);
  return p;
}

function writeJson(dir, name, value) {
  return writeRaw(dir, name, JSON.stringify(value));
}

function report(res) {
  try { return JSON.parse(res.stdout); } catch { return { findings: [], raw: res.stdout + res.stderr }; }
}

function codes(res) {
  return report(res).findings.map((f) => f.code);
}

const TS = "1790000000";
const KEY = ["local", "fixture", "key"].join("-");

function messageBody(message = "hello") {
  return {
    event: "agent.message",
    channel: "sms",
    agentId: "agent_123",
    data: { conversationId: "conv_1", from: "+14155550100", to: "+14155550199", message },
  };
}

function customerHook(extra = {}, signedRaw = null) {
  const body = messageBody();
  const raw = signedRaw ?? JSON.stringify(body);
  const sig = "sha256=" + crypto.createHmac("sha256", KEY).update(TS + "." + raw).digest("hex");
  return {
    headers: {
      "X-Webhook-Signature": sig,
      "X-Webhook-Timestamp": TS,
      "X-Webhook-ID": "evt_1",
      "X-Webhook-Event": "agent.message",
    },
    rawBody: raw,
    body,
    secret: KEY,
    now: 1790000000,
    url: "https://hooks.example.com/agentphone",
    ...extra,
  };
}

function standardHook(extra = {}, signedRaw = null) {
  const body = messageBody();
  const raw = signedRaw ?? JSON.stringify(body);
  const id = "msg_1";
  const b64 = Buffer.from("fixture-verification-key").toString("base64");
  const secret = "whsec_" + b64;
  const sig = "v1," + crypto.createHmac("sha256", Buffer.from(b64, "base64")).update(id + "." + TS + "." + raw).digest("base64");
  return {
    headers: { "webhook-signature": sig, "webhook-id": id, "webhook-timestamp": TS },
    rawBody: raw,
    body,
    secret,
    now: 1790000000,
    url: "https://hooks.example.com/agentphone",
    ...extra,
  };
}

function check(dir, name, doc) {
  return run([writeJson(dir, name, doc), "--json"]);
}

test("baseline signed customer and standard webhooks pass", () => {
  const dir = tmpdir();
  assert.equal(check(dir, "c.json", customerHook()).status, 0);
  assert.equal(check(dir, "s.json", standardHook()).status, 0);
});

test("APG-01 JSON null document is blocked", () => {
  const dir = tmpdir();
  const res = run([writeRaw(dir, "null.json", "null"), "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.ok(codes(res).includes("APG001"));
  assert.match(res.stdout, /document is null/);
});

test("APG-02 non array webhooks and callReceipts are blocked", () => {
  const dir = tmpdir();
  const base = () => JSON.parse(fs.readFileSync(passFixture, "utf8"));
  const unsigned = { headers: {}, body: messageBody() };
  const cases = [
    ["webhooks", { a: unsigned }],
    ["webhooks", "nope"],
    ["webhooks", null],
    ["callReceipts", { a: { id: "" } }],
    ["callReceipts", null],
    ["callReceipts", 7],
  ];
  cases.forEach(([key, value], i) => {
    const doc = base();
    doc[key] = value;
    const res = check(dir, "w" + i + ".json", doc);
    assert.equal(res.status, 2, key + " " + JSON.stringify(value) + " " + res.stdout);
    assert.match(res.stdout, new RegExp(key + " must be an array"));
  });
  const ok = base();
  ok.webhooks = [customerHook()];
  assert.equal(check(dir, "okarr.json", ok).status, 0);
});

test("APG-03 rawBody and body must be the same JSON", () => {
  const dir = tmpdir();
  const tampered = messageBody("TAMPERED");
  let res = check(dir, "a.json", customerHook({ body: tampered }));
  assert.equal(res.status, 2, res.stdout);
  assert.match(res.stdout, /rawBody and body differ/);
  res = check(dir, "b.json", customerHook({ body: JSON.stringify(tampered) }));
  assert.equal(res.status, 2, res.stdout);
  res = check(dir, "c.json", standardHook({ body: tampered }));
  assert.equal(res.status, 2, res.stdout);
  const thin = JSON.stringify({ event: "agent.message" });
  res = check(dir, "d.json", customerHook({ body: messageBody() }, thin));
  assert.equal(res.status, 2, res.stdout);
  assert.match(res.stdout, /rawBody and body differ/);
  // Same value with different key order and whitespace still passes.
  const body = messageBody();
  const reordered = JSON.stringify({ data: body.data, agentId: body.agentId, channel: body.channel, event: body.event }, null, 1);
  res = check(dir, "e.json", customerHook({ body }, reordered));
  assert.equal(res.status, 0, res.stdout);
  res = check(dir, "f.json", customerHook({ body: JSON.stringify(body) }));
  assert.equal(res.status, 0, res.stdout);
});

test("APG-04 mapped, private, and trailing dot callback hosts are blocked", () => {
  const dir = tmpdir();
  const bad = [
    "https://[::ffff:127.0.0.1]/cb",
    "https://[::ffff:7f00:1]/cb",
    "https://[::ffff:10.0.0.1]/cb",
    "https://[::ffff:169.254.169.254]/cb",
    "https://[::ffff:a9fe:a9fe]/cb",
    "https://[fd00::1]/cb",
    "https://[fe80::1]/cb",
    "https://[::]/cb",
    "https://[::1]/cb",
    "https://[64:ff9b::7f00:1]/cb",
    "https://[64:ff9b::a9fe:a9fe]/cb",
    "https://localhost./cb",
    "https://metadata.google.internal./cb",
    "https://100.64.0.1/cb",
    "https://100.127.255.254/cb",
    "https://127.0.0.2/cb",
    "https://[::ffff:100.64.0.1]/cb",
    "https://hooks.example.internal./cb",
  ];
  bad.forEach((url, i) => {
    const res = check(dir, "u" + i + ".json", customerHook({ url }));
    assert.equal(res.status, 2, url + " " + res.stdout);
    assert.ok(codes(res).includes("APG045"), url);
  });
  for (const url of ["https://hooks.example.com/agentphone", "https://hooks.example.com./cb", "https://[2606:4700::1111]/cb", "https://8.8.8.8/cb", "https://100.63.255.255/cb", "https://100.128.0.1/cb"]) {
    const res = check(dir, "good.json", customerHook({ url }));
    assert.equal(res.status, 0, url + " " + res.stdout);
  }
});

test("APG-05 redaction words do not hide secrets, emails, or phones", () => {
  const dir = tmpdir();
  const key = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2";
  const withTranscript = (text) => {
    const doc = JSON.parse(fs.readFileSync(passFixture, "utf8"));
    doc.callReceipt.transcripts[0].transcript = text;
    return doc;
  };
  const cases = [
    ["redacted key " + key, "APG040"],
    ["*** key " + key, "APG040"],
    ["[masked] key " + key, "APG040"],
    ["redacted mail jane.doe@example.com", "APG041"],
    ["*** mail jane.doe@example.com", "APG041"],
    ["redacted call +1 415 555 0142", "APG043"],
    ["*** call +1 415 555 0142", "APG043"],
  ];
  cases.forEach(([text, code], i) => {
    const res = check(dir, "r" + i + ".json", withTranscript(text));
    assert.equal(res.status, 2, text + " " + res.stdout);
    assert.ok(codes(res).includes(code), text + " " + res.stdout);
  });
  for (const text of ["key [redacted]", "call ***", "mail redacted", "[masked]"]) {
    const res = check(dir, "clean.json", withTranscript(text));
    assert.equal(res.status, 0, text + " " + res.stdout);
  }
});

test("APG-06 missing now blocks the replay window check", () => {
  const dir = tmpdir();
  for (const [i, mutate] of [
    (h) => { delete h.now; },
    (h) => { h.now = ""; },
    (h) => { h.now = null; },
  ].entries()) {
    const h = customerHook();
    mutate(h);
    const res = check(dir, "n" + i + ".json", h);
    assert.equal(res.status, 2, res.stdout);
    assert.match(res.stdout, /now is missing/);
  }
  const s = standardHook();
  delete s.now;
  const res = check(dir, "ns.json", s);
  assert.equal(res.status, 2, res.stdout);
  assert.match(res.stdout, /now is missing/);
});

test("APG-07 case variant duplicate headers with different values are blocked", () => {
  const dir = tmpdir();
  const good = customerHook();
  const sig = good.headers["X-Webhook-Signature"];
  const text = JSON.stringify(good).replace(
    '"X-Webhook-Signature":"' + sig + '"',
    '"X-Webhook-Signature":"sha256=' + "0".repeat(64) + '","x-webhook-signature":"' + sig + '"',
  );
  assert.notEqual(text, JSON.stringify(good));
  let res = run([writeRaw(dir, "dup.json", text), "--json"]);
  assert.equal(res.status, 2, res.stdout);
  assert.match(res.stdout, /conflicting duplicate headers/);
  const same = JSON.stringify(good).replace(
    '"X-Webhook-Signature":"' + sig + '"',
    '"X-Webhook-Signature":"' + sig + '","x-webhook-signature":"' + sig + '"',
  );
  res = run([writeRaw(dir, "same.json", same), "--json"]);
  assert.equal(res.status, 0, res.stdout);
});

test("APG-08 secret shaped tool names and options are not echoed", () => {
  const dir = tmpdir();
  const token = "sk-" + "Z9y8X7w6V5u4T3s2R1q0P9o8";
  const res = check(dir, "tool.json", [{ name: token, inputSchema: { type: "object" } }]);
  assert.equal(res.status, 2, res.stdout);
  assert.ok(codes(res).includes("APG025"));
  assert.equal(res.stdout.includes(token), false, res.stdout);
  assert.match(res.stdout, /<redacted>/);
  const opt = "--ghp_" + "a".repeat(36);
  const bad = run([opt, passFixture]);
  assert.equal(bad.status, 1);
  assert.equal((bad.stdout + bad.stderr).includes("ghp_"), false, bad.stdout + bad.stderr);
});

test("APG-09 directory scan includes uppercase JSON extensions", () => {
  const dir = tmpdir();
  fs.copyFileSync(passFixture, path.join(dir, "pass.json"));
  fs.writeFileSync(path.join(dir, "evil.JSON"), "{not json");
  let res = run([dir, "--json"]);
  assert.equal(res.status, 2, res.stdout + res.stderr);
  assert.equal(report(res).files_checked, 2);
  const only = tmpdir();
  fs.copyFileSync(passFixture, path.join(only, "only.JSON"));
  res = run([only, "--json"]);
  assert.equal(res.status, 0, res.stdout + res.stderr);
});

test("APG-10 empty top level tool array is blocked", () => {
  const dir = tmpdir();
  const res = run([writeRaw(dir, "empty.json", "[]"), "--json"]);
  assert.equal(res.status, 2, res.stdout);
  assert.match(res.stdout, /no tool definitions/);
});
