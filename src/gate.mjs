import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

export const VERSION = "0.1.0";
export const MAX_FILE_BYTES = 1_000_000;
export const MAX_FILES = 400;
export const MAX_DIR_DEPTH = 12;
export const MAX_JSON_DEPTH = 64;
export const MAX_FINDINGS = 1000;
export const MAX_STRING = 20000;

const KNOWN_TOOLS = new Set([
  "account_overview", "get_usage", "list_sub_accounts",
  "list_numbers", "buy_number",
  "send_message", "check_capabilities", "check_readiness", "get_messages",
  "list_conversations", "get_conversation", "get_conversation_messages", "update_conversation",
  "list_contacts", "manage_contact",
  "list_calls", "get_call", "end_call", "make_call", "make_conversation_call",
  "list_agents", "create_agent", "update_agent", "delete_agent", "get_agent",
  "attach_number", "detach_number", "list_voices",
  "get_webhook", "set_webhook", "update_webhook", "delete_webhook", "test_webhook",
  "list_webhook_event_types", "list_webhook_deliveries",
  "watch_messages",
]);

const CONFIRM_TOOLS = new Set([
  "buy_number", "send_message", "make_call", "make_conversation_call", "manage_contact", "release_number",
]);

const KNOWN_EVENTS = new Set([
  "agent.message", "agent.call_started", "agent.call_ended", "agent.reaction",
  "agent.contact_shared", "number.released", "agent.message_failed",
  "agent.message_delivered", "agent.message_read",
]);

const CHANNELS = new Set(["sms", "mms", "imessage", "rcs", "whatsapp", "amb", "voice"]);
const CALL_STATUSES = new Set(["ringing", "in-progress", "in_progress", "completed", "failed", "ending"]);
const TERMINAL = new Set(["completed", "failed"]);
const PHONE_FIELDS = new Set([
  "from", "to", "fromNumber", "toNumber", "participant", "phoneNumber", "from_number", "to_number",
]);

const SECRET_RES = [
  /\bwhsec_[A-Za-z0-9+/=]{8,}/,
  /\bBearer\s+[A-Za-z0-9._\-]{16,}/i,
  /\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}/,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/,
];

const EMAIL_RE = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i;
const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/;
const PHONE_RE = /\+?\d[\d\s().-]{8,}\d/;
const REDACTED_RE = /\[(?:redacted|masked)\]|\*{3,}|redacted/i;

export function clean(value) {
  const text = String(value ?? "");
  let out = "";
  for (const ch of text) {
    const c = ch.codePointAt(0);
    const bad =
      c <= 0x08 || c === 0x0b || c === 0x0c || (c >= 0x0e && c <= 0x1f) ||
      (c >= 0x7f && c <= 0x9f) ||
      c === 0x061c || (c >= 0x200b && c <= 0x200f) ||
      c === 0x2028 || c === 0x2029 ||
      (c >= 0x202a && c <= 0x202e) ||
      (c >= 0x2060 && c <= 0x2069) ||
      c === 0xfeff;
    if (ch === "\n" || ch === "\r" || ch === "\t") {
      out += "\\u" + c.toString(16).padStart(4, "0");
    } else if (bad) {
      out += "\\u" + c.toString(16).padStart(4, "0");
    } else {
      out += ch;
    }
  }
  return out;
}

function finding(list, code, file, message) {
  if (list.length >= MAX_FINDINGS) {
    list.truncated = true;
    return;
  }
  list.push({ code, file: clean(file), message: clean(message) });
}

class IoError extends Error {
  constructor(message) {
    super(message);
    this.name = "IoError";
  }
}

function isInside(root, candidate) {
  const rel = path.relative(root, candidate);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function rejectSymlinkComponents(absPath) {
  const parsed = path.parse(absPath);
  const parts = absPath.slice(parsed.root.length).split(path.sep).filter(Boolean);
  let cur = parsed.root;
  for (const part of parts) {
    if (part === "..") throw new IoError("path traversal is not allowed");
    cur = path.join(cur, part);
    let st;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      throw new IoError("unreadable path: " + (err && err.code ? err.code : "error"));
    }
    if (st.isSymbolicLink()) throw new IoError("symlink rejected");
  }
}

function openRegular(absPath) {
  rejectSymlinkComponents(absPath);
  let lst;
  try {
    lst = fs.lstatSync(absPath);
  } catch (err) {
    throw new IoError("unreadable path: " + (err && err.code ? err.code : "error"));
  }
  if (lst.isSymbolicLink()) throw new IoError("symlink rejected");
  if (!lst.isFile()) throw new IoError("not a regular file");
  if (lst.nlink > 1) throw new IoError("hardlink rejected");
  if ((lst.mode & 0o444) === 0) throw new IoError("unreadable file");
  if (lst.size > MAX_FILE_BYTES) throw new IoError("file exceeds byte cap");

  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
  let fd;
  try {
    fd = fs.openSync(absPath, flags);
  } catch (err) {
    throw new IoError("unreadable file: " + (err && err.code ? err.code : "error"));
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new IoError("not a regular file");
    if (st.nlink > 1) throw new IoError("hardlink rejected");
    if (st.dev !== lst.dev || st.ino !== lst.ino) throw new IoError("file changed while opening");
    if ((st.mode & 0o444) === 0) throw new IoError("unreadable file");
    if (st.size > MAX_FILE_BYTES) throw new IoError("file exceeds byte cap");
    const buf = Buffer.alloc(Math.min(st.size + 1, MAX_FILE_BYTES + 1));
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    if (n > MAX_FILE_BYTES) throw new IoError("file exceeds byte cap");
    return buf.subarray(0, n);
  } finally {
    fs.closeSync(fd);
  }
}

function nestingDepth(text) {
  let depth = 0;
  let max = 0;
  let inStr = false;
  let esc = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inStr) {
      if (esc) esc = false;
      else if (ch === "\\") esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') inStr = true;
    else if (ch === "{" || ch === "[") {
      depth++;
      if (depth > max) max = depth;
      if (max > MAX_JSON_DEPTH) return max;
    } else if (ch === "}" || ch === "]") {
      depth--;
    }
  }
  return max;
}

function hasDuplicateKeys(text) {
  const stack = [];
  let i = 0;
  const n = text.length;
  function skipWs() {
    while (i < n && (text[i] === " " || text[i] === "\n" || text[i] === "\r" || text[i] === "\t")) i++;
  }
  function readString() {
    if (text[i] !== '"') return null;
    i++;
    let out = "";
    while (i < n) {
      const ch = text[i++];
      if (ch === '"') return out;
      if (ch === "\\") {
        const e = text[i++];
        if (e === "u") {
          const hex = text.slice(i, i + 4);
          i += 4;
          out += String.fromCharCode(parseInt(hex, 16));
        } else {
          const map = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
          out += map[e] ?? e;
        }
      } else out += ch;
    }
    return out;
  }
  skipWs();
  while (i < n) {
    skipWs();
    const ch = text[i];
    if (ch === "{") {
      stack.push(Object.create(null));
      i++;
      skipWs();
      if (text[i] === "}") {
        stack.pop();
        i++;
      }
      continue;
    }
    if (ch === "[") {
      stack.push(null);
      i++;
      continue;
    }
    if (ch === "}" || ch === "]") {
      stack.pop();
      i++;
      continue;
    }
    if (ch === '"') {
      const start = i;
      const value = readString();
      skipWs();
      if (text[i] === ":") {
        const top = stack[stack.length - 1];
        if (top && typeof top === "object") {
          if (Object.prototype.hasOwnProperty.call(top, value)) return true;
          top[value] = true;
        }
        i++;
        continue;
      }
      void start;
      continue;
    }
    i++;
  }
  return false;
}

function nullProto(value, depth = 0) {
  if (depth > MAX_JSON_DEPTH) return value;
  if (Array.isArray(value)) return value.map((v) => nullProto(v, depth + 1));
  if (value && typeof value === "object") {
    const out = Object.create(null);
    for (const key of Object.keys(value)) {
      out[key] = nullProto(value[key], depth + 1);
    }
    return out;
  }
  return value;
}

function own(obj, key) {
  return obj && typeof obj === "object" && Object.prototype.hasOwnProperty.call(obj, key);
}

function headerMap(headers) {
  const out = Object.create(null);
  if (!headers || typeof headers !== "object" || Array.isArray(headers)) return out;
  for (const key of Object.keys(headers)) {
    out[String(key).toLowerCase()] = headers[key];
  }
  return out;
}

function looksSecret(text) {
  if (typeof text !== "string") return false;
  if (REDACTED_RE.test(text) && !/whsec_[A-Za-z0-9+/=]{8,}/.test(text)) return false;
  return SECRET_RES.some((re) => re.test(text));
}

function scanSensitive(value, file, findings, keyPath, depth, parent) {
  if (depth > MAX_JSON_DEPTH) {
    finding(findings, "APG090", file, "value nesting exceeds depth cap");
    return;
  }
  if (typeof value === "string") {
    if (value.length > MAX_STRING) {
      finding(findings, "APG091", file, "string exceeds length cap at " + keyPath);
      return;
    }
    const leafForSecret = keyPath.split(".").pop() || "";
    const verificationSlot = leafForSecret === "secret" && parent && typeof parent === "object" && Object.prototype.hasOwnProperty.call(parent, "headers");
    if (!verificationSlot && looksSecret(value)) finding(findings, "APG040", file, "unredacted secret shaped value at " + keyPath);
    const leaf = keyPath.split(".").pop() || "";
    if (EMAIL_RE.test(value) && !REDACTED_RE.test(value)) finding(findings, "APG041", file, "unredacted email at " + keyPath);
    if (SSN_RE.test(value)) finding(findings, "APG042", file, "unredacted government id shaped value at " + keyPath);
    if (!PHONE_FIELDS.has(leaf) && PHONE_RE.test(value) && !REDACTED_RE.test(value) && /(?:^|\.)(?:transcript|message|summary|content|response|notes)$/i.test(leaf)) {
      finding(findings, "APG043", file, "unredacted phone number in free text at " + keyPath);
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => scanSensitive(item, file, findings, keyPath + "[" + idx + "]", depth + 1, value));
    return;
  }
  if (value && typeof value === "object") {
    for (const key of Object.keys(value)) {
      if (key === "__proto__" || key === "constructor" || key === "prototype") {
        finding(findings, "APG050", file, "prototype pollution key rejected");
      }
      if (looksSecret(key)) finding(findings, "APG040", file, "unredacted secret shaped object key");
      scanSensitive(value[key], file, findings, keyPath ? keyPath + "." + key : key, depth + 1, value);
    }
  }
}

function unsafeUrl(raw) {
  if (typeof raw !== "string" || raw.length === 0) return "callback URL is missing";
  let url;
  try {
    url = new URL(raw);
  } catch {
    return "callback URL is not a valid URL";
  }
  const proto = url.protocol.toLowerCase();
  if (proto !== "https:") return "callback URL must use https";
  if (url.username || url.password) return "callback URL must not include credentials";
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host.endsWith(".localhost") || host === "127.0.0.1" || host === "::1" || host === "0.0.0.0") {
    return "callback URL points at a loopback host";
  }
  if (host === "169.254.169.254" || host === "metadata.google.internal") return "callback URL points at a metadata host";
  if (/^10\./.test(host) || /^192\.168\./.test(host) || /^172\.(1[6-9]|2\d|3[0-1])\./.test(host) || /^169\.254\./.test(host)) {
    return "callback URL points at a private address";
  }
  if (host.endsWith(".local") || host.endsWith(".internal")) return "callback URL points at an internal host";
  return null;
}

function checkMcpConfig(doc, file, findings) {
  const servers = own(doc, "mcpServers") ? doc.mcpServers : doc;
  if (!servers || typeof servers !== "object" || Array.isArray(servers)) {
    finding(findings, "APG010", file, "MCP config is not an object");
    return;
  }
  const entry = own(servers, "agentphone") ? servers.agentphone : null;
  if (!entry || typeof entry !== "object") {
    finding(findings, "APG011", file, "MCP config has no agentphone server entry");
    return;
  }
  const env = own(entry, "env") && entry.env && typeof entry.env === "object" ? entry.env : Object.create(null);
  if (String(env.AGENTPHONE_ALLOW_ANONYMOUS || "").toLowerCase() === "true") {
    finding(findings, "APG012", file, "AGENTPHONE_ALLOW_ANONYMOUS is enabled");
  }
  if (own(entry, "url") || entry.type === "streamable-http") {
    const url = entry.url;
    if (typeof url !== "string") {
      finding(findings, "APG013", file, "remote MCP config is missing url");
    } else {
      let parsed;
      try { parsed = new URL(url); } catch { parsed = null; }
      if (!parsed) finding(findings, "APG013", file, "remote MCP url is invalid");
      else {
        const local = parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1";
        if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && local)) {
          finding(findings, "APG014", file, "remote MCP url must be https, except local self host");
        }
        if (!local && parsed.hostname !== "mcp.agentphone.ai") {
          finding(findings, "APG015", file, "remote MCP host is not mcp.agentphone.ai");
        }
        if (parsed.pathname !== "/mcp") finding(findings, "APG016", file, "remote MCP path is not /mcp");
      }
    }
    const headers = headerMap(entry.headers);
    const auth = headers.authorization;
    if (typeof auth !== "string" || !/^Bearer\s+\S+/.test(auth)) {
      finding(findings, "APG017", file, "remote MCP config is missing Authorization Bearer header");
    }
  } else {
    const command = entry.command;
    if (command !== "npx" && command !== "node") {
      finding(findings, "APG018", file, "stdio MCP command is not npx or node");
    }
    const args = Array.isArray(entry.args) ? entry.args.map(String) : [];
    if (!args.some((a) => a.includes("agentphone-mcp"))) {
      finding(findings, "APG019", file, "stdio MCP args do not name agentphone-mcp");
    }
    if (!own(env, "AGENTPHONE_API_KEY") || typeof env.AGENTPHONE_API_KEY !== "string" || env.AGENTPHONE_API_KEY.length === 0) {
      finding(findings, "APG020", file, "stdio MCP config is missing AGENTPHONE_API_KEY");
    }
  }
}

function schemaHasConfirm(schema) {
  if (!schema || typeof schema !== "object") return false;
  const props = schema.properties;
  if (props && typeof props === "object" && own(props, "confirm")) return true;
  return false;
}

function checkTools(tools, file, findings) {
  if (!Array.isArray(tools)) {
    finding(findings, "APG021", file, "tool definitions must be an array");
    return;
  }
  const seen = Object.create(null);
  for (const tool of tools) {
    if (!tool || typeof tool !== "object") {
      finding(findings, "APG022", file, "tool definition is not an object");
      continue;
    }
    const name = tool.name;
    if (typeof name !== "string" || name.length === 0) {
      finding(findings, "APG023", file, "tool definition is missing name");
      continue;
    }
    if (seen[name]) finding(findings, "APG024", file, "duplicate tool name " + name);
    seen[name] = true;
    if (!KNOWN_TOOLS.has(name)) finding(findings, "APG025", file, "unknown MCP tool " + name);
    const schema = tool.inputSchema || tool.input_schema;
    if (!schema || typeof schema !== "object") finding(findings, "APG026", file, "tool " + name + " is missing inputSchema");
    else if (schema.type && schema.type !== "object") finding(findings, "APG026", file, "tool " + name + " inputSchema type is not object");
    if (CONFIRM_TOOLS.has(name) && !schemaHasConfirm(schema)) {
      finding(findings, "APG027", file, "tool " + name + " does not declare confirm");
    }
  }
}

function checkToolCalls(calls, file, findings) {
  if (!Array.isArray(calls)) {
    finding(findings, "APG028", file, "toolCalls must be an array");
    return;
  }
  for (const call of calls) {
    if (!call || typeof call !== "object") {
      finding(findings, "APG028", file, "tool call is not an object");
      continue;
    }
    const name = call.name || call.tool;
    if (typeof name !== "string" || !KNOWN_TOOLS.has(name)) finding(findings, "APG025", file, "tool call names an unknown tool");
    const args = call.arguments || call.args || Object.create(null);
    if (args && typeof args === "object") {
      for (const key of Object.keys(args)) {
        if (!/(^id$|_id$|Id$)/.test(key)) continue;
        const val = args[key];
        if (val === "" || val === "." || val === "..") {
          finding(findings, "APG029", file, "tool call id is empty, dot, or dot dot");
        }
      }
      if (CONFIRM_TOOLS.has(name) && args.confirm !== true) {
        finding(findings, "APG030", file, "mutating tool call is missing confirm true");
      }
    }
  }
}

function rawBodyOf(envelope) {
  if (typeof envelope.rawBody === "string") return envelope.rawBody;
  if (typeof envelope.body === "string") return envelope.body;
  if (envelope.body && typeof envelope.body === "object") return JSON.stringify(envelope.body);
  return "";
}

function bodyObject(envelope) {
  if (envelope.body && typeof envelope.body === "object") return envelope.body;
  if (typeof envelope.rawBody === "string") {
    try { return nullProto(JSON.parse(envelope.rawBody)); } catch { return null; }
  }
  if (typeof envelope.body === "string") {
    try { return nullProto(JSON.parse(envelope.body)); } catch { return null; }
  }
  return null;
}

function timingSafeEqualText(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function checkTimestamp(ts, now, file, findings) {
  if (typeof ts !== "string" || !/^\d+$/.test(ts)) {
    finding(findings, "APG033", file, "webhook timestamp is missing or not unix seconds");
    return;
  }
  if (now === undefined || now === null || now === "") return;
  const nowNum = Number(now);
  const tsNum = Number(ts);
  if (!Number.isFinite(nowNum) || !Number.isFinite(tsNum)) {
    finding(findings, "APG033", file, "webhook timestamp could not be compared");
    return;
  }
  if (Math.abs(nowNum - tsNum) > 300) finding(findings, "APG034", file, "webhook timestamp is outside the 5 minute window");
}

function checkWebhook(envelope, file, findings) {
  if (!envelope || typeof envelope !== "object") {
    finding(findings, "APG031", file, "webhook envelope is not an object");
    return null;
  }
  const headers = headerMap(envelope.headers);
  const raw = rawBodyOf(envelope);
  const body = bodyObject(envelope);
  if (!body || typeof body !== "object") finding(findings, "APG032", file, "webhook body is missing or not JSON");

  const stdSig = headers["webhook-signature"];
  const stdId = headers["webhook-id"];
  const stdTs = headers["webhook-timestamp"];
  const custSig = headers["x-webhook-signature"];
  const custTs = headers["x-webhook-timestamp"];
  const custId = headers["x-webhook-id"];
  const custEvent = headers["x-webhook-event"];
  const standard = stdSig !== undefined || stdId !== undefined || stdTs !== undefined;

  const secret = typeof envelope.secret === "string" ? envelope.secret : "";

  if (standard) {
    if (typeof stdId !== "string" || stdId.length === 0) finding(findings, "APG035", file, "standard webhook is missing webhook-id");
    checkTimestamp(typeof stdTs === "string" ? stdTs : "", envelope.now, file, findings);
    if (typeof stdSig !== "string" || stdSig.length === 0) finding(findings, "APG036", file, "unsigned webhook: webhook-signature is missing");
    else if (!stdSig.split(" ").some((part) => /^v1,[A-Za-z0-9+/=]+$/.test(part))) {
      finding(findings, "APG036", file, "webhook-signature is not a v1 signature");
    }
    if (!secret) finding(findings, "APG037", file, "unverified webhook: no secret was supplied to check the signature");
    else if (typeof stdSig === "string" && typeof stdId === "string" && typeof stdTs === "string") {
      let key;
      try {
        const b64 = secret.startsWith("whsec_") ? secret.slice(6) : secret;
        key = Buffer.from(b64, "base64");
      } catch {
        key = Buffer.alloc(0);
      }
      const expected = "v1," + crypto.createHmac("sha256", key).update(stdId + "." + stdTs + "." + raw).digest("base64");
      const ok = stdSig.split(" ").some((part) => timingSafeEqualText(part, expected));
      if (!ok) finding(findings, "APG038", file, "webhook signature does not match");
    }
  } else {
    if (typeof custId !== "string" || custId.length === 0) finding(findings, "APG035", file, "webhook is missing X-Webhook-ID");
    if (typeof custEvent !== "string" || custEvent.length === 0) finding(findings, "APG039", file, "webhook is missing X-Webhook-Event");
    checkTimestamp(typeof custTs === "string" ? custTs : "", envelope.now, file, findings);
    if (typeof custSig !== "string" || custSig.length === 0) finding(findings, "APG036", file, "unsigned webhook: X-Webhook-Signature is missing");
    else if (!/^sha256=[0-9a-fA-F]{64}$/.test(custSig)) finding(findings, "APG036", file, "X-Webhook-Signature is not sha256 hex");
    if (!secret) finding(findings, "APG037", file, "unverified webhook: no secret was supplied to check the signature");
    else if (typeof custSig === "string" && typeof custTs === "string") {
      const expected = "sha256=" + crypto.createHmac("sha256", secret).update(custTs + "." + raw).digest("hex");
      if (!timingSafeEqualText(custSig.toLowerCase(), expected.toLowerCase())) {
        finding(findings, "APG038", file, "webhook signature does not match");
      }
    }
    if (body && typeof body.event === "string" && typeof custEvent === "string" && custEvent !== body.event) {
      finding(findings, "APG044", file, "X-Webhook-Event does not match body event");
    }
  }

  if (own(envelope, "url")) {
    const why = unsafeUrl(envelope.url);
    if (why) finding(findings, "APG045", file, why);
  }

  if (body && typeof body === "object") {
    const event = body.event;
    if (typeof event !== "string" || !KNOWN_EVENTS.has(event)) finding(findings, "APG046", file, "webhook event type is missing or unknown");
    if (event === "agent.message") {
      if (typeof body.channel !== "string" || !CHANNELS.has(body.channel)) finding(findings, "APG047", file, "agent.message channel is missing or unknown");
      if (typeof body.agentId !== "string" || body.agentId.length === 0) finding(findings, "APG048", file, "agent.message is missing agentId");
      const data = body.data;
      if (!data || typeof data !== "object") finding(findings, "APG049", file, "agent.message is missing data");
      else {
        for (const field of ["conversationId", "from", "to", "message"]) {
          if (!own(data, field) || data[field] === null || data[field] === "") {
            finding(findings, "APG049", file, "agent.message data is missing " + field);
          }
        }
      }
    }
    if (event === "agent.call_ended" || event === "agent.call_started") {
      const data = body.data && typeof body.data === "object" ? body.data : body;
      const callId = data.id || data.callId || data.call_id || body.callId;
      if (typeof callId !== "string" || callId.length === 0) finding(findings, "APG060", file, "call event is missing call id");
      if (event === "agent.call_ended") {
        if (!own(data, "transcript") && !own(data, "transcripts")) finding(findings, "APG061", file, "agent.call_ended is missing transcript");
        if (!own(data, "summary") || data.summary === null || data.summary === "") finding(findings, "APG062", file, "agent.call_ended is missing summary");
      }
      return typeof callId === "string" ? callId : null;
    }
  }
  return null;
}

function checkCallReceipt(receipt, file, findings) {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    finding(findings, "APG070", file, "call receipt is not an object");
    return null;
  }
  const id = receipt.id || receipt.callId || receipt.call_id;
  if (typeof id !== "string" || id.length === 0 || id === "." || id === "..") {
    finding(findings, "APG071", file, "call receipt is missing call id");
  }
  if (typeof receipt.status !== "string" || !CALL_STATUSES.has(receipt.status)) {
    finding(findings, "APG072", file, "call receipt status is missing or unknown");
  }
  if (receipt.direction !== "inbound" && receipt.direction !== "outbound") {
    finding(findings, "APG073", file, "call receipt direction is missing or unknown");
  }
  if (typeof receipt.fromNumber !== "string" || receipt.fromNumber.length === 0) finding(findings, "APG074", file, "call receipt is missing fromNumber");
  if (typeof receipt.toNumber !== "string" || receipt.toNumber.length === 0) finding(findings, "APG075", file, "call receipt is missing toNumber");
  if (typeof receipt.startedAt !== "string" || receipt.startedAt.length === 0) finding(findings, "APG076", file, "call receipt is missing startedAt");

  const status = receipt.status;
  if (TERMINAL.has(status)) {
    if (typeof receipt.endedAt !== "string" || receipt.endedAt.length === 0) finding(findings, "APG077", file, "terminal call receipt is missing endedAt");
    const hasTranscript = own(receipt, "transcripts") || own(receipt, "transcript");
    if (!hasTranscript) finding(findings, "APG078", file, "terminal call receipt is missing transcript");
    else if (status === "completed") {
      const turns = receipt.transcripts || receipt.transcript;
      if (!Array.isArray(turns) || turns.length === 0) finding(findings, "APG078", file, "completed call receipt has an empty transcript");
    }
    const disposition = receipt.endReason || receipt.disposition;
    if (typeof disposition !== "string" || disposition.length === 0) {
      finding(findings, "APG079", file, "terminal call receipt is missing disposition endReason");
    }
    if (status === "failed" && (receipt.failureReason === undefined || receipt.failureReason === null || receipt.failureReason === "")) {
      finding(findings, "APG080", file, "failed call receipt is missing failureReason");
    }
    if (typeof receipt.recordingAvailable !== "boolean") {
      finding(findings, "APG081", file, "terminal call receipt is missing recordingAvailable");
    }
  }
  if (own(receipt, "recordingUrl") && receipt.recordingUrl) {
    finding(findings, "APG082", file, "call receipt exposes a recordingUrl");
  }
  return typeof id === "string" ? id : null;
}

function classify(doc) {
  if (!doc || typeof doc !== "object") return "unknown";
  if (Array.isArray(doc)) return "tools";
  if (own(doc, "mcpConfig") || own(doc, "tools") || own(doc, "toolCalls") || own(doc, "webhook") || own(doc, "webhooks") || own(doc, "callReceipt") || own(doc, "callReceipts") || doc.kind === "agentphone-preflight") {
    return "bundle";
  }
  if (own(doc, "mcpServers") || (own(doc, "agentphone") && (own(doc.agentphone, "command") || own(doc.agentphone, "url")))) return "mcp";
  if (own(doc, "headers") && (own(doc, "body") || own(doc, "rawBody"))) return "webhook";
  if (own(doc, "id") || own(doc, "callId") || own(doc, "call_id")) {
    if (own(doc, "status") || own(doc, "direction") || own(doc, "transcripts") || own(doc, "fromNumber")) return "call";
  }
  if (own(doc, "name") && (own(doc, "inputSchema") || own(doc, "input_schema"))) return "tool";
  return "unknown";
}

function checkDocument(doc, file, findings) {
  scanSensitive(doc, file, findings, "", 0, null);
  const kind = classify(doc);
  const callIds = [];
  const eventCallIds = [];
  if (kind === "bundle") {
    if (own(doc, "mcpConfig")) checkMcpConfig(doc.mcpConfig, file, findings);
    if (own(doc, "tools")) checkTools(doc.tools, file, findings);
    if (own(doc, "toolCalls")) checkToolCalls(doc.toolCalls, file, findings);
    const hooks = [];
    if (own(doc, "webhook")) hooks.push(doc.webhook);
    if (Array.isArray(doc.webhooks)) hooks.push(...doc.webhooks);
    for (const hook of hooks) {
      const cid = checkWebhook(hook, file, findings);
      if (cid) eventCallIds.push(cid);
    }
    const receipts = [];
    if (own(doc, "callReceipt")) receipts.push(doc.callReceipt);
    if (Array.isArray(doc.callReceipts)) receipts.push(...doc.callReceipts);
    for (const receipt of receipts) {
      const cid = checkCallReceipt(receipt, file, findings);
      if (cid) callIds.push(cid);
    }
    if (callIds.length && eventCallIds.length) {
      for (const eid of eventCallIds) {
        if (!callIds.includes(eid)) finding(findings, "APG083", file, "call event id does not match call receipt id");
      }
    }
    if (!own(doc, "mcpConfig") && !own(doc, "tools") && !own(doc, "toolCalls") && hooks.length === 0 && receipts.length === 0) {
      finding(findings, "APG001", file, "bundle has no MCP, webhook, or call receipt content");
    }
    return;
  }
  if (kind === "mcp") return checkMcpConfig(doc, file, findings);
  if (kind === "tools") return checkTools(doc, file, findings);
  if (kind === "tool") return checkTools([doc], file, findings);
  if (kind === "webhook") return checkWebhook(doc, file, findings);
  if (kind === "call") return checkCallReceipt(doc, file, findings);
  finding(findings, "APG001", file, "document is not an AgentPhone MCP config, tool list, webhook, or call receipt");
}

function parseDocument(buf, file, findings) {
  if (buf.includes(0)) {
    finding(findings, "APG002", file, "binary file rejected");
    return null;
  }
  const text = buf.toString("utf8");
  if (nestingDepth(text) > MAX_JSON_DEPTH) {
    finding(findings, "APG090", file, "JSON nesting exceeds depth cap");
    return null;
  }
  if (hasDuplicateKeys(text)) finding(findings, "APG003", file, "duplicate JSON keys rejected");
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    finding(findings, "APG004", file, "malformed JSON");
    return null;
  }
  return nullProto(parsed);
}

function collectFiles(target) {
  const abs = path.resolve(target);
  rejectSymlinkComponents(abs);
  let st;
  try { st = fs.lstatSync(abs); } catch (err) {
    throw new IoError("unreadable path: " + (err && err.code ? err.code : "error"));
  }
  if (st.isSymbolicLink()) throw new IoError("symlink rejected");
  if (st.isFile()) return [{ abs, rel: path.basename(abs) }];
  if (!st.isDirectory()) throw new IoError("not a regular file or directory");

  const files = [];
  const walk = (dir, depth, rootReal) => {
    if (depth > MAX_DIR_DEPTH) throw new IoError("directory depth exceeds cap");
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (err) {
      throw new IoError("unreadable directory: " + (err && err.code ? err.code : "error"));
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (ent.name === "." || ent.name === "..") continue;
      const full = path.join(dir, ent.name);
      let lst;
      try { lst = fs.lstatSync(full); } catch (err) {
        throw new IoError("unreadable path: " + (err && err.code ? err.code : "error"));
      }
      if (lst.isSymbolicLink()) throw new IoError("symlink rejected");
      if (lst.isDirectory()) {
        if (!isInside(rootReal, full)) throw new IoError("path traversal is not allowed");
        walk(full, depth + 1, rootReal);
        continue;
      }
      if (!lst.isFile()) throw new IoError("not a regular file");
      if (!full.endsWith(".json")) continue;
      if (files.length >= MAX_FILES) throw new IoError("file count exceeds cap");
      files.push({ abs: full, rel: path.relative(rootReal, full) || ent.name });
    }
  };
  walk(abs, 0, abs);
  if (files.length === 0) throw new IoError("no JSON files found");
  return files;
}

export function runGate(target) {
  const started = process.hrtime.bigint();
  const findings = [];
  findings.truncated = false;
  const files = collectFiles(target);
  for (const file of files) {
    const buf = openRegular(file.abs);
    const doc = parseDocument(buf, file.rel, findings);
    if (doc !== null) checkDocument(doc, file.rel, findings);
  }
  const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
  const blocked = findings.length > 0 || findings.truncated;
  return {
    tool: "agentphone-preflight",
    version: VERSION,
    verdict: blocked ? "BLOCKED" : "PASS",
    exit_code: blocked ? 2 : 0,
    files_checked: files.length,
    findings,
    truncated: Boolean(findings.truncated),
    elapsed_ms: Math.round(elapsedMs * 1000) / 1000,
  };
}

export function formatHuman(report) {
  const lines = [];
  lines.push(report.tool + " " + report.version + " " + report.verdict);
  lines.push("files_checked: " + report.files_checked);
  lines.push("findings: " + report.findings.length);
  for (const item of report.findings) {
    lines.push(item.code + " " + item.file + " " + item.message);
  }
  lines.push("elapsed_ms: " + report.elapsed_ms);
  return lines.map((line) => clean(line)).join("\n") + "\n";
}

export { IoError };
