# agentphone-preflight

Giving an AI agent its own phone number means one bad setup can place a real call or send a real text before a person approves it, trust a forged webhook, or leave private phone numbers and secrets sitting in a call transcript.

A person can run this offline checker on a saved local file, or hand that file to their AI coding bot, and get a pass or blocked result before the agent touches a live number.

Offline preflight gate for AgentPhone MCP configuration, MCP tool definitions, webhook deliveries, and call receipts.

It reads local JSON only. It never places a call, sends a message, or contacts AgentPhone.

## What it checks

- MCP client config for the documented stdio and Streamable HTTP shapes, including a missing API key field, a remote URL that is not the hosted MCP endpoint, and anonymous server key fallback.
- MCP tool definitions against the public agentphone-mcp tool names, including mutating tools that must declare confirm.
- Tool call IDs that are empty, a single dot, or two dots.
- Customer webhook headers X-Webhook-Signature, X-Webhook-Timestamp, X-Webhook-ID, and X-Webhook-Event.
- Internal Standard Webhooks headers webhook-id, webhook-timestamp, and webhook-signature.
- Signature verification when the fixture supplies the webhook secret beside the envelope. A present signature with no secret is treated as unverified and blocked.
- Unsafe webhook callback URLs: non https, credentials in the URL, loopback, private, and metadata hosts.
- Call receipts from the public get_call shape: call id, status, direction, numbers, timestamps, transcript, disposition endReason, failureReason on failed calls, and recordingAvailable.
- Alignment between an agent.call_ended call id and the call receipt id.
- Unredacted secret shaped values, emails, and phone numbers inside transcript or message text.

AgentPhone call receipts use endReason rather than a field named disposition. This gate treats endReason as the disposition.

## Run

```
node bin/agentphone-preflight.mjs fixtures/pass-bundle.json
node bin/agentphone-preflight.mjs fixtures/pass-bundle.json --json
```

Exit codes:

- 0 PASS
- 2 BLOCKED
- 1 usage or IO error

The gate fails closed on unreadable files, symlinks, hardlinks, path components that are symlinks, oversized files, and JSON deeper than the depth cap. It strips ANSI and other control characters from output. Parsed objects are copied onto objects created with Object.create(null).

## License

MIT. See LICENSE.
