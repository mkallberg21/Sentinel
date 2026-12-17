// Run by scripts/test-institution-clients.py against a running service.
import { Client, SentinelError } from "./sentinel-institution.mjs";
import assert from "node:assert/strict";

const base = process.env.SENTINEL_SERVICE;
const [desk, dialer, mail] = ["DESK", "DIALER", "MAIL"].map((k) => new Client(base, process.env[k + "_KEY"]));

const link = await desk.enroll("js-customer");
assert.match(link, /^sentinel:\/\/enroll\?/);
assert.equal(await dialer.contact("js-customer", "call", "+1 800 555 0142"), true);
assert.equal(await dialer.contact("nobody", "call", "+1 800 555 0142"), false);
const hdr = await mail.passHeader("email", { address: "someone@example.com" });
assert.ok(JSON.parse(hdr).sig);
await assert.rejects(dialer.enroll("x"), (e) => e instanceof SentinelError && e.status === 403);
await assert.rejects(new Client(base, "wrong").contact("x", "call", "1"), (e) => e.status === 401);
const agent = new Client(base, process.env.AGENT_KEY);
assert.match((await agent.safeCode("js-customer")).code, /^[0-9]{6}$/);
await assert.rejects(dialer.safeCode("js-customer"), (e) => e.status === 403);
const v = await agent.verifyMember("js-customer");
assert.deepEqual([v.status, v.reason], ["not-verified", "no-device"]);
assert.equal((await agent.memberVerifyStatus(v.id)).reason, "no-device");
await assert.rejects(dialer.verifyMember("js-customer"), (e) => e.status === 403);
const fraud = new Client(base, process.env.FRAUD_KEY);
assert.ok(Array.isArray((await fraud.alerts()).alerts));
await assert.rejects(dialer.alerts(), (e) => e.status === 403);
const siem = new Client(base, process.env.SIEM_KEY);
assert.equal((await siem.report(3)).days.length, 3);
assert.match(await siem.report(1, "cef"), /^CEF:0\|Project ROBZ\|/);
await assert.rejects(dialer.report(), (e) => e.status === 403);
assert.equal(await desk.unenroll("js-customer"), true);
assert.equal(await desk.unenroll("js-customer"), false);
console.log("javascript client: 11 checks passed");
