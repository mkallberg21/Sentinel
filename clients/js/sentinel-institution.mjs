// Sentinel institution client (Node 18+ or any runtime with fetch).
//
// For the systems that call the Sentinel beacon service: the enrollment desk, the dialer,
// the texting platform and the mail platform. Each system uses its own API key, which the
// service limits to the routes that system needs.
//
//   import { Client } from "./sentinel-institution.mjs";
//   const dialer = new Client("https://sentinel.bank.example", DIALER_KEY);
//   await dialer.contact("customer-123", "call", "+1 800 555 0142"); // just before dialing
//
// Errors throw SentinelError with .status: 401 unknown key, 403 the key may not use this
// route, 429 over the key's per-minute limit (retry after the minute).

export class SentinelError extends Error {
  constructor(status, message) {
    super(`${status}: ${message}`);
    this.status = status;
  }
}

const REASON = { 401: "unknown API key", 403: "this key may not use the route", 429: "rate limit; retry after the minute" };

export class Client {
  constructor(baseUrl, apiKey, { timeoutMs = 10000 } = {}) {
    this.base = baseUrl.replace(/\/+$/, "");
    this.key = apiKey;
    this.timeoutMs = timeoutMs;
  }

  async #post(path, body) {
    const r = await fetch(this.base + path, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer " + this.key },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!r.ok) throw new SentinelError(r.status, REASON[r.status] || r.statusText);
    return r.json();
  }

  /** Enrollment link (sentinel://enroll...) to show once as a QR code. Do not store it. */
  async enroll(customerRef) {
    return (await this.#post("/v1/enroll", { customer_ref: customerRef })).enrollment_uri;
  }

  /** Forget the customer's pairing secret. False if there was nothing to forget. */
  async unenroll(customerRef) {
    return (await this.#post("/v1/unenroll", { customer_ref: customerRef })).removed;
  }

  /** Record a contact now. channel: "call" | "sms" | "email". False if not enrolled. */
  async contact(customerRef, channel, origin) {
    return (await this.#post("/v1/contacts", { customer_ref: customerRef, channel, origin })).recorded;
  }

  /** A Sender Pass for one message, bound to an enrolled customer or to an address. */
  /** Two-way safe code for an agent on a live call: { institution, code, valid_until }. Give
   * codes only on calls the institution placed or after its own authentication; never ask the
   * member for one. */
  async safeCode(customerRef) {
    return this.#post("/v1/safe-code", { customer_ref: customerRef });
  }

  /** Start caller verification: { id, status, code?, expires_at?, reason? }. Read the code to the caller. */
  async verifyMember(customerRef) {
    return this.#post("/v1/member-verify", { customer_ref: customerRef });
  }

  /** The result of a caller verification: status pending, verified or not-verified (with a reason). */
  async memberVerifyStatus(id) {
    const r = await fetch(this.base + "/v1/member-verify/" + encodeURIComponent(id), {
      headers: { authorization: "Bearer " + this.key },
    });
    if (!r.ok) throw new SentinelError(r.status, REASON[r.status] || r.statusText);
    return r.json();
  }

  /** Member alerts for the fraud desk, oldest first: { alerts, last }. Pass last back as after. */
  async alerts(after) {
    const r = await fetch(this.base + "/v1/alerts" + (after === undefined || after === null ? "" : `?after=${after}`), {
      headers: { authorization: "Bearer " + this.key },
    });
    if (!r.ok) throw new SentinelError(r.status, REASON[r.status] || r.statusText);
    return r.json();
  }

  async senderPass(channel, { customerRef, address } = {}) {
    if ((customerRef === undefined) === (address === undefined)) throw new Error("give customerRef or address");
    return this.#post("/v1/pass", customerRef !== undefined ? { channel, customer_ref: customerRef } : { channel, address });
  }

  /** The pass as the value of a Sentinel-Pass mail header. */
  async passHeader(channel, opts) {
    return JSON.stringify(await this.senderPass(channel, opts));
  }
}
