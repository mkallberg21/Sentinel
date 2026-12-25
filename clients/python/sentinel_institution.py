"""Sentinel institution client (Python 3.8+, standard library only).

For the systems that call the Sentinel beacon service: the enrollment desk, the dialer,
the texting platform and the mail platform. Each system uses its own API key, which the
service limits to the routes that system needs.

    from sentinel_institution import Client
    desk = Client("https://sentinel.bank.example", api_key=DESK_KEY)
    link = desk.enroll("customer-123")          # show as a QR code once
    dialer = Client("https://sentinel.bank.example", api_key=DIALER_KEY)
    dialer.contact("customer-123", "call", "+1 800 555 0142")   # just before dialing
    mail = Client("https://sentinel.bank.example", api_key=MAIL_KEY)
    hdr = mail.pass_header(customer_ref="customer-123", channel="email")
    # add as the Sentinel-Pass header of the outgoing message

Errors raise SentinelError with the HTTP status: 401 unknown key, 403 the key may not use
this route, 429 over the key's per-minute limit (retry after the minute).
"""

import json
import urllib.error
import urllib.parse
import urllib.request


class SentinelError(Exception):
    def __init__(self, status, message):
        super().__init__(f"{status}: {message}")
        self.status = status


class Client:
    def __init__(self, base_url, api_key, timeout=10):
        self.base = base_url.rstrip("/")
        self.key = api_key
        self.timeout = timeout

    def _post(self, path, body):
        return self._send(path, json.dumps(body).encode(), "POST")

    def _get(self, path):
        return self._send(path, None, "GET")

    def _send(self, path, data, method, raw=False):
        req = urllib.request.Request(
            self.base + path,
            data=data,
            headers={"content-type": "application/json", "authorization": "Bearer " + self.key},
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                body = r.read().decode()
                return body if raw else json.loads(body)
        except urllib.error.HTTPError as e:
            raise SentinelError(e.code, {401: "unknown API key", 403: "this key may not use " + path, 429: "rate limit; retry after the minute"}.get(e.code, e.reason)) from None

    def enroll(self, customer_ref):
        """Create the customer's pairing secret. Returns the enrollment link (sentinel://enroll...)
        to show once as a QR code or send to the customer's app. Do not store it."""
        return self._post("/v1/enroll", {"customer_ref": customer_ref})["enrollment_uri"]

    def unenroll(self, customer_ref):
        """Forget the customer's pairing secret. Returns False if there was nothing to forget."""
        return self._post("/v1/unenroll", {"customer_ref": customer_ref})["removed"]

    def contact(self, customer_ref, channel, origin, agent=None):
        """Record that the institution is contacting the customer now. channel: call, sms or
        email; origin: the number or email domain it comes from; agent: the registry id of
        the automated assistant making the contact, if one is. Returns False if the
        customer has not enrolled (nothing is recorded)."""
        body = {"customer_ref": customer_ref, "channel": channel, "origin": origin}
        if agent is not None:
            body["agent"] = agent
        return self._post("/v1/contacts", body)["recorded"]

    def safe_code(self, customer_ref):
        """The two-way safe code for an agent on a live call with this member: a dict with
        "code" (6 digits for the agent to read out) and "valid_until" (Unix seconds). Give codes
        only on calls the institution placed or after the member has passed its own
        authentication. Never ask the member for a code."""
        return self._post("/v1/safe-code", {"customer_ref": customer_ref})

    def verify_member(self, customer_ref):
        """Start caller verification for someone on the line who says they are this member:
        a dict with "id", "status" and, while pending, "code" (6 digits to read to the
        caller) and "expires_at". If the member has no registered device the status is
        "not-verified" with reason "no-device" at once. Read the result with
        member_verify_status(id)."""
        return self._post("/v1/member-verify", {"customer_ref": customer_ref})

    def member_verify_status(self, challenge_id):
        """The result of a caller verification: "status" is "pending", "verified" or
        "not-verified" (with one "reason" code)."""
        return self._get("/v1/member-verify/" + challenge_id)

    # ----- workforce edition (staff tenant): help desk, finance, security team

    def verify_caller(self, user):
        """Help desk: start a check for a caller who says they are this employee (identity
        provider subject id). A dict with "id", "status" and, while pending, "code" (6 digits
        to read to the caller) and "expires_at". With no enrolled work phone the status is
        "not-verified" with reason "no-enrolled-device" at once. Read the result with
        staff_check_status(id). Scope helpdesk."""
        return self._post("/v1/staff/challenge", {"user": user})

    def staff_check_status(self, challenge_id):
        """The result of verify_caller(): "status" pending, verified or not-verified with one
        "reason" (no-enrolled-device, no-answer, declined, someone-called-me, wrong-code,
        wrong-employee, device-at-risk)."""
        return self._get("/v1/staff/challenge/" + urllib.parse.quote(challenge_id, safe=""))

    def it_code(self, user):
        """Help desk: a one-time 8-digit code that lets this employee enroll a work phone within
        10 minutes. Give it in person or through a channel you already trust, never to a
        caller. A dict with "code" and "expires_at"."""
        return self._post("/v1/staff/it-code", {"user": user})

    def revoke_device(self, device_key):
        """Help desk: revoke an enrolled work phone's key (lost, stolen or replaced)."""
        return self._post("/v1/staff/revoke", {"device_key": device_key})["revoked"]

    def payment_case(self, case):
        """Finance: the checks employees recorded for a payment or bank-detail change case: a
        dict with "checks", "verified_by" (distinct work phones that verified) and
        "any_not_verified" (hold the payment). Raises 404 if none recorded. Scope payments."""
        return self._get("/v1/staff/payment/" + urllib.parse.quote(case, safe=""))

    def staff_risk(self, user):
        """Security team: the employee's live risk claim ("claim" live, with "level" and
        "category"), or "claim" expired or no-claim with no level. A missing claim is not
        "no risk". Scope risk."""
        return self._get("/v1/staff/risk/" + urllib.parse.quote(user, safe=""))

    def alerts(self, after=None):
        """Member alerts for the fraud desk, oldest first: (list, last). Each alert is a dict
        with seq, time, customer_ref and kind ("is-this-you" or "think-scammed"). Pass `last`
        back as `after` to get only newer ones."""
        r = self._get("/v1/alerts" + ("" if after is None else "?after=%d" % after))
        return r["alerts"], r.get("last")

    def report(self, days=7, fmt="json"):
        """Daily aggregate counts for the institution's monitoring (GET /v1/report): completed UTC
        days, no member data, counts of 1 to 4 reported as 0 and listed in "suppressed". fmt:
        json (returns a dict), ndjson, cef or hec (return the text, ready for a SIEM)."""
        path = "/v1/report?days=%d&format=%s" % (days, fmt)
        return self._send(path, None, "GET", raw=fmt != "json")

    def sender_pass(self, channel, customer_ref=None, address=None, agent=None):
        """A Sender Pass for one message, bound to an enrolled customer or to the address it
        is sent to. agent: issue it as that automated assistant (signed with its key)."""
        if (customer_ref is None) == (address is None):
            raise ValueError("give customer_ref or address")
        body = {"channel": channel}
        if agent is not None:
            body["agent"] = agent
        body["customer_ref" if customer_ref else "address"] = customer_ref or address
        return self._post("/v1/pass", body)

    def pass_header(self, channel, customer_ref=None, address=None):
        """The pass as the value of a Sentinel-Pass mail header."""
        return json.dumps(self.sender_pass(channel, customer_ref, address), separators=(",", ":"))
