"""End-to-end test of Inbox Check against a real IMAP server (GreenMail in Docker).

    docker run -d --rm --name sentinel-greenmail -p 3025:3025 -p 3143:3143 \
      -e GREENMAIL_OPTS="-Dgreenmail.setup.test.all -Dgreenmail.hostname=0.0.0.0 -Dgreenmail.users=alex:secret@harbortest.local" \
      greenmail/standalone:2.1.3
    python scripts/test-mail-e2e.py <path-to-sentinel-desktop>

Other modes, for clients tested elsewhere (the iPhone app's Swift tests):
    python scripts/test-mail-e2e.py --seed     deliver the five messages and stop
    python scripts/test-mail-e2e.py --unread   check they are all still unread

Delivers five messages over SMTP (Authentication-Results headers stand in for the ones
the user's provider adds), runs `sentinel-desktop --mail-check`, checks each verdict, and
checks that the scan left every message unread (read-only).
"""
import imaplib, json, os, smtplib, subprocess, sys, time

EXE = sys.argv[1] if len(sys.argv) > 1 else ""
USER, PASSWORD = "alex@harbortest.local", "secret"
LOGIN = "alex"
AR = "Authentication-Results: mx.harbortest.local; dkim={dk} header.d={d}; spf=pass; dmarc={dm} header.from={d}\r\n"

MESSAGES = [
    # (sender address, display name, subject, body, auth domain, dkim, dmarc, expected level)
    ("alerts@harborfinancial-secure.example", "Harbor Financial", "Verify your account",
     "We noticed unusual activity. Sign in at https://harborfinancial-secure.example/verify within 24 hours.",
     "harborfinancial-secure.example", "pass", "pass", "danger"),
    ("support7@freemail.example", "Harbor Financial Fraud Dept", "Urgent account notice",
     "Your account is restricted. Call 555-0177 immediately.",
     "freemail.example", "pass", "pass", "danger"),
    ("alerts@harborfinancial.example", "Harbor Financial", "Your statement is ready",
     "Your December statement is ready. View it in the app.",
     "harborfinancial.example", "pass", "pass", "verified"),
    ("alerts@harborfinancial.example", "Harbor Financial", "Payment received",
     "We received your loan payment. Thank you.",
     "harborfinancial.example", "fail", "fail", "danger"),
    ("jordan@friends.example", "Jordan", "Saturday",
     "Are we still on for Saturday? Bring the board games.",
     "friends.example", "pass", "pass", "ok"),
]


def wait_for(port):
    for _ in range(60):
        try:
            imaplib.IMAP4("127.0.0.1", port).logout()
            return
        except (OSError, imaplib.IMAP4.error):  # docker opens the port before the server is ready
            time.sleep(1)
    sys.exit(f"IMAP server not up on {port}")


def unread():
    m = imaplib.IMAP4("127.0.0.1", 3143)
    m.login(LOGIN, PASSWORD)
    m.select("INBOX", readonly=True)
    n = len(m.search(None, "UNSEEN")[1][0].split())
    m.logout()
    return n


def main():
    if EXE == "--unread":
        n = unread()
        print(f"read-only: {n} of {len(MESSAGES)} still unread")
        sys.exit(0 if n == len(MESSAGES) else 1)
    wait_for(3143)
    # start from an empty test mailbox (this is the throwaway GreenMail server). GreenMail
    # opens its port before it has created the test user, so retry the login briefly.
    for attempt in range(30):
        m = imaplib.IMAP4("127.0.0.1", 3143)
        try:
            m.login(LOGIN, PASSWORD)
            break
        except imaplib.IMAP4.error:
            if attempt == 29:
                raise
            m.shutdown()
            time.sleep(1)
    m.select("INBOX")
    typ, ids = m.search(None, "ALL")
    for i in ids[0].split():
        m.store(i, "+FLAGS", "\\Deleted")
    m.expunge()
    m.logout()
    with smtplib.SMTP("127.0.0.1", 3025) as s:
        for i, (frm, name, subj, body, d, dk, dm, _) in enumerate(MESSAGES):
            raw = (AR.format(dk=dk, d=d, dm=dm) + f"From: {name} <{frm}>\r\nTo: {USER}\r\nSubject: {subj}\r\n"
                   f"Date: Wed, 09 Dec 2026 14:0{i}:00 -0600\r\nMessage-ID: <e2e-{i}@test>\r\n\r\n{body}\r\n")
            s.sendmail(frm, [USER], raw.encode())
    time.sleep(1)
    if EXE == "--seed":
        print(f"delivered {len(MESSAGES)} messages")
        return

    env = dict(os.environ, SENTINEL_MAIL_ACCOUNT=json.dumps(
        {"host": "127.0.0.1", "port": 3143, "user": LOGIN, "password": PASSWORD, "plain": True, "limit": 25}))
    p = subprocess.run([EXE, "--mail-check"], env=env, capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        sys.exit(f"mail-check failed ({p.returncode}): {p.stderr}")
    got = json.loads(p.stdout)
    fails = 0

    def check(ok, what):
        nonlocal fails
        print(("PASS " if ok else "FAIL ") + what)
        fails += 0 if ok else 1

    check(len(got) == len(MESSAGES), f"{len(got)} of {len(MESSAGES)} messages checked")
    by_date = sorted(got, key=lambda v: v["date"])
    for (frm, name, subj, body, d, dk, dm, want), v in zip(MESSAGES, by_date):
        check(v["level"] == want and v["from"] == frm and v["erased"],
              f"{name} <{frm}> dkim={dk}: {v['level']} (want {want}) - {v['headline']}")
    out = p.stdout
    check(not any(m[2] in out or m[3][:30] in out for m in MESSAGES), "output never contains a subject or body")

    n = unread()
    check(n == len(MESSAGES), f"read-only: {n} of {len(MESSAGES)} still unread")

    # new-mail watching: the first poll only sets the starting point; the next sees exactly
    # the mail delivered since; a third sees nothing
    def poll(cursor):
        e = dict(env)
        if cursor:
            e["SENTINEL_MAIL_CURSOR"] = json.dumps(cursor)
        q = subprocess.run([EXE, "--mail-new"], env=e, capture_output=True, text=True, timeout=120)
        if q.returncode != 0:
            sys.exit(f"mail-new failed ({q.returncode}): {q.stderr}")
        return json.loads(q.stdout), q.stdout

    first, _ = poll(None)
    check(first["verdicts"] == [], f"first poll sets the starting point ({len(first['verdicts'])} reported)")
    NEW = [MESSAGES[0], MESSAGES[4]]  # an impersonation and a friend
    with smtplib.SMTP("127.0.0.1", 3025) as s:
        for i, (frm, name, subj, body, d, dk, dm, _) in enumerate(NEW):
            raw = (AR.format(dk=dk, d=d, dm=dm) + f"From: {name} <{frm}>\r\nTo: {USER}\r\nSubject: {subj}\r\n"
                   f"Date: Wed, 09 Dec 2026 15:0{i}:00 -0600\r\nMessage-ID: <e2e-new-{i}@test>\r\n\r\n{body}\r\n")
            s.sendmail(frm, [USER], raw.encode())
    time.sleep(1)
    second, out2 = poll(first["cursor"])
    levels = sorted(v["level"] for v in second["verdicts"])
    check(levels == ["danger", "ok"], f"second poll checks only the 2 new messages: {levels}")
    check(not any(m[2] in out2 or m[3][:30] in out2 for m in NEW), "new-mail output never contains a subject or body")
    third, _ = poll(second["cursor"])
    check(third["verdicts"] == [], f"third poll finds nothing new ({len(third['verdicts'])})")
    n = unread()
    check(n == len(MESSAGES) + len(NEW), f"read-only: {n} of {len(MESSAGES) + len(NEW)} still unread after watching")
    print("mail end-to-end passed" if fails == 0 else f"{fails} check(s) failed")
    sys.exit(1 if fails else 0)


main()
