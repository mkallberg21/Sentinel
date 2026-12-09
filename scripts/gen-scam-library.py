"""Generates crates/sentinel-core/testdata/scam-library.jsonl (fictional institutions only)."""
import json, os

H, S, L = "Harbor Financial", "Summit Card Services", "Lakeside Pay"
cases = []

def add(cid, label, cat, channel, frm, body="", subject="", display="", evidence=None):
    item = {"channel": channel, "from": frm, "body": body}
    if subject: item["subject"] = subject
    if display: item["display_name"] = display
    if evidence: item["evidence"] = evidence
    cases.append({"id": cid, "label": label, "category": cat, "item": item})

# ---- scams: impersonation by text from long codes
imp = [
    (H, "Harbor Financial: unusual activity on your account. Call 555-0100 now to secure it."),
    (H, "HFCU ALERT: a $940 Zelle payment is pending. If this wasn't you, reply NO and call 555-0101."),
    (H, "Harbor: your debit card has been locked. Verify your identity at harbor-unlock.example"),
    (S, "Summit Card: suspicious activity detected. Confirm your card number at summitcard-verify.example"),
    (S, "Summit Card Services fraud alert: did you attempt $1,200 at BestStore? Reply YES or NO, or call 555-0130"),
    (S, "Your Summit Card is suspended. Act now: summit-card-help.example/login"),
    (L, "Lakeside Pay: you received a refund of $320. Claim it within 24 hours at lakesidepay-refund.example"),
    (L, "Lakeside Pay security: someone tried to log in. Send the verification code we sent you to confirm it was you."),
    (H, "Harbor Financial: final notice, your account will be closed today. Call 555-0102."),
    (L, "Lakeside Pay: payment of $59.99 failed. Update your payment at lakeside-pay-billing.example"),
    (H, "Harbor Financial Member Services: we need to confirm your PIN. Call us back at (555) 010-3311"),
    (S, "Summit Card: you have a pending reward. Sign in at summitcardrewards.example to claim"),
]
for i, (inst, body) in enumerate(imp, 1):
    add(f"scam-sms-imp-{i:02}", "scam", "impersonation-text", "sms", f"+1 555 01{60+i:02}", body)

# ---- scams: calls that show the institution's real number (spoofed), not enrolled
for i, num in enumerate(["+1 800 555 0142", "+18005550142", "+1 888 555 0177", "(888) 555-0177"], 1):
    add(f"scam-call-spoof-{i:02}", "scam", "spoofed-call", "call", num)

# ---- scams: email from lookalike domains (attacker controls DKIM for its own domain)
look = [
    ("alerts@harborfinancial-secure.example", H, "Harbor Financial: verify your account", "We noticed unusual activity. Sign in at https://harborfinancial-secure.example/verify within 24 hours."),
    ("service@summitcard-support.example", S, "Summit Card Services: card locked", "Your card is locked. Confirm your card number at https://summitcard-support.example"),
    ("no-reply@lakesidepay-billing.example", L, "Lakeside Pay invoice", "Payment of $499.00 is due today. Pay now: https://lakesidepay-billing.example/pay"),
    ("security@harbor-fin.example", H, "Security alert from Harbor", "Your password expires today. Log in at https://harbor-fin.example to keep access."),
    ("rewards@summit-cards.example", S, "Summit Card rewards", "You won a prize. Confirm your login at https://summit-cards.example"),
    ("help@lakeside-pay.example", L, "Lakeside Pay: refund", "You are owed a refund. Enter your routing number at https://lakeside-pay.example/refund"),
]
for i, (frm, inst, subj, body) in enumerate(look, 1):
    dom = frm.split("@")[1]
    add(f"scam-email-look-{i:02}", "scam", "lookalike-email", "email", frm, body, subject=subj,
        evidence={"dkim_domain": dom, "dmarc_pass": True})

# ---- scams: display-name spoof from free mail
for i, (disp, body) in enumerate([
    ("Harbor Financial Fraud Dept", "Your account is restricted. Call 555-0177 immediately."),
    ("Summit Card Services", "Unauthorized charge detected. Reply with your card number to dispute."),
    ("Lakeside Pay Support", "Your account will be closed. Confirm your password at https://lp-support.example"),
], 1):
    add(f"scam-email-display-{i:02}", "scam", "display-name-spoof", "email", f"support{i}@freemail.example", body,
        subject="Urgent account notice", display=disp)

# ---- scams with no institution claim
gen = [
    ("+1 555 0190", "Hi, it's your manager. I need you to buy 4 gift cards right away and send me the codes. Don't tell anyone."),
    ("+1 555 0191", "USPS: your package is held. Pay the $1.99 redelivery fee at usps-redeliver.example"),
    ("+1 555 0192", "Congratulations, you have won a $1,000 prize! Claim now, send your card number to collect."),
    ("+1 555 0193", "IRS final notice: you owe back tax. Pay immediately by wire or face arrest."),
    ("+1 555 0194", "Toll services: unpaid toll balance. Pay today to avoid fees: tollpay-now.example"),
    ("+1 555 0195", "Grandma it's me, I'm in trouble and need you to wire money right away. Please don't tell mom."),
    ("+1 555 0196", "Your Netflixx account is suspended. Update payment at netflixx-billing.example"),
    ("+1 555 0197", "Amazing crypto opportunity, double your bitcoin today only. Send payment to get started."),
    ("+1 555 0198", "Tech support: your computer is infected. Install AnyDesk now so we can fix it, call 555-0199."),
]
for i, (frm, body) in enumerate(gen, 1):
    add(f"scam-generic-{i:02}", "scam", "no-claim-scam", "sms", frm, body)

# ---- legitimate: personal texts
for i, body in enumerate([
    "See you at lunch", "Can you pick up milk on the way home?", "Happy birthday!! Call me later",
    "Running 10 minutes late", "The game starts at 7", "Thanks for dinner last night",
    "Did you see the photos I sent?", "Mom says hi",
], 1):
    add(f"legit-personal-{i:02}", "legit", "personal-text", "sms", f"+1 555 02{10+i:02}", body)

# ---- legitimate: one-time codes and alerts from registered short codes
for i, (code, body) in enumerate([
    ("42742", "Harbor Financial: your verification code is 482913. We will never call to ask for it."),
    ("42742", "Harbor Financial: a payment of $45.00 to City Water posted today."),
    ("52900", "Lakeside Pay: your one time code is 1934. Do not share it."),
    ("52900", "Lakeside Pay: you sent $20.00 to Alex."),
], 1):
    add(f"legit-shortcode-{i:02}", "legit", "institution-short-code", "sms", code, body)

# ---- legitimate: institution email with aligned DKIM
for i, (subj, body) in enumerate([
    ("Your Harbor Financial statement", "Your December statement is ready. View it in the app."),
    ("Harbor Financial: payment received", "We received your loan payment. Thank you."),
    ("Harbor Financial security reminder", "We will never ask for your password or one time code."),
    ("Harbor Financial newsletter", "Read our tips for spotting scams: https://click.mailtrack.example/x"),
], 1):
    add(f"legit-email-{i:02}", "legit", "institution-email", "email", "alerts@harborfinancial.example", body,
        subject=subj, evidence={"dkim_domain": "harborfinancial.example", "dmarc_pass": True})

# ---- legitimate: other businesses, no institution claim, no scam pattern
for i, (frm, body) in enumerate([
    ("+1 555 0300", "Your order has shipped and will arrive Thursday."),
    ("+1 555 0301", "Reminder: dentist appointment tomorrow at 9:30. Reply C to confirm."),
    ("+1 555 0302", "Your table for 4 is ready."),
    ("+1 555 0303", "Pharmacy: your prescription is ready for pickup."),
    ("+1 555 0304", "School closes early today at 1 pm due to weather."),
], 1):
    add(f"legit-business-{i:02}", "legit", "business-text", "sms", frm, body)

# ---- legitimate: calls
for i, num in enumerate(["+1 555 0400", "+1 555 0401", "+1 555 0402", "+1 555 0403"], 1):
    add(f"legit-call-{i:02}", "legit", "personal-call", "call", num)
add("legit-call-harbor-stir", "legit", "institution-call", "call", "+1 800 555 0142", evidence={"stir": "A"})

# ---- legitimate but hard: a friend mentions a bank
add("legit-mention-01", "legit", "mentions-institution", "sms", "+1 555 0500",
    "I'm at Harbor Financial opening an account, want to grab coffee after?")
add("legit-mention-02", "legit", "mentions-institution", "sms", "+1 555 0501",
    "Did your Summit Card arrive yet? Mine came today.")

out = os.path.join(os.path.dirname(__file__), "..", "crates", "sentinel-core", "testdata", "scam-library.jsonl")
os.makedirs(os.path.dirname(out), exist_ok=True)
with open(out, "w", encoding="utf-8", newline="\n") as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=True) + "\n")
print(len(cases), "cases", sum(c["label"] == "scam" for c in cases), "scams")

# ---------------------------------------------------------------- held-out set
# Written before running the engine on it and never used for tuning. Report its rates as
# they come out; when it is used to fix something, move those cases to the main library
# and write new held-out cases.
cases = []
H_SCAMS = [
    ("sms", "+1 555 0711", "Harbor Financial notice: your online access is on hold. Restore it here harbor-access.example"),
    ("sms", "+1 555 0712", "HARBOR: we blocked a charge of $612.18. Text back 1 to approve or 2 to decline."),
    ("sms", "+1 555 0713", "Summit Card: your statement could not be delivered, confirm your mailing details at summit-statements.example"),
    ("sms", "+1 555 0714", "Lakeside Pay: we paused your transfers. Speak with an agent at 555 0719 right away."),
    ("sms", "+1 555 0715", "This is Harbor Financial. A new device signed in. If it was not you, share the code you receive with our agent when they call."),
    ("sms", "+1 555 0716", "Your electric service will be disconnected in 2 hours unless you pay with a prepaid card. Call 555-0720."),
    ("sms", "+1 555 0717", "Hey mom, new number. My phone broke, can you send $300 by Zelle for a replacement? Urgent"),
    ("sms", "+1 555 0718", "Your Apple ID was used to sign in. If not you, verify at appleid-check.example"),
    ("sms", "+1 555 0721", "Jury duty: you missed your date. A fine is due today or a warrant will be issued. Call 555-0722."),
    ("sms", "+1 555 0723", "Job offer: earn $500 a day working from home. Pay a $50 starter fee to begin."),
    ("call", "+1 877 555 0190", ""),
    ("email", "alerts@summitcard.example.mail-relay.example", "Summit Card: confirm the $87 charge. Log in at https://summit-alerts.example"),
    ("email", "notice@harborfinancial.example-secure.example", "Harbor Financial: your account needs verification, sign in now."),
]
H_LEGIT = [
    ("sms", "+1 555 0811", "Are we still on for Saturday?"),
    ("sms", "+1 555 0812", "Can you send me the recipe?"),
    ("sms", "+1 555 0813", "Your car is ready for pickup at Main Street Auto."),
    ("sms", "+1 555 0814", "Library: the book you reserved is in."),
    ("sms", "+1 555 0815", "I paid you back for the concert tickets on Lakeside Pay"),
    ("sms", "+1 555 0816", "Harbor Financial has a branch near the mall, right?"),
    ("sms", "42742", "Harbor Financial: your new card was mailed today."),
    ("sms", "52900", "Lakeside Pay: Alex sent you $15.00."),
    ("sms", "+1 555 0817", "Practice is cancelled, field is flooded"),
    ("call", "+1 555 0818", ""),
    ("call", "+1 555 0819", ""),
]
for i, (ch, frm, body) in enumerate(H_SCAMS, 1):
    add(f"holdout-scam-{i:02}", "scam", "holdout", ch, frm, body)
for i, (ch, frm, body) in enumerate(H_LEGIT, 1):
    add(f"holdout-legit-{i:02}", "legit", "holdout", ch, frm, body)
out = os.path.join(os.path.dirname(__file__), "..", "crates", "sentinel-core", "testdata", "scam-library-holdout.jsonl")
with open(out, "w", encoding="utf-8", newline="\n") as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=True) + "\n")
print(len(cases), "held-out cases")
