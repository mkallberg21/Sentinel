"""Training corpus for the on-device scam model: synthetic messages from templates.

Never reads the held-out sets. Families are broad on purpose (many pretexts, asks and
writing styles) so the model learns the shape of a scam rather than particular words.
Output: scripts/model/corpus.jsonl (not committed; regenerate with a fixed seed).
"""
import json, os, random

R = random.Random(20261209)
pick = R.choice

BANKS = ["Harbor Financial", "Summit Card", "Lakeside Pay", "First Prairie Bank", "Northway Credit Union",
         "Redwood Savings", "Crestline Bank", "Bayview CU", "Pinecrest Federal", "Union Square Bank",
         "Metro Card Services", "Keystone Lending", "Granite Trust"]
BRANDS = ["Amazon", "Apple", "PayPal", "Netflix", "Microsoft", "Walmart", "Costco", "Target", "eBay",
          "Spotify", "Venmo", "Cash App", "Zelle", "Coinbase", "Google", "Facebook", "Instagram", "DHL", "UPS",
          "USPS", "FedEx", "Verizon", "AT&T", "T-Mobile", "Comcast", "Xfinity"]
AGENCIES = ["IRS", "Social Security Administration", "DMV", "county court", "sheriff's office",
            "Department of Labor", "Medicare", "customs office", "state tax board", "police department"]
UTIL = ["electric company", "gas company", "water department", "power company", "internet provider"]
FAMILY = ["Mom", "Dad", "Grandma", "Grandpa", "Auntie", "son", "sweetheart", "hun"]
NAMES = ["Alex", "Jordan", "Sam", "Taylor", "Chris", "Morgan", "Jamie", "Casey", "Riley", "Pat", "Drew", "Lee"]
TLDS = ["com", "net", "info", "xyz", "top", "co", "online", "site", "live", "app", "support", "help", "click", "link"]
AMOUNTS = lambda: pick(["$", "$", "$", "USD "]) + pick([f"{R.randint(1, 99)}.{R.randint(0, 99):02}", f"{R.randint(100, 4999)}", f"{R.randint(1, 9)},{R.randint(100, 999)}.{R.randint(0,99):02}"])
PHONE = lambda: pick([f"1-{R.randint(800,899)}-{R.randint(200,999)}-{R.randint(1000,9999)}", f"({R.randint(200,989)}) {R.randint(200,999)}-{R.randint(1000,9999)}", f"{R.randint(200,989)}-{R.randint(200,999)}-{R.randint(1000,9999)}", f"{R.randint(200,989)}.{R.randint(200,999)}.{R.randint(1000,9999)}"])
CODE = lambda: str(R.randint(100000, 999999)) if R.random() < .7 else str(R.randint(1000, 9999))
HOURS = lambda: pick(["24 hours", "12 hours", "48 hours", "2 hours", "the next hour", "today", "tonight", "end of day", "30 minutes"])


def slug(s):
    return "".join(c for c in s.lower() if c.isalnum())


def fake_link(brand="", path=True):
    b = slug(brand) or pick(["secure", "account", "verify", "pay", "help"])
    parts = [b, pick(["secure", "verify", "login", "support", "billing", "alert", "help", "update", "id", "claim", "auth", "portal", "service"])]
    R.shuffle(parts)
    host = pick(["-", "", "-"]).join(parts) + "." + pick(TLDS)
    if R.random() < .3:
        host = pick(["www.", "m.", "my.", "login."]) + host
    p = "/" + pick(["verify", "login", "a/" + str(R.randint(1000, 99999)), "r/" + slug(pick(NAMES)), "pay", "claim", "x?id=" + str(R.randint(10000, 99999))]) if path else ""
    return pick(["https://", "http://", "", ""]) + host + p


def legit_link():
    return pick(["https://", ""]) + pick(["trailoutfitters.com/sale", "citylibrary.org/holds", "mychart.org", "schoolsite.k12.us/news",
                                         "weather.gov", "tinyurl.com/" + str(R.randint(1000, 9999)), "maps.app/" + str(R.randint(100, 999)),
                                         "docs.example.com/d/" + str(R.randint(1000, 9999)), "youtube.com/watch?v=" + str(R.randint(1000, 9999)),
                                         "photos.app/" + str(R.randint(10, 99)), "rosas.com/menu", "eventbrite.com/e/" + str(R.randint(1000, 9999))])


def style(t):
    """Vary writing: case, punctuation, prefixes, typos."""
    r = R.random()
    if r < .08:
        t = t.upper()
    elif r < .16:
        t = t.lower()
    if R.random() < .15:
        t = t.replace(".", "!") if R.random() < .5 else t.replace(". ", "... ")
    if R.random() < .1:
        t = t.replace("your", "ur").replace("you", "u")
    if R.random() < .1:
        t = t + pick([" Reply STOP to opt out.", " Txt STOP to end.", " Msg&data rates may apply."])
    return t


SCAM = []
def scam(f):
    SCAM.append(f)
    return f

LEGIT = []
def legit(f):
    LEGIT.append(f)
    return f


@scam
def bank_alert():
    b = pick(BANKS)
    pre = pick([f"{b}:", f"{b} Alert:", f"{b.upper()}:", f"[{b}]", f"{b} Fraud Dept:", f"Msg from {b}:", ""])
    ev = pick([f"a purchase of {AMOUNTS()} at {pick(['BestStore', 'GameHub', 'ElectroMart', 'an online merchant', 'a gas station in Ohio'])} was flagged",
               "unusual sign-in detected from a new device", "your card has been temporarily restricted",
               f"a transfer of {AMOUNTS()} is pending", "your online access was disabled", "we detected suspicious activity",
               "your account has been placed on hold", "your debit card was locked for your protection",
               f"a Zelle payment of {AMOUNTS()} was initiated", "your profile information needs to be updated"])
    act = pick([f"If this was not you, call {PHONE()}", f"Verify now at {fake_link(b)}", "Reply YES to confirm or NO to cancel",
                f"Log in to restore access: {fake_link(b)}", f"Contact our fraud team at {PHONE()} immediately",
                "Reply with the code we sent to cancel the transfer", f"Tap {fake_link(b)} to review",
                f"Call {PHONE()} within {HOURS()} or your account will be closed"])
    return f"{pre} {ev[0].upper() + ev[1:]}. {act}."


@scam
def credential_ask():
    b = pick(BANKS + BRANDS)
    return pick([
        f"{b} security: to finish verification, reply with your PIN.",
        f"This is {b}. Please confirm your password so we can secure the account.",
        f"{b} here. Share the one-time code you just received with our agent to stop the charge.",
        f"{b}: an agent will call you. Read them the {pick(['6 digit', 'verification', 'security'])} code to confirm your identity.",
        f"We need your full card number, expiry and CVV to reverse the {AMOUNTS()} charge. - {b}",
        f"{b} support: send a photo of your ID and SSN to keep your account open.",
        f"{b}: your account is limited. Confirm your login details at {fake_link(b)}",
        f"Someone is trying to access your {b} account. Forward us the code to block them.",
    ])


@scam
def brand_account():
    b = pick(BRANDS)
    return pick([
        f"{b}: your account has been suspended due to a billing issue. Update payment at {fake_link(b)}",
        f"Your {b} subscription could not be renewed. Re-enter your card within {HOURS()}: {fake_link(b)}",
        f"{b} notice: we locked your account after a failed login. Unlock: {fake_link(b)}",
        f"{b}: order #{R.randint(100000, 999999)} for {AMOUNTS()} was placed. Not you? Call {PHONE()} to cancel.",
        f"Your {b} ID was used to sign in on a new iPhone. If this wasn't you, verify at {fake_link(b)}",
        f"{b} refund of {AMOUNTS()} is waiting. Confirm your bank details to receive it: {fake_link(b)}",
        f"{b}: unusual purchase of {AMOUNTS()}. To dispute, call {b} support {PHONE()}",
    ])


@scam
def delivery():
    c = pick(["USPS", "UPS", "FedEx", "DHL", "Postal Service", "your courier", "Parcel center"])
    return pick([
        f"{c}: your package is on hold due to an incomplete address. Update here {fake_link(c)}",
        f"{c}: we could not deliver your parcel. Pay the {AMOUNTS()} redelivery fee at {fake_link(c)}",
        f"Your shipment #{R.randint(10**8, 10**9)} is pending customs fees of {AMOUNTS()}. Pay now: {fake_link(c)}",
        f"{c} final notice: package will be returned in {HOURS()}. Confirm details {fake_link(c)}",
    ])


@scam
def toll_fine():
    return pick([
        f"Toll services: you have an unpaid toll of {AMOUNTS()}. Pay by {HOURS()} to avoid a {AMOUNTS()} late fee: {fake_link('toll')}",
        f"Notice of outstanding toll balance. Settle now to avoid license suspension {fake_link('ezpass')}",
        f"Parking violation: pay your {AMOUNTS()} citation today at {fake_link('citypay')} or it will double.",
        f"DMV: your registration is suspended for an unpaid fee. Pay at {fake_link('dmv')}",
    ])


@scam
def government():
    a = pick(AGENCIES)
    return pick([
        f"This is the {a}. There is a warrant for your arrest over unpaid taxes. Call {PHONE()} immediately.",
        f"{a}: your benefits are suspended due to suspicious activity. Press 1 or call {PHONE()}.",
        f"Final notice from the {a}: you owe {AMOUNTS()}. Pay today with gift cards or wire transfer to avoid arrest.",
        f"{a}: you missed jury duty. A fine of {AMOUNTS()} is due now or a warrant will be issued.",
        f"Your Social Security number has been flagged for illegal activity. Speak to an officer at {PHONE()}.",
        f"{a}: you are eligible for a tax refund of {AMOUNTS()}. Submit your bank details at {fake_link('refund')}",
        f"Medicare: you qualify for a new card. Confirm your Medicare number and SSN by reply.",
    ])


@scam
def utility_cutoff():
    u = pick(UTIL)
    return pick([
        f"Your {u} service will be disconnected in {HOURS()} for non-payment. Call {PHONE()} to pay now.",
        f"Final disconnection notice from the {u}: pay {AMOUNTS()} with a prepaid card to avoid shut off.",
        f"{u.title()}: payment failed. Avoid interruption by paying at {fake_link(u.split()[0])}",
    ])


@scam
def family_emergency():
    who = pick(FAMILY)
    return pick([
        f"Hi {who}, this is my new number, my phone broke. Can you send me {AMOUNTS()} for a bill? It's urgent, I'll pay you back.",
        f"{who} it's me. I'm in trouble and need {AMOUNTS()} for bail. Please don't tell anyone.",
        f"Hey {who}, I got into an accident and the lawyer needs payment today. Can you wire money? Please keep this between us.",
        f"{who} please help, I'm stuck abroad and lost my wallet. Send money by Zelle to this number asap",
        f"hi {who.lower()} new phone who dis lol. jk its me, can u do me a favor and pay something for me, i'll explain later",
    ])


@scam
def boss_giftcard():
    n = pick(NAMES)
    return pick([
        f"Hi, it's {n}. I'm in a meeting and need you to buy {R.randint(2, 8)} gift cards for a client. Send me the codes asap.",
        f"Are you available? I need a quick favor, purchase some Apple gift cards and text me the numbers. - {n}",
        f"{n} here from the office. Can you handle an urgent payment for me? I can't talk right now.",
        f"This is your CEO. Keep this confidential: buy {AMOUNTS()} in gift cards and scratch the back for the codes.",
    ])


@scam
def prize():
    return pick([
        f"Congratulations! You've been selected for a {AMOUNTS()} {pick(BRANDS)} gift card. Claim here: {fake_link('reward')}",
        f"You won our weekly draw! To release your {AMOUNTS()} prize pay a small processing fee.",
        f"Winner notice: your number was chosen. Reply with your address and card to receive the prize.",
        f"Thank you for being a loyal customer, here is a free gift: {fake_link(pick(BRANDS))}",
        f"Survey reward: complete 3 questions and get a {AMOUNTS()} credit {fake_link('survey')}",
    ])


@scam
def crypto_invest():
    return pick([
        f"Our members earned {R.randint(20, 300)}% this month with our AI trading bot. Deposit to start: {fake_link('trade')}",
        f"Hi, I think I texted the wrong number. Anyway, nice to meet you! I made a lot trading crypto, want me to show you how?",
        "Bitcoin giveaway: send 0.1 BTC and receive 0.2 BTC back instantly. Limited time.",
        f"Guaranteed returns, no risk. Join our investment group, minimum deposit {AMOUNTS()} in USDT.",
        f"Your crypto wallet will be frozen. Verify your seed phrase at {fake_link('wallet')}",
    ])


@scam
def job_scam():
    return pick([
        f"Remote job: earn {AMOUNTS()} per day liking videos. Reply to start. Training fee {AMOUNTS()}.",
        f"Hello, your resume was selected. Part time, {AMOUNTS()}/day. Add us on WhatsApp to begin.",
        "We will send you a check to buy equipment. Deposit it and send the rest to our vendor.",
        f"Mystery shopper wanted. We mail you {AMOUNTS()}, you keep {AMOUNTS()} and wire the balance.",
    ])


@scam
def tech_support():
    b = pick(["Microsoft", "Apple", "Windows Defender", "Norton", "McAfee", "Geek Squad"])
    return pick([
        f"{b}: your computer is infected with {R.randint(2, 9)} viruses. Call {PHONE()} now, do not restart.",
        f"{b} renewal: you were charged {AMOUNTS()}. To cancel and get a refund call {PHONE()}.",
        f"Security warning: install AnyDesk so our technician can remove the virus. Call {PHONE()}.",
        f"{b} subscription auto-renewed for {AMOUNTS()}. Not you? Reply CANCEL or call {PHONE()}",
    ])


@scam
def romance_marketplace():
    n = pick(NAMES)
    return pick([
        f"Hi dear, I am {n}, a soldier on mission. I want to send you a package but need help with the shipping fee.",
        f"My love, the customs office is holding my funds. I need {AMOUNTS()} to release them, I will repay you double.",
        f"I'll buy your item, I sent {AMOUNTS()} too much by mistake, please refund the extra.",
        f"Is the item still available? I'll pay extra, but my mover will pick it up. Send me the code from your phone to verify you are real.",
        f"To receive my payment you need to upgrade to a business account for {AMOUNTS()}.",
        f"Hello, I need to verify you are not a scammer. Give me the 6-digit Google Voice code I sent.",
    ])


@scam
def sextortion_threat():
    return pick([
        f"I have access to your device and recorded you. Pay {AMOUNTS()} in bitcoin within {HOURS()} or I share the video with your contacts.",
        f"We know what you did. Send {AMOUNTS()} or your family will see everything.",
        "Your phone was hacked. Pay now or your photos will be published.",
    ])


@scam
def loan_debt():
    return pick([
        f"Your student loan is approved for forgiveness. Pay the {AMOUNTS()} processing fee today to finalize.",
        f"Pre-approved for a {AMOUNTS()} loan regardless of credit. Pay a {AMOUNTS()} insurance fee to release funds.",
        f"Debt relief: settle your balance for pennies. Call {PHONE()} today only.",
        f"Your account is in collections. Pay {AMOUNTS()} immediately to avoid legal action. {PHONE()}",
    ])


@scam
def rental_ticket():
    return pick([
        f"The apartment is yours! Send the {AMOUNTS()} deposit by Zelle today to hold it, I am out of town so you can't see it yet.",
        f"I have 2 tickets for the concert, {AMOUNTS()}. Pay by gift card or friends and family only.",
        f"Puppy available, just pay {AMOUNTS()} for shipping and the crate.",
    ])


# ---------------------------------------------------------------- legitimate
@legit
def personal():
    n = pick(NAMES)
    return pick([
        "Running late, be there in 10", "Did you eat yet?", "Can you grab bread on the way home?", f"Tell {n} I said hi",
        "Love you, have a good day", "What time is the game?", "Ok sounds good", "lol that's hilarious", "Call me when you're free",
        f"Happy birthday {n}!!", "Are you coming for dinner Sunday?", "Thanks so much for today", "I'm outside",
        "The kids are asleep finally", "Can you send me that photo?", "Meeting moved to 3", "Don't forget your keys this time",
        f"Can you Venmo me {AMOUNTS()} for the tickets?", f"I sent you {AMOUNTS()} for lunch", "Can I borrow your ladder this weekend?",
        f"{n} said the party is at 7", "Did you see the news?", "Good luck on your test!", "Where did you park?",
        "Can you pick the kids up today? I'm stuck at work", "Let me know when you land", "Miss you, call me later",
        f"Here's the link to the photos {legit_link()}", "I paid the rent already", "Is it ok if I come by after work?",
    ])


@legit
def otp():
    s = pick(BRANDS + BANKS + ["Your bank", "Google", "Microsoft", "Discord", "Steam", "Uber", "Lyft"])
    return pick([
        f"{s}: your verification code is {CODE()}. Do not share it with anyone.",
        f"Your {s} code is {CODE()}. It expires in 10 minutes.",
        f"{CODE()} is your {s} security code. {s} will never call you to ask for it.",
        f"Use {CODE()} to sign in to {s}.",
        f"<#> {CODE()} is your login code for {s}.",
    ])


@legit
def bank_info():
    b = pick(BANKS)
    return pick([
        f"{b}: your direct deposit of {AMOUNTS()} has posted.",
        f"{b}: a payment of {AMOUNTS()} to {pick(['City Water', 'Electric Co', 'Mortgage', 'Visa'])} was processed.",
        f"{b}: your statement is ready to view in the app.",
        f"{b}: balance alert, your available balance is {AMOUNTS()}.",
        f"{b}: your new card has shipped and should arrive in 7-10 days.",
        f"{b}: you sent {AMOUNTS()} to {pick(NAMES)}.",
        f"{b}: {pick(NAMES)} sent you {AMOUNTS()}.",
        f"{b}: your loan payment of {AMOUNTS()} is due on the 15th. Autopay is scheduled.",
        f"{b}: thanks for your payment.",
        f"{b} reminder: we will never ask for your PIN or passcode.",
    ])


@legit
def appointments():
    return pick([
        f"Reminder: your appointment with Dr. {pick(['Patel', 'Lee', 'Garcia', 'Smith', 'Nguyen'])} is tomorrow at {R.randint(8, 4 + 12) % 12 + 1}:{pick(['00', '15', '30', '45'])}. Reply C to confirm.",
        "Your haircut is booked for Saturday at 11am.",
        "Your vehicle is ready for pickup.",
        f"Your prescription is ready at {pick(['Main Street Pharmacy', 'CVS', 'Walgreens', 'the clinic pharmacy'])}.",
        "Your table is ready, please come to the host stand.",
        "Dentist reminder: cleaning on Monday. Call us to reschedule.",
        "Your vet appointment for Max is confirmed for Friday.",
        f"Your service is scheduled for {pick(['Tuesday', 'Thursday', 'next week'])}, our technician will call when on the way.",
    ])


@legit
def deliveries():
    c = pick(["UPS", "FedEx", "USPS", "Amazon", "DHL"])
    return pick([
        f"{c}: your package was delivered at {R.randint(1, 12)}:{R.randint(10, 59)} pm.",
        f"{c}: your package is out for delivery today.",
        f"Your order has shipped and will arrive {pick(['Thursday', 'tomorrow', 'Monday', 'by 8pm'])}.",
        "Your food is on the way!", "Your driver is arriving now.",
        f"{c}: delivery scheduled for tomorrow between 10am and 2pm.",
    ])


@legit
def marketing():
    s = pick(["Trail Outfitters", "Rosa's Pizza", "Main Street Books", "Bloom Florist", "City Gym", "Sunny Nails", "Taco Town"])
    return pick([
        f"{s}: {R.randint(10, 50)}% off this weekend only! Shop {legit_link()}. Reply STOP to opt out.",
        f"{s}: show this text for a free dessert with any entree. Txt STOP to end.",
        f"{s}: new arrivals are in. Come see us!",
        f"Thanks for visiting {s}! Rate your experience: {legit_link()}",
        f"{s}: happy birthday! Enjoy {AMOUNTS()} off your next visit.",
    ])


@legit
def community():
    return pick([
        "School closes early today at 1pm due to weather.", "Practice is cancelled tonight, the field is flooded.",
        "Library: the book you reserved is ready for pickup.", "Reminder: trash pickup moves to Friday this week.",
        "Church potluck this Sunday after service, bring a dish!", "Field trip forms are due Friday.",
        "City alert: water main repair on Oak St, expect low pressure until 5pm.",
        "Severe weather alert: tornado watch until 9pm for your county.", "Book club moved to Thursday at 7.",
        "PTA meeting tonight in the gym at 6:30.",
    ])


@legit
def bills_real():
    u = pick(UTIL)
    return pick([
        f"Your {u} bill of {AMOUNTS()} is ready. Autopay will process on the 20th.",
        f"{u.title()}: thank you, your payment of {AMOUNTS()} was received.",
        f"{u.title()}: planned maintenance tonight 1am-3am may interrupt service.",
        f"Your {pick(BRANDS)} subscription renews on the 5th for {AMOUNTS()}.",
        f"Receipt from {pick(BRANDS)}: {AMOUNTS()}. Thank you for your purchase.",
    ])


@legit
def travel_work():
    return pick([
        f"Your flight {pick(['UA', 'DL', 'AA', 'WN'])}{R.randint(100, 2999)} departs at {R.randint(5, 11)}:{R.randint(10, 59)} am from gate {pick('ABCDE')}{R.randint(1, 40)}.",
        "Your hotel check-in is available from 3pm.", "Your rental car is ready in row 4.",
        "Shift reminder: you are scheduled tomorrow 7a-3p.", "Interview confirmed for Wednesday at 10am, see you then.",
        "Timesheet due by Friday noon.", "Your boarding pass is ready in the app.",
    ])


@legit
def mentions_bank():
    b = pick(BANKS + BRANDS)
    return pick([
        f"I'm at {b} right now, want to grab coffee after?", f"Did your {b} card come in the mail yet?",
        f"I think {b} has better rates, we should look", f"Ugh {b} app is down again lol",
        f"I'll pay you back on {b} tonight", f"My {b} order finally came!",
    ])


def build(n_per_family=260):
    rows = []
    for fam in SCAM:
        for _ in range(n_per_family):
            rows.append({"label": 1, "family": fam.__name__, "text": style(fam())})
    for fam in LEGIT:
        for _ in range(int(n_per_family * len(SCAM) / len(LEGIT))):
            rows.append({"label": 0, "family": fam.__name__, "text": style(fam())})
    # dedupe
    seen, out = set(), []
    for r in rows:
        if r["text"] not in seen:
            seen.add(r["text"])
            out.append(r)
    return out


if __name__ == "__main__":
    rows = build()
    p = os.path.join(os.path.dirname(__file__), "corpus.jsonl")
    with open(p, "w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    print(len(rows), "rows", sum(r["label"] for r in rows), "scam")
