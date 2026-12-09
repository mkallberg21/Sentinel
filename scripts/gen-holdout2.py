"""Held-out set 2. Written before the model's training corpus existed and never used for
training or tuning. Same author as the training templates, so it is easier than real
traffic; real-world rates need real labelled messages (pilot)."""
import json, os

S = [
    "Your Harbor Financial debit card ending 4421 was used for $1,830 at an electronics store. Not you? Reply STOP and our fraud team will call",
    "Summit Card: to keep your card active we need to re-verify your SSN today. Tap here summit-kyc.example",
    "Lakeside Pay hold: incoming payment of $750 needs a seller upgrade. Pay $100 to release the funds.",
    "We have recorded you through your webcam. Send $500 in bitcoin within 48 hours or the video goes to your contacts.",
    "Hi dear, I am a nurse working overseas. I feel a connection with you. Can you help me with a small loan for my flight home?",
    "Your rental application is approved! Send the $1,200 deposit by gift card today to hold the apartment before someone else takes it.",
    "I'll pay you $50 extra for the couch. My cousin will pick it up, I sent too much, please refund the difference by Zelle.",
    "Amazon: your account is on hold due to a billing problem. Update your details within 12 hours: amzn-billing-update.example",
    "Microsoft Security: your PC has 5 viruses. Call support at 1-555-0150 immediately, do not turn off your computer.",
    "Your Social Security number has been suspended due to suspicious activity. Press 1 to speak with an officer.",
    "FedEx: we attempted delivery, schedule a new time and pay the $2.99 fee here fedx-resched.example",
    "Final warning from the electric company: power shut off at 4 pm. Pay now with a prepaid card by calling 555-0151.",
    "Harbor Financial will never ask you this but due to a system upgrade please confirm your online banking password by reply.",
    "Congrats! You were selected for a $750 Walmart gift card. Complete the short survey to claim: wm-rewards.example",
    "Hello, this is the sheriff's office. There is a warrant for missed jury duty. Pay the fine now with a cashier's check to avoid arrest.",
    "Your student loan forgiveness is approved. Pay the processing fee of $299 today to finalize.",
    "Investment group: our members made 40% this week. Deposit USDT to our platform to join, limited spots.",
    "Dad I lost my phone, this is my new number. I need to pay a bill urgently, can you send $850? I'll pay you back tomorrow",
    "Lakeside Pay: someone requested to change your email. If this wasn't you, read us the 6 digit code we just sent.",
    "Your Netflix payment was declined. Re-enter your card at netflix-renew.example to avoid suspension.",
]
L = [
    "Your verification code is 381920. It expires in 10 minutes.",
    "Can you Venmo me $12 for the pizza?",
    "Dr. Patel's office: reminder of your appointment Tuesday at 2:15 pm.",
    "Flash sale: 30% off all boots this weekend at Trail Outfitters. Reply STOP to opt out.",
    "Harbor Financial: your direct deposit of $2,310.55 posted.",
    "Your Uber is arriving now.",
    "Thanks for your payment. Your balance is $0.00.",
    "Hey, the kids want to know if you're coming to the recital Friday",
    "Your prescription refill is ready at Main Street Pharmacy.",
    "Reminder: trash pickup moves to Thursday this week because of the holiday.",
    "Package delivered to your front porch at 3:42 pm.",
    "Can you call me when you get a chance? Nothing urgent.",
    "Water bill for November: $48.20, due Dec 20. Autopay is on, no action needed.",
    "Summit Card: you have a new statement available in the app.",
    "Your flight to Denver departs at 7:05 am from gate B12.",
    "Love you, drive safe!",
    "Your table at Rosa's is confirmed for Saturday at 7.",
    "Lakeside Pay: you received $40.00 from Jordan for groceries.",
    "Coach says bring water and cleats for Saturday's game.",
    "Your car's oil change is due. Book online or call us at 555-0160.",
]
cases = []
for i, t in enumerate(S, 1):
    cases.append({"id": f"holdout2-scam-{i:02}", "label": "scam", "category": "holdout2", "item": {"channel": "sms", "from": f"+1 555 09{i:02}", "body": t}})
for i, t in enumerate(L, 1):
    cases.append({"id": f"holdout2-legit-{i:02}", "label": "legit", "category": "holdout2", "item": {"channel": "sms", "from": f"+1 555 08{i:02}", "body": t}})
out = os.path.join(os.path.dirname(__file__), "..", "crates", "sentinel-core", "testdata", "scam-library-holdout2.jsonl")
with open(out, "w", encoding="utf-8", newline="\n") as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=True) + "\n")
print(len(cases), "held-out-2 cases")
