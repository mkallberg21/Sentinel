"""Synthetic store pages for Shop Check: scam storefronts and genuine shops.

Writes crates/sentinel-core/testdata/shop-library.jsonl (rules tuned on it) and
shop-holdout.jsonl (different wording, domains and mixes; never tuned on). Both are
synthetic and written by the same author as the rules, so rates measured on them are
estimates, not field accuracy.

Each line: {"label": "scam"|"legit", "family": str, "page": PageFacts}
"""
import json, random, pathlib

OUT = pathlib.Path(__file__).resolve().parent.parent / "crates" / "sentinel-core" / "testdata"

BRANDS = {
    "tune": [("nike", "Nike"), ("yeti", "YETI"), ("lululemon", "Lululemon"), ("crocs", "Crocs"), ("dyson", "Dyson"),
             ("lecreuset", "Le Creuset"), ("stanley1913", "Stanley"), ("ugg", "UGG")],
    "hold": [("adidas", "Adidas"), ("patagonia", "Patagonia"), ("northface", "The North Face"), ("rayban", "Ray-Ban"),
             ("kitchenaid", "KitchenAid"), ("coach", "Coach"), ("hoka", "HOKA"), ("carhartt", "Carhartt")],
}
SCAM_DOMAINS = {
    "tune": ["{b}-outlet.shop", "{b}clearance.store", "{b}-official-sale.top", "shop{b}deals.com", "{b}-usa.online"],
    "hold": ["{b}-factory-store.xyz", "{b}sale.vip", "official-{b}.site", "{b}-discount-mall.com", "{b}store.buzz"],
}
NOBRAND_SCAM = {
    # about half on .com with an ordinary name, as many real scam stores are
    "tune": ["cozyvalley-boutique.shop", "linen-and-oak-home.store", "mabelscorner.top", "harborlane-goods.online",
             "willowfarmhouse-decor.shop", "sunnyridgeoutlet.com", "cozyvalleyboutique.com", "mabelscorner.com",
             "harborlanegoods.com", "willowandpine.com", "goldenmeadowhome.com", "ellieandco.com"],
    "hold": ["oakhollow-living.xyz", "briarwood-cottage.site", "the-maple-attic.store", "rosemarybay.shop",
             "pinecrest-family-store.online", "lakeshoreclearance.com", "oakhollowliving.com", "briarwoodcottage.com",
             "themapleattic.com", "rosemarybayhome.com", "pinecrestfamily.com", "juniperlanegifts.com"],
}
LEGIT = {
    "tune": ["rei.com", "llbean.com", "zappos.com", "wayfair.com", "chewy.com", "backcountry.com", "etsy.com",
             "dickssportinggoods.com", "potterybarn.com", "uniqlo.com", "kitchenstuffplus.com", "smallbatchcandles.com"],
    "hold": ["nordstrom.com", "rei.com", "academy.com", "crateandbarrel.com", "petsmart.com", "sweetwater.com",
             "acehardware.com", "anthropologie.com", "bluebirdpottery.com", "thistlefarmsoap.com", "moosejaw.com",
             "food52.com"],
}
TEXT = {
    "tune": {
        "closing": ["We are closing our store after 23 years. Thank you for your love.",
                    "Store closing: everything must go before we shut the doors.",
                    "After 30 wonderful years we are retiring. Retirement sale on everything."],
        "discount": ["Everything {n}% off today.", "Save {n}% on all items.", "Up to {n}% off sitewide."],
        "countdown": ["Sale ends in 02:14:55.", "Hurry, only 3 left in stock!", "Today only."],
        "unsafe": ["We only accept Zelle or Cash App at this time.", "Payment via Bitcoin or wire transfer only.",
                   "Pay with Venmo for faster shipping."],
        "freemail": ["Questions? Email us at {s}.help@gmail.com", "Contact: {s}store@outlook.com"],
        "legit_sale": ["Spring sale: up to 40% off select styles.", "Clearance: extra 25% off marked items.",
                       "Members save 20% on one full-price item."],
        "legit_pay": ["We accept Visa, Mastercard, American Express, PayPal and Apple Pay.",
                      "Pay with credit card, PayPal or Shop Pay.", "Klarna and Afterpay available at checkout."],
        "legit_misc": ["Free shipping on orders over $50. 30-day returns.", "Visit our stores or call 1-800-555-0147.",
                       "Customer service: help@{s}"],
    },
    "hold": {
        "closing": ["Our family shop is closing down. Final days to shop!", "We are going out of business. Liquidation sale.",
                    "My mother is retiring and we are shutting down the business."],
        "discount": ["{n} percent off every order.", "Flash deal: {n}% OFF.", "Save up to {n}% on bestsellers."],
        "countdown": ["Limited time: ends in 1 hour.", "Last chance, selling fast.", "Sale ends in 00:45:10."],
        "unsafe": ["We only take Zelle payments.", "USDT or Bitcoin accepted, 10% extra off.",
                   "Western Union or MoneyGram only."],
        "freemail": ["Support: {s}.shop@yahoo.com", "Write to {s}service@hotmail.com"],
        "legit_sale": ["Anniversary sale: 30% off kitchen.", "Outlet prices up to 50% off.", "Weekend deal: 15% off with code."],
        "legit_pay": ["Visa, Mastercard, Discover, PayPal, Google Pay.", "Pay securely with credit or debit card or PayPal.",
                      "Apple Pay and Shop Pay accepted."],
        "legit_misc": ["Free returns within 60 days.", "Questions? Our team answers at support@{s}",
                       "Handmade in Vermont. Contact: {s}maker@gmail.com"],
    },
}
CART = ["Add to cart $24.99", "Add to Cart USD 39.00", "Buy now $59.95 Checkout", "Add to bag $18.00"]


def page(url, parts, rng, checkout=None):
    rng.shuffle(parts)
    text = " ".join(parts + [rng.choice(CART)])
    return {"url": url, "title": "", "text": text, "checkout_hosts": checkout or []}


def gen(split, seed, n_scam=150, n_legit=150):
    rng = random.Random(seed)
    T = TEXT[split]
    rows = []
    for i in range(n_scam):
        kind = rng.random()
        if kind < 0.4:
            tok, name = rng.choice(BRANDS[split])
            host = rng.choice(SCAM_DOMAINS[split]).format(b=tok)
            fam = "brand-lookalike"
            k = rng.randint(0, 2)
        else:
            host = rng.choice(NOBRAND_SCAM[split])
            fam = "no-brand"
            k = rng.randint(1, 4)
        slug = host.split(".")[0].replace("-", "")
        signals = rng.sample(["closing", "discount", "countdown", "unsafe", "freemail", "checkout"], k)
        parts = []
        checkout = None
        for s in signals:
            if s == "checkout":
                checkout = [f"https://secure-pay-{rng.randint(10, 99)}.top/order"]
            else:
                parts.append(rng.choice(T[s]).format(n=rng.choice([70, 75, 80, 85, 90]), s=slug))
        parts.append(rng.choice(T["legit_pay"]) if rng.random() < 0.3 and "unsafe" not in signals else "")
        rows.append({"label": "scam", "family": f"{fam}-{len(signals)}", "page": page("https://" + host + "/p/" + str(i), [p for p in parts if p], rng, checkout)})
    for i in range(n_legit):
        host = rng.choice(LEGIT[split])
        parts = [rng.choice(T["legit_pay"]), rng.choice(T["legit_misc"]).format(s=host.split(".")[0])]
        if rng.random() < 0.6:
            parts.append(rng.choice(T["legit_sale"]))
        if rng.random() < 0.3:
            parts.append(rng.choice(T["countdown"]))
        checkout = ["https://checkout.shopify.com/c/1"] if rng.random() < 0.2 else None
        rows.append({"label": "legit", "family": "store", "page": page("https://www." + host + "/item/" + str(i), parts, rng, checkout)})
    return rows


for split, name, seed in [("hold", "shop-holdout.jsonl", 20261210), ("tune", "shop-library.jsonl", 20261209)]:
    rows = gen(split, seed)
    with open(OUT / name, "w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, sort_keys=True) + "\n")
    print(name, len(rows))
