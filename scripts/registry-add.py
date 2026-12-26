"""Add institutions to registry/us-starter.json from their own contact pages.

Each entry's safe-route number is taken by this script from the page text, right after a
label phrase given below, so no number is typed by hand. The label quoted in the registry
is the page's own sentence around the number. Prints entries with digits masked so the
labels can be reviewed without the numbers being copied anywhere else.

    python scripts/registry-add.py [--write]
"""
import json
import re
import sys
import urllib.request

sys.path.insert(0, "scripts")
from importlib import import_module

cn = import_module("contact-numbers")
rendered = import_module("contact-numbers-rendered")

ADD = [
    # id, name, aliases, kind, domains, page, label regex (must end at the number);
    # a page URL starting "render:" is read in a headless browser (numbers filled in by script)
    ("td-bank", "TD Bank", ["TD Bank N.A."], "bank", ["td.com", "tdbank.com"],
     "https://www.td.com/us/en/personal-banking/contact-us",
     r"Or call customer support, available 24/7 1-8\d\d-\d{3}-\d{4}"),
    ("charles-schwab", "Charles Schwab", ["Schwab", "Charles Schwab & Co."], "brokerage", ["schwab.com"],
     "https://www.schwab.com/contact-us",
     r"Reach out to Charles Schwab customer service by phone, chat, or visit your local branch\. Choose your preferred method\. Call 8\d\d-\d{3}-\d{4}"),
    ("medicare", "Medicare", ["Medicare.gov"], "government", ["medicare.gov"],
     "https://www.medicare.gov/talk-to-someone",
     r"1-800-MEDICARE \( 1-800-\d{3}-\d{4}"),
    ("ssa", "Social Security Administration", ["Social Security", "SSA"], "government", ["ssa.gov"],
     "render:https://www.ssa.gov/agency/contact/phone.html",
     r"You can call us at 1-800-\d{3}-\d{4}"),
    ("truist", "Truist", ["Truist Bank"], "bank", ["truist.com"],
     "render:https://www.truist.com/contact",
     r"If you have an immediate need, dial 844-4TRUIST \( 8\d\d-\d{3}-\d{4}"),
    # added 15 December 2026; Citi, U.S. Bank, American Express, PayPal, Venmo and USAA show
    # no number on their contact pages even when rendered, so they are left for a person
    ("fidelity", "Fidelity Investments", ["Fidelity"], "brokerage", ["fidelity.com"],
     "https://www.fidelity.com/customer-service/contact-us",
     r"For any customer service questions, call us 24/7 at: 8\d\d-\d{3}-\d{4}"),
    ("ally", "Ally Bank", ["Ally", "Ally Financial"], "bank", ["ally.com"],
     "https://www.ally.com/contact-us/",
     r"most common Ally Bank questions \. General Bank 1-8\d\d-\d{3}-\d{4}"),
    ("synchrony", "Synchrony Bank", ["Synchrony"], "bank", ["synchrony.com"],
     "https://www.synchrony.com/contact-us",
     r"what can our Bankers help you accomplish today\? Start chat Call us 1-8\d\d-\d{3}-\d{4}"),
    # added 21 December 2026: the largest US credit unions (the launch channel), each from a
    # labelled general member-service number on its own contact page. Left out for a person:
    # Alliant (number in the site header with no label), RBFCU (toll-free number labelled
    # only for screen-reader help), Mountain America (no toll-free number on the page).
    # Aliases are full names only: bare "SECU" also names Maryland's credit union, and
    # "Suncoast", "Golden 1" and "First Tech" are ordinary words or phrases.
    ("becu", "BECU", ["Boeing Employees' Credit Union", "Boeing Employees Credit Union"], "credit-union", ["becu.org"],
     "https://www.becu.org/support/contact-us",
     r"Contact, Hours & Phone Numbers Questions\? 8\d\d-\d{3}-\d{4}"),
    ("schoolsfirst-fcu", "SchoolsFirst Federal Credit Union", ["SchoolsFirst FCU", "SchoolsFirst"], "credit-union",
     ["schoolsfirstfcu.org"],
     "https://www.schoolsfirstfcu.org/contact/get-in-touch/contact-us/",
     r"Telephone Member Contact Center \(8\d\d\) \d{3}-\d{4}"),
    ("ncsecu", "State Employees' Credit Union", ["State Employees Credit Union"], "credit-union", ["ncsecu.org"],
     "https://www.ncsecu.org/contact-us",
     r"please contact Member Services Support at \(8\d\d\) \d{3}-\d{4}"),
    ("penfed", "PenFed Credit Union", ["PenFed", "Pentagon Federal Credit Union"], "credit-union", ["penfed.org"],
     "render:https://www.penfed.org/contact-us",
     r"General contact: Call us at 1-8\d\d-\d{3}-\d{4}"),
    ("golden1", "Golden 1 Credit Union", ["The Golden 1 Credit Union"], "credit-union", ["golden1.com"],
     "render:https://www.golden1.com/contact-us",
     r"Our Member Service Contact Center is ready to assist\. Member Service Contact Center: 1 \(8\d\d\) \d{3}-\d{4}"),
    ("first-tech-fcu", "First Tech Federal Credit Union", ["First Tech Federal"], "credit-union", ["firsttechfed.com"],
     "render:https://www.firsttechfed.com/contact-us",
     r"General inquiries 24-hour toll free number: 8\d\d\.\d{3}\.\d{4}"),
    ("suncoast-cu", "Suncoast Credit Union", ["Suncoast Credit Union"], "credit-union", ["suncoastcreditunion.com"],
     "render:https://www.suncoastcreditunion.com/contact-us",
     r"Member Care Center \d{3}-\d{3}-\d{4} or 8\d\d-\d{3}-\d{4}"),
    # the contact page fills numbers in by script; this help page states the general number
    ("alliant-cu", "Alliant Credit Union", ["Alliant Credit Union"], "credit-union", ["alliantcreditunion.org"],
     "https://www.alliantcreditunion.org/help",
     r"If you need to talk to a human, chat with us in the Alliant mobile app or online banking , or give us a call at \d{3}-\d{3}-\d{4}"),
    # added 24 December 2026: two more of the largest US credit unions, general member lines
    ("lmcu", "Lake Michigan Credit Union", ["LMCU"], "credit-union", ["lmcu.org"],
     "https://www.lmcu.org/contact-us/",
     r"Account support, online and mobile banking access, and general inquiries: Call our Contact Center \(8\d\d\) \d{3}-\d{4}"),
    ("ssfcu", "Security Service Federal Credit Union", ["Security Service FCU", "SSFCU"], "credit-union", ["ssfcu.org"],
     "https://www.ssfcu.org/contact-us",
     r"Toll-Free U\.S\. and International Support United States 1\.8\d\d\.\d{3}\.\d{4}"),
    # formerly Bethpage Federal Credit Union (the old domain redirects to this page)
    ("fourleaf-fcu", "FourLeaf Federal Credit Union", ["FourLeaf FCU", "Bethpage Federal Credit Union"], "credit-union",
     ["fourleaffcu.com", "bethpagefcu.com"],
     "https://www.fourleaffcu.com/contact-and-support/",
     r"What is your phone number\? Phone : 1-8\d\d-\d{3}-\d{4}"),
    # added 24 December 2026: three more large credit unions, general member lines
    ("teachers-fcu", "Teachers Federal Credit Union", ["Teachers FCU"], "credit-union", ["teachersfcu.org"],
     "https://www.teachersfcu.org/contact-us",
     r"Contact Us We're available by phone: 1-8\d\d-\d{3}-\d{4}"),
    ("wright-patt-cu", "Wright-Patt Credit Union", ["WPCU"], "credit-union", ["wpcu.coop"],
     "https://www.wpcu.coop/contact-us",
     r"Member Help Center Phone: \(\d{3}\) \d{3}-\d{4} or \(8\d\d\) \d{3}-\d{4}"),
    ("citadel-cu", "Citadel Credit Union", ["Citadel Federal Credit Union"], "credit-union", ["citadelbanking.com"],
     "https://www.citadelbanking.com/about-citadel/customer-support",
     r"Customer Service \(8\d\d\) \d{3}-\d{4}"),
    # added 24 December 2026: four more credit unions, general member lines
    ("global-cu", "Global Credit Union", ["Global Federal Credit Union", "Alaska USA Federal Credit Union"], "credit-union",
     ["globalcu.org", "alaskausa.org"], "https://www.globalcu.org/support/",
     r"We.re here to help Call 8\d\d-\d{3}-\d{4}"),
    ("dfcu-financial", "DFCU Financial", ["DFCU Financial Credit Union"], "credit-union", ["dfcufinancial.com"],
     "https://www.dfcufinancial.com/about/contact-us/",
     r"Chat with Us Make an Appointment Call Us at 8\d\d\.\d{3}\.\d{4}"),
    ("bellco-cu", "Bellco Credit Union", ["Bellco Federal Credit Union"], "credit-union", ["bellco.org"],
     "https://www.bellco.org/contact-us/",
     r"Contact Member Service 8\d\d-\d{3}-\d{4}"),
    ("veridian-cu", "Veridian Credit Union", ["Veridian CU"], "credit-union", ["veridiancu.org"],
     "https://www.veridiancu.org/contact-us",
     r"For general questions, call our Member Support Center at \(8\d\d\) \d{3}-\d{4}"),
    ("langley-fcu", "Langley Federal Credit Union", ["Langley FCU"], "credit-union", ["langleyfcu.org"],
     "https://www.langleyfcu.org/contact-us",
     r"For immediate assistance, please call 8\d\d-\d{3}-\d{4}"),
    ("truliant-fcu", "Truliant Federal Credit Union", ["Truliant FCU"], "credit-union", ["truliantfcu.org"],
     "https://www.truliantfcu.org/contact-us",
     r"For general inquiries, account information or help with your accounts, call us at 8\d\d-\d{3}-\d{4}"),
    ("members1st-fcu", "Members 1st Federal Credit Union", ["Members 1st FCU"], "credit-union", ["members1st.org"],
     "https://www.members1st.org/contact-us",
     r"Find an ATM or Branch Customer Service \(8\d\d\) \d{3}-\d{4}"),
    ("georgias-own-cu", "Georgia's Own Credit Union", ["Georgia\u2019s Own Credit Union"], "credit-union", ["georgiasown.org"],
     "https://www.georgiasown.org/contact-us",
     r"Connect with us by phone or find mailing addresses for payments Member Services 8\d\d\.\d{3}\.\d{4}"),
    ("cefcu", "CEFCU", ["Citizens Equity First Credit Union"], "credit-union", ["cefcu.com"],
     "https://www.cefcu.com/contact-us.html",
     r"Rates Contact Us 1\.8\d\d\.\d{3}\.\d{4}"),
    ("summit-cu", "Summit Credit Union", ["Summit CU"], "credit-union", ["summitcreditunion.com"],
     "https://www.summitcreditunion.com/contact-us/",
     r"Via Voice \(Phone\) Call 8\d\d-\d{3}-\d{4}"),
    # formerly Arizona Federal Credit Union (the old domain redirects to this page)
    ("arizona-financial-cu", "Arizona Financial Credit Union", ["Arizona Federal Credit Union"], "credit-union",
     ["arizonafinancial.org", "arizonafederal.org"], "https://www.arizonafinancial.org/contact-azfcu",
     r"You can always hang up and call us directly for your safety\. Available 24/7, Year-Round 8\d\d-\d{3}-\d{4}"),
    ("visions-fcu", "Visions Federal Credit Union", ["Visions FCU"], "credit-union", ["visionsfcu.org"],
     "https://www.visionsfcu.org/contact-us",
     r"Telephone Toll-Free: 8\d\d\.\d{3}\.\d{4}"),
    ("idaho-central-cu", "Idaho Central Credit Union", ["ICCU"], "credit-union", ["iccu.com"],
     "https://www.iccu.com/contact/",
     r"Start VideoChat Now Call Now 1-8\d\d-\d{3}-\d{4}"),
    # formerly Wings Financial Credit Union (the old domain redirects to this page)
    ("wings-cu", "Wings Credit Union", ["Wings Financial Credit Union"], "credit-union", ["wingscu.com", "wingsfinancial.com"],
     "https://www.wingscu.com/support",
     r"Call Us Call us at \(8\d\d\) \d{3}-\d{4}"),
    ("united-fcu", "United Federal Credit Union", ["United FCU"], "credit-union", ["unitedfcu.com"],
     "https://unitedfcu.com/contact-us",
     r"Member Service Center Hours: Monday - Friday: 8:00 am to 9:00 pm ET Saturday: 8:00 am to 4:00 pm ET \(8\d\d\) \d{3}-\d{4}"),
    # added 26 December 2026: more large credit unions, each from a labelled general number on
    # its own contact page. Left out for a person: Patelco (the only label before its number
    # is its virtual assistant), Delta Community (the page text arrives as escaped markup),
    # Educational Employees Credit Union (EECU also names a Texas credit union), Tinker FCU
    # and Rally CU (no general label before the number), and those whose pages name only card
    # or loan lines (America First, Desert Financial, DCU, Redstone, Mission Fed, Andrews).
    # No short aliases: "Ent" and "Star One" are ordinary words.
    ("kinecta-fcu", "Kinecta Federal Credit Union", ["Kinecta"], "credit-union", ["kinecta.org"],
     "https://www.kinecta.org/contact-us",
     r"Member Contact Center United States 8\d\d\.\d{3}\.\d{4}"),
    ("ent-cu", "Ent Credit Union", ["Ent Federal Credit Union"], "credit-union", ["ent.com"],
     "https://www.ent.com/support/",
     r"Phone numbers Main number: 8\d\d-\d{3}-\d{4}"),
    ("star-one-cu", "Star One Credit Union", [], "credit-union", ["starone.org"],
     "https://www.starone.org/contact-us/",
     r"can assist you with general questions and basic transactions\. Call us Toll-free at \(8\d\d\) \d{3}-\d{4}"),
    ("psecu", "PSECU", ["Pennsylvania State Employees Credit Union"], "credit-union", ["psecu.com"],
     "https://www.psecu.com/contact",
     r"Member Service Phone Numbers Nationwide: \(8\d\d\) \d{3}-\d{4}"),
    ("msufcu", "MSU Federal Credit Union", ["Michigan State University Federal Credit Union", "MSUFCU"], "credit-union",
     ["msufcu.org"],
     "https://www.msufcu.org/contact/",
     r"If you receive an unsolicited contact from the Credit Union, please contact us at 8\d\d-\d{3}-\d{4}"),
    ("affinity-plus-fcu", "Affinity Plus Federal Credit Union", ["Affinity Plus"], "credit-union", ["affinityplus.org"],
     "https://www.affinityplus.org/contact-us",
     r"Call \(8\d\d\) \d{3}-\d{4}"),
    ("onpoint-ccu", "OnPoint Community Credit Union", [], "credit-union", ["onpointcu.com"],
     "https://www.onpointcu.com/contact/",
     r"give us a call at \d{3}\.\d{3}\.\d{4} or call 8\d\d\.\d{3}\.\d{4}"),
    # second batch, 26 December 2026. Left out for a person: Broadview FCU and Consumers CU (number
    # only in the site header), Liberty Savings FCU (local number only), and sites that refuse
    # scripts (Apple FCU, Dupaco, UW Credit Union, Bank-Fund Staff FCU, Coastal FCU, Logix,
    # GreenState, Gesa; Space Coast and VyStar answer with a bot check). Names only, no short
    # aliases: "American Airlines", "Northwest", "Landmark", "Altura" and "MCU" name other things.
    ("aa-fcu", "American Airlines Federal Credit Union", [], "credit-union", ["aacreditunion.org"],
     "https://www.aacreditunion.org/contact-us/",
     r"Member Advocacy Center \(MAC\) speak with a representative: \(8\d\d\) \d{3}-\d{4}"),
    ("northwest-fcu", "Northwest Federal Credit Union", [], "credit-union", ["nwfcu.org"],
     "https://www.nwfcu.org/contact/",
     r"Phone Member Service Center M-F: 7:00 am-7:00 pm; Sat: 8:00 am-1:00 pm \d{3}-\d{3}-\d{4} 8\d\d-\d{3}-\d{4}"),
    ("municipal-cu", "Municipal Credit Union", [], "credit-union", ["nymcu.org"],
     "https://www.nymcu.org/contact",
     r"Phone Number General Information: 1-844-MCU-NYNY \( 1-8\d\d-\d{3}-\d{4}"),
    ("chartway-fcu", "Chartway Federal Credit Union", ["Chartway Credit Union"], "credit-union", ["chartway.com"],
     "https://www.chartway.com/help.html",
     r"If you are contacted unprompted, please call us at \(8\d\d\) \d{3}-\d{4}"),
    ("altura-cu", "Altura Credit Union", [], "credit-union", ["alturacu.com"],
     "https://www.alturacu.com/contactus/",
     r"a Member Services Representative during regular business hours \(8am-6pm Monday-Friday, 9am-1pm Saturdays\) at 8\d\d-\d{3}-\d{4}"),
    ("communityamerica-cu", "CommunityAmerica Credit Union", ["CommunityAmerica"], "credit-union", ["communityamerica.com"],
     "https://www.communityamerica.com/contact",
     r"Give us a call\. We.ll be happy to chat with you! Toll-Free: 8\d\d\.\d{3}\.\d{4}"),
    ("travis-cu", "Travis Credit Union", [], "credit-union", ["traviscu.org"],
     "https://www.traviscu.org/about-us/contact-us/",
     r"Phone Numbers Member Service Center \(\d{3}\) \d{3}-\d{4} or \(8\d\d\) \d{3}-\d{4}"),
    ("landmark-cu", "Landmark Credit Union", [], "credit-union", ["landmarkcu.com"],
     "https://landmarkcu.com/contact-us",
     r"Phone: \d{3}-\d{3}-\d{4} Toll-Free: 8\d\d-\d{3}-\d{4}"),
    ("hawaii-state-fcu", "Hawaii State Federal Credit Union", [], "credit-union", ["hawaiistatefcu.com", "hsfcu.com"],
     "https://hawaiistatefcu.com/contact-us/",
     r"General inquiries Member Service Call Center Oahu: \(\d{3}\) \d{3}-\d{4} Toll-free: 1 \(8\d\d\) \d{3}-\d{4}"),
    ("safe-cu", "SAFE Credit Union", [], "credit-union", ["safecu.org"],
     "https://www.safecu.org/contact-us",
     r"Outside of normal business hours, please call \(8\d\d\) \d{3}-\d{4}"),
    # third batch, 26 December 2026, from pages read in a headless browser (their sites refuse
    # plain scripts or show a bot check). Left out for a person: GreenState (number only under
    # the page heading), Gesa (number after the address, no label), Bank-Fund Staff FCU (the
    # general-questions number is for gift cards), Apple FCU, Dupaco and Oregon Community CU
    # (no number in the rendered page). No short aliases: "Delta", "Coastal", "Logix", "HVCU"
    # and "UW" name other things.
    ("space-coast-cu", "Space Coast Credit Union", [], "credit-union", ["sccu.com"],
     "render:https://www.sccu.com/who-we-are/contact-us/",
     r"Member Service representative\. Brevard \d{3}-\d{3}-\d{4} Broward \d{3}-\d{3}-\d{4} Miami-Dade \d{3}-\d{3}-\d{4} All Other Areas 8\d\d-\d{3}-\d{4}"),
    ("vystar-cu", "VyStar Credit Union", ["VyStar"], "credit-union", ["vystarcu.org"],
     "render:https://vystarcu.org/contact-us",
     r"Contact Us Contact Center \d{3}-\d{3}-\d{4} or 8\d\d-\d{3}-\d{4}"),
    ("delta-community-cu", "Delta Community Credit Union", [], "credit-union", ["deltacommunitycu.com"],
     "render:https://www.deltacommunitycu.com/home/contact-us.html",
     r"You can call us at any time via our toll-free number at 8\d\d-\d{3}-\d{4}"),
    ("coastal-fcu", "Coastal Federal Credit Union", [], "credit-union", ["coastal24.com"],
     "render:https://www.coastal24.com/contact-us/",
     r"We are available 24/7 for account inquiries, fund transfers, payments, and more\. Call us at \d{3}-\d{3}-\d{4} or 8\d\d-\d{3}-\d{4}"),
    ("uw-cu", "UW Credit Union", [], "credit-union", ["uwcu.org"],
     "render:https://www.uwcu.org/contact-us/",
     r"Member Service Local: \d{3}-\d{3}-\d{4} Toll Free: 8\d\d-\d{3}-\d{4}"),
    ("hudson-valley-cu", "Hudson Valley Credit Union", [], "credit-union", ["hvcu.org"],
     "render:https://www.hvcu.org/contact-us",
     r"Call Us Main Number: \d{3}\.\d{3}\.\d{4} / 8\d\d\.\d{3}\.\d{4}"),
    ("logix-fcu", "Logix Federal Credit Union", [], "credit-union", ["logixbanking.com"],
     "render:https://www.logixbanking.com/contact-us",
     r"Sunday: Closed See Holiday Hours Call \(8\d\d\) \d{3}-\d{4}"),
    # fourth batch, 26 December 2026. Left out for a person: Cal Coast CU (the label before the
    # number is only opening hours), University CU (number given as letters, 800.UCU.4510),
    # First Financial FCU (a New Jersey credit union has the same name), First Community CU
    # and Connexus CU (number only in the site header), Elevations CU (refuses scripts).
    ("tdecu", "TDECU", ["Texas Dow Employees Credit Union"], "credit-union", ["tdecu.org"],
     "https://www.tdecu.org/contact-us/",
     r"Member Care Call \(8\d\d\) \d{3}-\d{4}"),
    ("amplify-cu", "Amplify Credit Union", [], "credit-union", ["goamplify.com"],
     "https://www.goamplify.com/contact/",
     r"For General Questions: Call us at \(\d{3}\) \d{3}-\d{4} or \(8\d\d\) \d{3}-\d{4}"),
    ("redwood-cu", "Redwood Credit Union", [], "credit-union", ["redwoodcu.org"],
     "https://www.redwoodcu.org/about/contact/",
     r"Contact Us Send a Message Call us 24/7 at 1 \(8\d\d\) \d{3}-\d{4}"),
    ("wescom", "Wescom Financial", ["Wescom Credit Union"], "credit-union", ["wescom.org"],
     "https://www.wescom.org/about-us/contact",
     r"Phone Credit Union: 1-888-4WESCOM \(1-8\d\d-\d{3}-\d{4}"),
    ("sharonview-fcu", "Sharonview Federal Credit Union", [], "credit-union", ["sharonview.org"],
     "https://www.sharonview.org/about/get-in-touch/contact-us",
     r"Member Experience Center Available weekdays from 9:00 am - 5:00 pm EST \d{3}\.\d{3}\.\d{4} 8\d\d\.\d{3}\.\d{4}"),
    # fifth batch, 26 December 2026. Left out for a person: Virginia CU and Sandia Lab FCU (the
    # only label before the number is opening hours written with dashes), Genisys CU (its
    # toll-free number is for lost cards after hours), Credit Human (number only in the site
    # header), Michigan First and Texas Trust (refuse scripts), BCU, GECU and Fairwinds (no
    # contact link on the home page). No short aliases: "AFCU", "Grow", "Honor" and "Altra"
    # name other things.
    ("arkansas-fcu", "Arkansas Federal Credit Union", [], "credit-union", ["afcu.org"],
     "https://www.afcu.org/contact-us/",
     r"Phone Central Arkansas: \d{3}\.\d{3}\.\d{4} Toll-Free: 8\d\d\.\d{3}\.\d{4}"),
    ("grow-financial-fcu", "Grow Financial Federal Credit Union", [], "credit-union", ["growfinancial.org"],
     "https://www.growfinancial.org/contact/contact-information/",
     r"Contact Us Member Contact Center 8\d\d\.\d{3}\.\d{4}"),
    ("achieva-cu", "Achieva Credit Union", [], "credit-union", ["achievacu.com"],
     "https://www.achievacu.com/Home/Contact",
     r"Connect with us - call 8\d\d\.\d{3}\.\d{4}"),
    ("addition-financial-cu", "Addition Financial Credit Union", ["Addition Financial"], "credit-union", ["additionfi.com"],
     "https://www.additionfi.com/contact",
     r"By Phone and Fax Local: \d{3}-\d{3}-\d{4} Toll-Free: 8\d\d-\d{3}-\d{4}"),
    ("midflorida-cu", "MIDFLORIDA Credit Union", [], "credit-union", ["midflorida.com"],
     "https://www.midflorida.com/contact-us",
     r"Help Desk representatives are available Monday - Saturday from 7 am - 8 pm\. \(\d{3}\) \d{3}-\d{4} or toll free \(8\d\d\) \d{3}-\d{4}"),
    ("eglin-fcu", "Eglin Federal Credit Union", [], "credit-union", ["eglinfcu.org"],
     "https://www.eglinfcu.org/contact/",
     r"Have a question\? Connect your way Call Call us at \d{3}\.\d{3}\.\d{4} or 8\d\d\.\d{3}\.\d{4}"),
    ("nusenda-cu", "Nusenda Credit Union", [], "credit-union", ["nusenda.org"],
     "https://www.nusenda.org/about/contact-us",
     r"To reach us, please call \d{3}-\d{3}-\d{4} \( 8\d\d-\d{3}-\d{4}"),
    ("altra-fcu", "Altra Federal Credit Union", [], "credit-union", ["altra.org"],
     "https://www.altra.org/contact",
     r"Hours & Locations page to find information for specific Altra branches\. Toll-free 8\d\d-\d{3}-\d{4}"),
    ("honor-cu", "Honor Credit Union", [], "credit-union", ["honorcu.com"],
     "https://www.honorcu.com/contact-us",
     r"Receive a suspicious call or text\? Don.t click any links\. Call us at 8\d\d\.\d{3}\.\d{4}"),
    ("westerra-cu", "Westerra Credit Union", [], "credit-union", ["westerracu.com"],
     "https://www.westerracu.com/contact",
     r"Contact Center: \d{3}-\d{3}-\d{4} or 1-8\d\d-\d{3}-\d{4}"),
    # sixth batch, 26 December 2026. Left out for a person: Members Choice CU and Commonwealth CU
    # (several credit unions share each name), A+ FCU (only opening hours with dashes before the
    # number), Vantage West (number after the locations text, no label), Heritage FCU, Texans CU
    # and Firstlight FCU (numbers for cards or loans only), Educators CU and Royal CU (refuse
    # scripts). No short aliases: "Pelican", "Campus", "Abound", "Mazuma" and "UFCU".
    ("pelican-state-cu", "Pelican State Credit Union", [], "credit-union", ["pelicancu.com"],
     "https://pelicancu.com/contact",
     r"Speak directly with our member service team at 1-8\d\d-\d{3}-\d{4}"),
    ("campus-usa-cu", "Campus USA Credit Union", [], "credit-union", ["campuscu.com"],
     "https://campuscu.com/contact/",
     r"Toll Free Number \(8\d\d\) \d{3}-\d{4}"),
    ("abound-cu", "Abound Credit Union", [], "credit-union", ["aboundcu.com"],
     "https://www.aboundcu.com/community-support/get-in-touch/contact-us",
     r"We.re here for you Give us a call 8\d\d\.\d{3}\.\d{4}"),
    ("greater-texas-cu", "Greater Texas Credit Union", [], "credit-union", ["gtfcu.org"],
     "https://www.gtfcu.org/greater-texas-cu/contact/get-in-touch",
     r"Contact Center \(8\d\d\) \d{3}-\d{4}"),
    ("university-fcu", "University Federal Credit Union", [], "credit-union", ["ufcu.org"],
     "https://ufcu.org/about/contact-us",
     r"Call Member Services Monday-Friday, 8 AM-5:30 PM Saturday, 10 AM-2 PM Toll-Free: \(8\d\d\) \d{3}-\d{4}"),
    ("mazuma-cu", "Mazuma Credit Union", [], "credit-union", ["mazuma.org"],
     "https://www.mazuma.org/contact-us",
     r"Saturday 8am - 1pm Local: \d{3}-\d{3}-\d{4} Toll-Free: 1-8\d\d-\d{3}-\d{4}"),
    ("bayport-cu", "BayPort Credit Union", [], "credit-union", ["bayportcu.org"],
     "https://www.bayportcu.org/contact/",
     r"Call Our Contact Center can be reached at \(\d{3}\) \d{3}-\d{4} or \(8\d\d\) \d{3}-\d{4}"),
    # seventh batch, 26 December 2026 (Mountain America, BCU, Michigan First, Eastman and iQ read in
    # a headless browser). Left out for a person: Partners FCU (its only label is the virtual
    # assistant, as for Patelco), SELCO (number under card text), GECU (automated line), Royal CU,
    # Elevations CU and Police and Fire FCU (number in the header or after the address, no
    # label), Fairwinds, Texas Trust and Hughes FCU (no number in the page). BCU is entered under
    # its legal name only: "BCU" also names other organisations.
    ("stcu", "STCU", ["Spokane Teachers Credit Union"], "credit-union", ["stcu.org"],
     "https://stcu.org/contact",
     r"OR: \(\d{3}\) \d{3}\.\d{4} Toll-free: \(8\d\d\) \d{3}\.\d{4}"),
    ("numerica-cu", "Numerica Credit Union", [], "credit-union", ["numericacu.com"],
     "https://www.numericacu.com/contact",
     r"Call us Member Service Center: 8\d\d\.\d{3}\.\d{4}"),
    ("sound-cu", "Sound Credit Union", [], "credit-union", ["soundcu.com"],
     "https://www.soundcu.com/contact/",
     r"Call Sound Contact Center \d{3}\.\d{3}\.\d{4} 8\d\d\.\d{3}\.\d{4}"),
    ("kitsap-cu", "Kitsap Credit Union", [], "credit-union", ["kitsapcu.org"],
     "https://kitsapcu.org/contact-us",
     r"To speak with a Member Specialist please call 8\d\d-\d{3}-\d{4}"),
    ("mountain-america-cu", "Mountain America Credit Union", [], "credit-union", ["macu.com"],
     "render:https://www.macu.com/help/contact",
     r"Service center Call the service center at 1-8\d\d-\d{3}-\d{4}"),
    ("baxter-cu", "Baxter Credit Union", [], "credit-union", ["bcu.org"],
     "render:https://www.bcu.org/contact-us",
     r"Our Help Center is here to assist you with any questions you may have\. phone 8\d\d-\d{3}-\d{4}"),
    ("michigan-first-cu", "Michigan First Credit Union", [], "credit-union", ["michiganfirst.com"],
     "render:https://www.michiganfirst.com/contact-us",
     r"365 Live Contact Center 8\d\d\.\d{3}\.\d{4}"),
    ("eastman-cu", "Eastman Credit Union", [], "credit-union", ["ecu.org"],
     "render:https://www.ecu.org/contact-us",
     r"Phone Member Contact Center Toll Free: 8\d\d-\d{3}-\d{4}"),
    ("iq-cu", "iQ Credit Union", [], "credit-union", ["iqcu.com"],
     "render:https://www.iqcu.com/contact-us",
     r"Support Hours Phone: 1-8\d\d-\d{3}-\d{4}"),
    # eighth batch, 26 December 2026. Left out for a person: Quorum FCU (only opening hours with
    # dashes before the number), BrightBridge CU (number in the header), UNFCU (international
    # lines only), Hanscom FCU (no general label), Navigant CU (no number on the page),
    # TruMark (refuses scripts).
    ("eastrise-fcu", "Eastrise Federal Credit Union", [], "credit-union", ["eastrise.com"],
     "https://www.eastrise.com/help/contact/",
     r"Our team will be happy to help you with any account questions or needs you may have\. 8\d\d\.\d{3}\.\d{4}"),
    ("usalliance", "USALLIANCE Financial", ["USALLIANCE Federal Credit Union"], "credit-union", ["usalliance.org"],
     "https://www.usalliance.org/about-us/contact-us",
     r"Main Member Service Center Number: \+1 \(8\d\d\) \d{3}-\d{4}"),
]


def phone(label):
    d = re.findall(r"\d", label)[-10:]
    return "+1 {} {} {}".format("".join(d[:3]), "".join(d[3:6]), "".join(d[6:]))


def main():
    path = "registry/us-starter.json"
    reg = json.load(open(path, encoding="utf-8"))
    have = {i["id"] for i in reg["institutions"]}
    new = []
    for iid, name, aliases, kind, domains, page, pat in ADD:
        if iid in have:
            print(f"{iid}: already present")
            continue
        try:
            if page.startswith("render:"):
                page = page[len("render:"):]
                text = cn.text_of(rendered.render(page))
            else:
                req = urllib.request.Request(page, headers={"User-Agent": cn.UA, "Accept-Language": "en-US"})
                text = cn.text_of(urllib.request.urlopen(req, timeout=25).read().decode("utf-8", "replace"))
        except Exception as ex:  # a page that does not load leaves the institution out this run
            print(f"{iid}: page did not load ({type(ex).__name__}); left out")
            continue
        m = re.search(pat, text)
        if not m:
            print(f"{iid}: label not found on {page}; left out")
            continue
        label = m.group(0)
        e = {"id": iid, "name": name, "aliases": aliases, "kind": kind, "numbers": [], "short_codes": [],
             "domains": domains, "safe_route": {"phone": phone(label), "url": page}, "keys": [],
             "beacon_url": None, "source": {"page": page, "label": label}}
        new.append(e)
        print(re.sub(r"\d", "#", json.dumps(e)))
    if "--write" in sys.argv and new:
        reg["institutions"].extend(new)
        open(path, "w", encoding="utf-8", newline="\n").write(json.dumps(reg, indent=2, ensure_ascii=False) + "\n")
        print(f"wrote {len(new)} new entries")


main()
