# Registries

`us-starter.json` lists real US institutions for the signed registry: names, aliases, their own web and mail domains, and the customer-service number Sentinel offers as the safe route. Every number is quoted, with its label, from the institution's own contact page and the page and date are recorded (`scripts/contact-numbers.py` fetches the pages and prints each number with its label). Only numbers whose label makes their purpose clear are used.

Left empty on purpose:

- `numbers` and `short_codes`, the numbers they call and text from. Institutions do not publish complete lists, and a wrong entry would vouch for a scammer. Without them a sender number is a caution, not a contradiction (finding F-7).
- `keys` and `beacon_url`. None of these institutions has enrolled.

What this gives today: a text or email that names one of them and links anywhere else, or gives a number to call that is not its published one, is stopped and the user is pointed at the real number.

Adding an institution: run the script on its contact page, copy a clearly labelled general customer-service number and the page into a new entry, and run `cargo test -p sentinel-core --test us_starter` (it checks that every number appears in its quoted label and every page is on the institution's own domain). Re-verify all entries before each signed release; numbers change.

Pages that load their numbers with scripts (Bank of America, U.S. Bank, Citi, PNC, Truist, USAA, American Express, PayPal at the time of writing) need a person with a browser to check them.
