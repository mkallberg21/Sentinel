# Verified AI-agent contact

Institutions are starting to contact members through automated assistants (AI agents) by text, email, chat and phone. Scammers copy them ("Hi, this is your bank's virtual assistant, please read me the code we sent"), and a real agent's credentials can be stolen or misused. Sentinel lets an institution prove that its own assistant made a contact, with the assistant's identity and what it may ask for signed, and shows the member either **"Verified [Institution] assistant"** or a warning.

## How it works

| Part | What it is |
|---|---|
| Registry entry | Each institution may list up to 16 agents: an id, the name members see (for example "Harbor Assistant"), the agent's own P-256 public key, the channels it uses, and `may_ask`: what it may ask a member for, from a fixed list (`code`, `password`, `payment`, `remote-access`, `card-number`, `personal-id`). Anything not listed is out of scope. Absent from the signed form when empty, so existing releases verify unchanged |
| Agent Sender Pass (format 2) | Like a Sender Pass, with an `agent` field, signed by the agent's key; valid only on the agent's listed channels. Apps from before this change refuse format 2 as `malformed`, so they never show an agent message as verified |
| Agent beacon records | A contact the agent makes is recorded with its own token (`sentinel-beacon-agent/v1`, with the agent id), so a human contact and an agent contact never confirm each other. Verify caller and texts confirm it as the agent |
| Revocation | The agent's key id in the registry's `revoked` list, or in an emergency stop notice signed with the institution's emergency key, refuses its passes and its beacon records on every device that has the release or the notice, offline and after restarts |

The beacon service issues agent passes (`POST /v1/pass` with `agent`, key from `--agent-key ID=FILE`, or inside an HSM with `--agent-pkcs11-key ID=LABEL`, docs/BREACH-CONTAINMENT.md section 3.4; an assistant key that is also the institution's or another assistant's stops the service at start) and records agent contacts (`POST /v1/contacts` with `agent`); the Python and JavaScript clients take an `agent` argument.

## What the member sees

| Situation | Result | Code |
|---|---|---|
| The institution's listed agent, proven by its pass or a beacon record | Verified, shown as "Verified Harbor Financial assistant (Harbor Assistant)"; for a call, "Harbor Financial confirms its automated assistant, Harbor Assistant, called you." | |
| A message that calls itself the institution's virtual, digital, AI or automated assistant (or chatbot), asks for something, and has no agent proof | Contradicted | `unproven-agent-claim` |
| A proven agent asks for something outside its signed scope (for example a one-time code) | Contradicted, even though the agent is proven: a stolen or misused agent credential cannot be used to talk a member out of a code | `agent-out-of-scope` |
| Advice from the agent ("we will never ask for your code") | Not an ask | |
| A revoked agent | Its pass is refused (`revoked-key`), its calls and texts no longer confirm | |

Asks are recognised from fixed phrase lists in `crates/sentinel-core/src/agent.rs` (requests such as "reply with the code", "send money", "share your screen", "card number"), not from single words; a payment notice ("your payment posted") is not an ask to pay.

## Tests

- Worked example A1 to A5 (`sentinel demo`): verified assistant; out-of-scope code request contradicted with an in-scope control; spoofed "virtual assistant" text contradicted; agent call confirmed through the beacon; revoked agent refused for passes and calls.
- `crates/sentinel-core/tests/agent_contact.rs`: agent passes bound to a listed agent, its channels and format 2 (stranger key, renamed agent, agent key as institution key and the reverse, format mismatches, edited fields); spoofed assistant contradicted while the bank's own mention of its assistant is not; an emergency stop revokes the agent offline and the revocation survives a restart.
- `crates/sentinel-core/src/agent.rs` unit test: agent claims and asks, advice and payment notices.

## Not built yet

| Item | What closes it |
|---|---|
| iPhone showing the assistant's name | The iPhone app shows "Verified: Harbor Financial" and the two new reasons; the assistant label needs the Swift verdict to read `agent` (unverifiable until CI returns in January) |
| Agent identity inside chat apps | Chat apps carry no proof Sentinel can check; agents in the institution's own app can attach passes |
| Recognising every way scammers phrase an ask | The phrase lists will miss some; the threat desk adds cases as new scripts appear |
| An agent's scope beyond the fixed asks (amount limits, hours) | A scope format 2 |
