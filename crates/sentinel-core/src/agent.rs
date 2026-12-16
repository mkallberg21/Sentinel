//! Verified AI-agent contact (docs/AGENT-CONTACT.md).
//!
//! An institution lists its automated assistants in the signed registry, each with its own
//! key, the channels it uses and what it may ask a member for. A message from one carries an
//! agent Sender Pass (format 2) signed by the agent's key; a call or text made by one is
//! recorded in the contact beacon under the agent's id. The device shows "verified
//! [institution] assistant" only on that proof, and contradicts:
//!
//! * a message claiming to be the institution's virtual or AI assistant, asking for
//!   something, with no proof that it is (`UnprovenAgentClaim`);
//! * a proven agent asking for something its signed scope does not allow, for example a
//!   one-time code (`AgentOutOfScope`): a stolen or misused agent credential cannot be used
//!   to talk a member out of a code.
//!
//! Revoking an agent's key (registry `revoked`, or an emergency stop) works offline once the
//! device has the release or the stop notice.

use sentinel_trust::registry::AgentAsk;

/// Words that present a message as coming from an institution's automated assistant.
const AGENT_WORDS: &[&str] = &[
    "virtual assistant",
    "digital assistant",
    "ai assistant",
    "a.i. assistant",
    "automated assistant",
    "chat assistant",
    "chatbot",
    "chat bot",
    "virtual agent",
    "ai agent",
    "automated agent",
    "automated system",
];

const ASKS: &[(AgentAsk, &[&str])] = &[
    (
        AgentAsk::Code,
        &[
            "verification code",
            "one time code",
            "one time passcode",
            "security code",
            "passcode",
            "otp",
            "code we sent",
            "code we just sent",
            "code you received",
            "digit code",
            "reply with the code",
            "read me the code",
            "tell me the code",
            "share the code",
            "send us the code",
            "send me the code",
            "give me the code",
        ],
    ),
    (AgentAsk::Password, &["password", "pin", "online banking login"]),
    (
        AgentAsk::Payment,
        &[
            "pay now",
            "make a payment",
            "send a payment",
            "send money",
            "send the money",
            "wire",
            "zelle",
            "gift card",
            "gift cards",
            "bitcoin",
            "crypto",
            "transfer your",
            "transfer the",
            "move your money",
            "safe account",
        ],
    ),
    (
        AgentAsk::RemoteAccess,
        &[
            "remote access",
            "anydesk",
            "teamviewer",
            "screen share",
            "share your screen",
            "install the app",
            "install this app",
            "download the app",
        ],
    ),
    (
        AgentAsk::CardNumber,
        &["card number", "cvv", "security code on the back", "expiration date", "routing number", "account number"],
    ),
    (
        AgentAsk::PersonalId,
        &["ssn", "social security number", "date of birth", "mother's maiden name", "mothers maiden name"],
    ),
];

/// "We will never ask for your code" is advice, not an ask.
const NEVER: &[&str] = &[
    "never ask",
    "will never",
    "never share",
    "do not share",
    "don't share",
    "dont share",
    "never give",
    "do not give",
];

fn norm(text: &str) -> String {
    let mut s = String::with_capacity(text.len() + 2);
    s.push(' ');
    for c in text.chars().flat_map(char::to_lowercase) {
        s.push(if c.is_alphanumeric() || c == '\'' || c == '.' { c } else { ' ' });
    }
    s.push(' ');
    // collapse runs of spaces; keep dots inside "a.i." but drop sentence-ending ones
    let s = s.replace(". ", " ");
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn has(n: &str, phrase: &str) -> bool {
    let n = format!(" {n} ");
    n.contains(&format!(" {phrase} "))
}

/// The text presents itself as an automated assistant.
pub fn claims_agent(text: &str) -> bool {
    let n = norm(text);
    AGENT_WORDS.iter().any(|w| has(&n, w))
}

/// What the text asks the member for, by category. Advice ("we will never ask for your
/// code") asks for nothing.
pub fn asks(text: &str) -> Vec<AgentAsk> {
    let n = norm(text);
    if NEVER.iter().any(|w| has(&n, w)) {
        return vec![];
    }
    ASKS.iter().filter(|(_, ws)| ws.iter().any(|w| has(&n, w))).map(|(k, _)| *k).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_claims_and_asks_are_recognised_and_advice_is_not_an_ask() {
        assert!(claims_agent("Hi, this is Harbor Financial's Virtual Assistant."));
        assert!(claims_agent("HARBOR AI ASSISTANT: action needed"));
        assert!(!claims_agent("My assistant manager will call you back"));
        assert_eq!(asks("Reply with the 6 digit code we just sent"), vec![AgentAsk::Code]);
        assert_eq!(asks("Please confirm your SSN and card number"), vec![AgentAsk::CardNumber, AgentAsk::PersonalId]);
        assert_eq!(asks("Move your money to a safe account today"), vec![AgentAsk::Payment]);
        assert!(asks("Your card has shipped. We will never ask for your verification code.").is_empty());
        assert!(asks("Your payment of $50 posted on Tuesday.").is_empty(), "a payment notice is not an ask to pay");
        assert!(asks("Your statement is ready in the app.").is_empty());
    }
}
