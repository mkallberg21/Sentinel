//! A small, read-only IMAP client: just what Inbox Check needs (sign in, EXAMINE, FETCH with
//! BODY.PEEK[], LOGOUT), synchronous, over any `Read + Write` stream.
//!
//! Responses are framed here (a response ends at a line break that is not the start of a
//! literal) and parsed by `imap-proto`, the parser the `imap` and `async-imap` clients use.
//! Framing before parsing keeps three properties the old `imap` 2.4 client did not give:
//! a size cap on every response and literal (a hostile server cannot make us allocate
//! without limit), untagged responses the parser does not know are skipped rather than
//! ending the session, and every consumed byte of the read buffer is zeroed before it is
//! released, since it holds mail content and the password echo-free command text.
//!
//! Bytes above 0x7F outside literals are replaced with `?` before parsing. RFC 3501 allows
//! only 7-bit text there (mail content arrives in literals, which are left untouched), and
//! `imap-proto` 0.17 panics on a response code followed by a multi-byte character, so a
//! greeting of `* OK [READ-ONLY]` and one 8-bit byte crashed the client (finding F-25,
//! found by the `imap_server` fuzz target).

use std::io::{Read, Write};

use imap_proto::{AttributeValue, MailboxDatum, Response, ResponseCode, Status};
use zeroize::Zeroize;

/// Largest single response (one message's FETCH, including its literal) we accept.
pub const MAX_RESPONSE: usize = 64 * 1024 * 1024;

/// A stream an IMAP session runs over (TCP, or TLS over TCP).
/// The empty line that answers a SASL challenge.
const CRLF: &[u8] = b"\r\n";

pub trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

/// What EXAMINE reports about a mailbox.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mailbox {
    pub exists: u32,
    pub uid_validity: Option<u32>,
    pub uid_next: Option<u32>,
}

/// One argument of a command: an atom sent as is, or a string sent quoted or as a literal.
enum Arg<'a> {
    Atom(&'a str),
    Str(&'a [u8]),
}

pub struct Session<S: Stream> {
    stream: S,
    buf: Vec<u8>,
    next_tag: u32,
    authenticated: bool,
}

/// Where the first complete response in `buf` ends, `Ok(None)` if more bytes are needed.
/// A line ending in `{n}` or `{n+}` is followed by n bytes of literal and then more of the
/// same response.
pub fn frame_len(buf: &[u8]) -> Result<Option<usize>, String> {
    let mut pos = 0;
    loop {
        let Some(nl) = buf[pos..].windows(2).position(|w| w == b"\r\n") else {
            if buf.len() > MAX_RESPONSE {
                return Err("the mail server sent a response that is too large".into());
            }
            return Ok(None);
        };
        let line = &buf[pos..pos + nl];
        let end = pos + nl + 2;
        match literal_len(line)? {
            Some(n) => {
                if n > MAX_RESPONSE || end + n > MAX_RESPONSE {
                    return Err("the mail server sent a response that is too large".into());
                }
                if buf.len() < end + n {
                    return Ok(None);
                }
                pos = end + n;
            }
            None => return Ok(Some(end)),
        }
    }
}

/// The literal length announced at the end of a line (`... {123}` or `{123+}`), if any.
fn literal_len(line: &[u8]) -> Result<Option<usize>, String> {
    if line.last() != Some(&b'}') {
        return Ok(None);
    }
    let Some(open) = line.iter().rposition(|&b| b == b'{') else { return Ok(None) };
    let inner = &line[open + 1..line.len() - 1];
    let digits = inner.strip_suffix(b"+").unwrap_or(inner);
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Ok(None);
    }
    if digits.len() > 12 {
        return Err("the mail server sent a response that is too large".into());
    }
    Ok(Some(std::str::from_utf8(digits).unwrap_or("0").parse().unwrap_or(usize::MAX)))
}

/// Replaces bytes above 0x7F outside literals in one complete response with `?`.
fn mask_8bit_outside_literals(frame: &mut [u8]) {
    let mut pos = 0;
    while pos < frame.len() {
        let nl = frame[pos..].windows(2).position(|w| w == b"\r\n").map_or(frame.len(), |n| pos + n);
        let literal = literal_len(&frame[pos..nl]).ok().flatten();
        for b in &mut frame[pos..nl] {
            if *b > 0x7f {
                *b = b'?';
            }
        }
        pos = nl + 2 + literal.unwrap_or(0);
    }
}

fn quotable(s: &[u8]) -> bool {
    s.iter().all(|&b| (1..0x80).contains(&b) && b != b'\r' && b != b'\n')
}

fn information(outcome: &imap_proto::Outcome<'_>) -> String {
    outcome.information.as_deref().unwrap_or("no reason given").to_string()
}

impl<S: Stream> Session<S> {
    /// Reads the server greeting.
    pub fn new(stream: S) -> Result<Self, String> {
        let mut s = Session { stream, buf: Vec::with_capacity(16 * 1024), next_tag: 1, authenticated: false };
        let len = s.read_frame()?;
        let result = match Response::parse(&s.buf[..len]) {
            Ok((_, Response::Data { status: Status::Ok, .. })) => Ok(()),
            Ok((_, Response::Data { status: Status::PreAuth, .. })) => {
                s.authenticated = true;
                Ok(())
            }
            Ok((_, Response::Data { status: Status::Bye, outcome })) => {
                Err(format!("the mail server refused the connection: {}", information(&outcome)))
            }
            _ => Err("the mail server did not greet as an IMAP server".to_string()),
        };
        s.consume(len);
        result.map(|_| s)
    }

    /// LOGIN. A refusal is reported as "sign-in failed: <server's reason>".
    pub fn login(&mut self, user: &str, password: &str) -> Result<(), String> {
        if self.authenticated {
            return Ok(());
        }
        self.run(&[Arg::Atom("LOGIN"), Arg::Str(user.as_bytes()), Arg::Str(password.as_bytes())], |_| {})
            .map_err(|e| format!("sign-in failed: {e}"))?;
        self.authenticated = true;
        Ok(())
    }

    /// AUTHENTICATE XOAUTH2 with an OAuth access token (Outlook and Gmail sign-in), sent in
    /// one line (SASL-IR, RFC 4959). On a refused token the server sends a `+` challenge
    /// with its error; the client answers with an empty line, as the mechanism requires,
    /// and the server then completes the command with NO. The token buffer is wiped.
    pub fn authenticate_xoauth2(&mut self, user: &str, access_token: &str) -> Result<(), String> {
        if self.authenticated {
            return Ok(());
        }
        use base64::Engine as _;
        let mut sasl = Vec::with_capacity(user.len() + access_token.len() + 24);
        sasl.extend_from_slice(b"user=");
        sasl.extend_from_slice(user.as_bytes());
        sasl.extend_from_slice(b"\x01auth=Bearer ");
        sasl.extend_from_slice(access_token.as_bytes());
        sasl.extend_from_slice(b"\x01\x01");
        let mut b64 = base64::engine::general_purpose::STANDARD.encode(&sasl);
        sasl.zeroize();
        let tag = format!("s{}", self.next_tag);
        self.next_tag += 1;
        let mut line = Vec::with_capacity(b64.len() + 32);
        line.extend_from_slice(format!("{tag} AUTHENTICATE XOAUTH2 ").as_bytes());
        line.extend_from_slice(b64.as_bytes());
        line.extend_from_slice(b"\r\n");
        b64.zeroize();
        let sent = self.send(&line);
        line.zeroize();
        sent?;
        enum Step {
            Challenge,
            Done(Result<(), String>),
            Skip,
        }
        loop {
            let len = self.read_frame()?;
            let step = match Response::parse(&self.buf[..len]) {
                Ok((_, Response::Continue { .. })) => Step::Challenge,
                Ok((_, Response::Done { tag: t, status, outcome })) if t.0 == tag => Step::Done(match status {
                    Status::Ok => Ok(()),
                    _ => Err(format!("sign-in failed: {}", information(&outcome))),
                }),
                _ => Step::Skip,
            };
            self.consume(len);
            match step {
                Step::Challenge => self.send(CRLF)?,
                Step::Done(r) => {
                    r?;
                    self.authenticated = true;
                    return Ok(());
                }
                Step::Skip => {}
            }
        }
    }

    /// EXAMINE (read-only select).
    pub fn examine(&mut self, mailbox: &str) -> Result<Mailbox, String> {
        let mut mb = Mailbox::default();
        self.run(&[Arg::Atom("EXAMINE"), Arg::Str(mailbox.as_bytes())], |r| match r {
            Response::MailboxData(MailboxDatum::Exists(n)) => mb.exists = n,
            Response::Data { outcome, .. } => match outcome.code {
                Some(ResponseCode::UidValidity(v)) => mb.uid_validity = Some(v),
                Some(ResponseCode::UidNext(v)) => mb.uid_next = Some(v),
                _ => {}
            },
            _ => {}
        })?;
        Ok(mb)
    }

    /// FETCH (or UID FETCH) `set` with `(UID BODY.PEEK[])`; calls `each(uid, raw message)` for
    /// every message returned. The message bytes are zeroed after the call.
    pub fn fetch_bodies(
        &mut self,
        set: &str,
        by_uid: bool,
        mut each: impl FnMut(Option<u32>, &[u8]),
    ) -> Result<(), String> {
        let mut cmd = Vec::with_capacity(4);
        if by_uid {
            cmd.push(Arg::Atom("UID"));
        }
        cmd.extend([Arg::Atom("FETCH"), Arg::Atom(set), Arg::Atom("(UID BODY.PEEK[])")]);
        self.run(&cmd, |r| {
            if let Response::Fetch(_, attrs) = r {
                let uid = attrs.iter().find_map(|a| if let AttributeValue::Uid(u) = a { Some(*u) } else { None });
                let body = attrs.iter().find_map(|a| match a {
                    AttributeValue::BodySection { data: Some(d), .. } | AttributeValue::Rfc822(Some(d)) => Some(d),
                    _ => None,
                });
                if let Some(b) = body {
                    each(uid, b);
                }
            }
        })
    }

    /// LOGOUT; the session ends either way.
    pub fn logout(mut self) -> Result<(), String> {
        self.run(&[Arg::Atom("LOGOUT")], |_| {})
    }

    /// Sends one tagged command and reads responses until its completion. Untagged responses
    /// go to `on_data`; ones the parser does not understand are skipped.
    fn run(&mut self, args: &[Arg<'_>], mut on_data: impl FnMut(Response<'_>)) -> Result<(), String> {
        let tag = format!("s{}", self.next_tag);
        self.next_tag += 1;
        let mut line: Vec<u8> = Vec::with_capacity(256);
        line.extend_from_slice(tag.as_bytes());
        let mut result = Ok(());
        for a in args {
            line.push(b' ');
            match a {
                Arg::Atom(s) => line.extend_from_slice(s.as_bytes()),
                Arg::Str(s) if quotable(s) => {
                    line.push(b'"');
                    for &b in *s {
                        if b == b'"' || b == b'\\' {
                            line.push(b'\\');
                        }
                        line.push(b);
                    }
                    line.push(b'"');
                }
                Arg::Str(s) => {
                    // a literal: send the length, wait for the server's go-ahead, then the bytes
                    line.extend_from_slice(format!("{{{}}}\r\n", s.len()).as_bytes());
                    result = self.send(&line).and_then(|_| self.wait_continue(&tag));
                    line.zeroize();
                    line.clear();
                    if result.is_err() {
                        break;
                    }
                    line.extend_from_slice(s);
                }
            }
        }
        if result.is_ok() {
            line.extend_from_slice(b"\r\n");
            result = self.send(&line);
        }
        line.zeroize();
        result?;
        loop {
            let len = self.read_frame()?;
            let done = match Response::parse(&self.buf[..len]) {
                Ok((_, Response::Done { tag: t, status, outcome })) if t.0 == tag => Some(match status {
                    Status::Ok => Ok(()),
                    _ => Err(information(&outcome)),
                }),
                Ok((_, Response::Done { .. })) => None,
                Ok((_, r)) => {
                    on_data(r);
                    None
                }
                Err(_) => None,
            };
            self.consume(len);
            if let Some(d) = done {
                return d;
            }
        }
    }

    /// After sending a literal's length: the server answers `+` to go on, or completes the
    /// command (refused).
    fn wait_continue(&mut self, tag: &str) -> Result<(), String> {
        loop {
            let len = self.read_frame()?;
            let step = match Response::parse(&self.buf[..len]) {
                Ok((_, Response::Continue { .. })) => Some(Ok(())),
                Ok((_, Response::Done { tag: t, outcome, .. })) if t.0 == tag => Some(Err(information(&outcome))),
                _ => None,
            };
            self.consume(len);
            if let Some(s) = step {
                return s;
            }
        }
    }

    fn send(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(bytes)
            .and_then(|_| self.stream.flush())
            .map_err(|e| format!("could not reach the mail server: {e}"))
    }

    /// Reads until `buf` holds one complete response; returns its length.
    fn read_frame(&mut self) -> Result<usize, String> {
        loop {
            if let Some(n) = frame_len(&self.buf)? {
                mask_8bit_outside_literals(&mut self.buf[..n]);
                return Ok(n);
            }
            // size the buffer once for an announced literal, so it does not grow (and leave
            // freed copies of mail content behind) a few kilobytes at a time
            if let Some(need) = self.pending_literal() {
                if self.buf.capacity() < need {
                    self.grow_to(need);
                }
            }
            let mut chunk = [0u8; 16 * 1024];
            let n = self.stream.read(&mut chunk).map_err(|e| format!("could not read from the mail server: {e}"))?;
            if n == 0 {
                chunk.zeroize();
                return Err("the mail server closed the connection".into());
            }
            if self.buf.len() + n > self.buf.capacity() {
                self.grow_to((self.buf.len() + n).max(self.buf.capacity() * 2));
            }
            self.buf.extend_from_slice(&chunk[..n]);
            chunk.zeroize();
        }
    }

    /// Bytes the buffer must hold to finish the literal it is in the middle of, if any.
    fn pending_literal(&self) -> Option<usize> {
        let mut pos = 0;
        loop {
            let nl = self.buf[pos..].windows(2).position(|w| w == b"\r\n")?;
            let end = pos + nl + 2;
            let n = literal_len(&self.buf[pos..pos + nl]).ok()??;
            if self.buf.len() < end + n {
                return Some(end + n + 1024);
            }
            pos = end + n;
        }
    }

    /// Moves the buffer to a larger allocation, zeroing the old one.
    fn grow_to(&mut self, cap: usize) {
        let mut bigger = Vec::with_capacity(cap.min(MAX_RESPONSE + 64 * 1024));
        bigger.extend_from_slice(&self.buf);
        self.buf.zeroize();
        self.buf = bigger;
    }

    /// Zeroes and removes the first `len` bytes.
    fn consume(&mut self, len: usize) {
        self.buf[..len].zeroize();
        self.buf.drain(..len);
    }
}

impl<S: Stream> Drop for Session<S> {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    /// A scripted server: hands out its replies a few bytes per read and records what the
    /// client sent.
    struct Script {
        input: Vec<u8>,
        at: usize,
        step: usize,
        sent: Vec<u8>,
    }

    impl Script {
        fn new(reply: &[u8], step: usize) -> Self {
            Script { input: reply.to_vec(), at: 0, step, sent: Vec::new() }
        }
    }

    impl Read for Script {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let n = self.step.min(out.len()).min(self.input.len() - self.at);
            out[..n].copy_from_slice(&self.input[self.at..self.at + n]);
            self.at += n;
            Ok(n)
        }
    }

    impl Write for Script {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.sent.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    const MSG1: &[u8] = b"From: a@bank.example\r\nSubject: one\r\n\r\nhello\r\n";
    const MSG2: &[u8] = b"From: b@shop.example\r\nSubject: two\r\n\r\n{5}\r\nnot a literal\r\n";

    fn fetch_reply(tag: &str) -> Vec<u8> {
        let mut r = Vec::new();
        for (seq, uid, m) in [(1, 41, MSG1), (2, 42, MSG2)] {
            r.extend_from_slice(format!("* {seq} FETCH (UID {uid} BODY[] {{{}}}\r\n", m.len()).as_bytes());
            r.extend_from_slice(m);
            r.extend_from_slice(b")\r\n");
        }
        r.extend_from_slice(format!("{tag} OK Fetch completed\r\n").as_bytes());
        r
    }

    #[test]
    fn xoauth2_sign_in_and_a_refused_token() {
        use base64::Engine as _;
        let ok = b"* OK ready\r\ns1 OK AUTHENTICATE completed\r\n";
        let mut script = Script::new(ok, 5);
        let mut s = Session::new(&mut script).unwrap();
        s.authenticate_xoauth2("alex@outlook.example", "tok-123").unwrap();
        drop(s);
        let sent = String::from_utf8(script.sent.clone()).unwrap();
        let b64 = sent.strip_prefix("s1 AUTHENTICATE XOAUTH2 ").unwrap().trim_end();
        let raw = base64::engine::general_purpose::STANDARD.decode(b64).unwrap();
        assert_eq!(raw, b"user=alex@outlook.example\x01auth=Bearer tok-123\x01\x01");
        // refused: the server's JSON challenge is answered with an empty line, then NO
        let refused = b"* OK ready\r\n+ eyJzdGF0dXMiOiI0MDEifQ==\r\ns1 NO AUTHENTICATE failed\r\n";
        let mut script = Script::new(refused, 3);
        let mut s = Session::new(&mut script).unwrap();
        let e = s.authenticate_xoauth2("alex@outlook.example", "expired").unwrap_err();
        assert!(e.starts_with("sign-in failed"), "{e}");
        drop(s);
        assert!(script.sent.ends_with(b"\r\n\r\n"), "{:?}", String::from_utf8_lossy(&script.sent));
    }

    #[test]
    fn a_whole_read_only_session_with_responses_split_across_reads() {
        let mut reply = b"* OK [CAPABILITY IMAP4rev1] ready\r\n\
s1 OK LOGIN completed\r\n\
* 2 EXISTS\r\n* 0 RECENT\r\n\
* XSERVER-SPECIFIC something the parser has never heard of\r\n\
* OK [UIDVALIDITY 1700000000] UIDs valid\r\n\
* OK [UIDNEXT 43] Predicted next UID\r\n\
s2 OK [READ-ONLY] EXAMINE completed\r\n"
            .to_vec();
        reply.extend(fetch_reply("s3"));
        reply.extend_from_slice(b"* BYE logging out\r\ns4 OK LOGOUT completed\r\n");
        for step in [1, 7, 4096] {
            let mut script = Script::new(&reply, step);
            let mut s = Session::new(&mut script).unwrap();
            s.login("alex@harbortest.local", "pa\"ss\\word").unwrap();
            let mb = s.examine("INBOX").unwrap();
            assert_eq!(mb, Mailbox { exists: 2, uid_validity: Some(1_700_000_000), uid_next: Some(43) });
            let mut got = Vec::new();
            s.fetch_bodies("1:*", false, |uid, b| got.push((uid, b.to_vec()))).unwrap();
            assert_eq!(got, vec![(Some(41), MSG1.to_vec()), (Some(42), MSG2.to_vec())], "step {step}");
            s.logout().unwrap();
            let sent = String::from_utf8(script.sent.clone()).unwrap();
            assert_eq!(
                sent,
                "s1 LOGIN \"alex@harbortest.local\" \"pa\\\"ss\\\\word\"\r\n\
s2 EXAMINE \"INBOX\"\r\n\
s3 FETCH 1:* (UID BODY.PEEK[])\r\n\
s4 LOGOUT\r\n"
            );
        }
    }

    #[test]
    fn uid_fetch_is_sent_as_uid_fetch() {
        let mut reply = b"* OK ready\r\ns1 OK in\r\n".to_vec();
        reply.extend(fetch_reply("s2"));
        let mut script = Script::new(&reply, 64);
        let mut s = Session::new(&mut script).unwrap();
        s.login("a", "b").unwrap();
        let mut n = 0;
        s.fetch_bodies("42:*", true, |_, _| n += 1).unwrap();
        drop(s);
        assert_eq!(n, 2);
        assert!(String::from_utf8_lossy(&script.sent).ends_with("s2 UID FETCH 42:* (UID BODY.PEEK[])\r\n"));
    }

    #[test]
    fn a_refused_sign_in_reports_the_servers_reason() {
        let mut script = Script::new(b"* OK ready\r\ns1 NO [AUTHENTICATIONFAILED] Invalid credentials\r\n", 5);
        let mut s = Session::new(&mut script).unwrap();
        assert_eq!(s.login("a", "b").unwrap_err(), "sign-in failed: [AUTHENTICATIONFAILED] Invalid credentials");
    }

    #[test]
    fn a_password_that_cannot_be_quoted_goes_as_a_literal_after_the_go_ahead() {
        let mut script = Script::new(b"* OK ready\r\n+ go ahead\r\ns1 OK in\r\n", 3);
        let mut s = Session::new(&mut script).unwrap();
        s.login("alex", "p\u{e4}ss").unwrap();
        drop(s);
        assert_eq!(script.sent, "s1 LOGIN \"alex\" {5}\r\np\u{e4}ss\r\n".as_bytes());
    }

    #[test]
    fn a_literal_refused_before_the_go_ahead_is_a_failed_sign_in() {
        let mut script = Script::new(b"* OK ready\r\ns1 BAD no literals here\r\n", 64);
        let mut s = Session::new(&mut script).unwrap();
        assert_eq!(s.login("alex", "p\u{e4}ss").unwrap_err(), "sign-in failed: no literals here");
        drop(s);
        assert!(!String::from_utf8_lossy(&script.sent).contains("ss"), "the password was not sent");
    }

    #[test]
    fn a_server_that_says_bye_or_is_not_imap_is_refused() {
        let mut script = Script::new(b"* BYE too many connections\r\n", 64);
        let e = Session::new(&mut script).err().unwrap();
        assert_eq!(e, "the mail server refused the connection: too many connections");
        let mut script = Script::new(b"220 smtp.example ESMTP\r\n", 64);
        assert!(Session::new(&mut script).is_err());
    }

    #[test]
    fn a_connection_closed_mid_response_is_an_error_not_a_hang() {
        let mut script = Script::new(b"* OK ready\r\ns1 OK in\r\n* 1 FETCH (UID 1 BODY[] {100}\r\nshort", 64);
        let mut s = Session::new(&mut script).unwrap();
        s.login("a", "b").unwrap();
        assert_eq!(s.fetch_bodies("1:*", false, |_, _| {}).unwrap_err(), "the mail server closed the connection");
    }

    #[test]
    fn an_oversized_literal_is_refused_before_anything_is_allocated() {
        let mut script = Script::new(b"* OK ready\r\ns1 OK in\r\n* 1 FETCH (UID 1 BODY[] {999999999999}\r\n", 64);
        let mut s = Session::new(&mut script).unwrap();
        s.login("a", "b").unwrap();
        let e = s.fetch_bodies("1:*", false, |_, _| {}).unwrap_err();
        assert!(e.contains("too large"), "{e}");
        assert!(s.buf.capacity() < 1024 * 1024);
        assert_eq!(frame_len(format!("* 1 FETCH (BODY[] {{{}}}\r\n", MAX_RESPONSE + 1).as_bytes()).unwrap_err(), e);
    }

    #[test]
    fn eight_bit_text_after_a_response_code_does_not_crash_the_client() {
        // F-25: the fuzzer's minimized input; imap-proto 0.17 panicked slicing the text
        let mut script = Script::new(b"* OK [READ-ONLY]\x8b\r\n", 64);
        assert!(Session::new(&mut script).is_ok());
        let mut script = Script::new(b"* OK ready\r\ns1 NO [AUTHENTICATIONFAILED]\xc3\xa9chec\r\n", 64);
        let mut s = Session::new(&mut script).unwrap();
        assert_eq!(s.login("a", "b").unwrap_err(), "sign-in failed: [AUTHENTICATIONFAILED]??chec");
    }

    #[test]
    fn eight_bit_bytes_inside_a_message_are_left_alone() {
        let body = "From: a@b.example\r\nSubject: caf\u{e9}\r\n\r\nna\u{ef}ve {3}\r\n".as_bytes();
        let mut reply = b"* OK ready\r\ns1 OK in\r\n".to_vec();
        reply.extend_from_slice(format!("* 1 FETCH (UID 7 BODY[] {{{}}}\r\n", body.len()).as_bytes());
        reply.extend_from_slice(body);
        reply.extend_from_slice(b")\r\ns2 OK done \xff\r\n");
        let mut script = Script::new(&reply, 5);
        let mut s = Session::new(&mut script).unwrap();
        s.login("a", "b").unwrap();
        let mut got = Vec::new();
        s.fetch_bodies("1:*", false, |uid, b| got.push((uid, b.to_vec()))).unwrap();
        assert_eq!(got, vec![(Some(7), body.to_vec())]);
    }

    #[test]
    fn framing_follows_literals_and_ignores_braces_that_are_not_one() {
        assert_eq!(frame_len(b"* OK hi\r\nmore").unwrap(), Some(9));
        assert_eq!(frame_len(b"* 1 FETCH (BODY[] {3}\r\nab").unwrap(), None);
        assert_eq!(frame_len(b"* 1 FETCH (BODY[] {3}\r\nabc)\r\n").unwrap(), Some(29));
        assert_eq!(frame_len(b"* 1 FETCH (BODY[] {3+}\r\nabc)\r\n").unwrap(), Some(30));
        assert_eq!(frame_len(b"* OK {not a literal}\r\n").unwrap(), Some(22));
        assert_eq!(frame_len(b"* OK no line end yet").unwrap(), None);
    }
}
