//! A command's ND-JSON stream (SPEC.md, *Commands*): `{"stream", "data"}`
//! lines, then exactly one last line, `{"exit_code", "duration_ms"}` (with
//! `"timed_out": true` when the command reached its timeout) or
//! `{"error": {...}}`. A stream that ends without one of them broke.
//!
//! A console (SPEC.md, *The console*) is the same shape with its own stream's
//! name, `console`, and its own last line, `{"cut": bool}`.

use serde_json::Value;

#[derive(Debug, PartialEq)]
pub enum Line {
    Out { stderr: bool, data: String },
    /// A console's piece.
    Console { data: String },
    /// A console's last line: whether its start was dropped.
    Cut { cut: bool },
    Exit { code: Option<i64>, duration_ms: Option<u64>, timed_out: bool, capped: bool },
    Error { code: String, message: String },
    /// The last line of a snapshot of a command that still runs (`logs --no-follow`).
    Running,
    /// A line of a shape this client does not know: passed over.
    Other,
}

pub fn parse(line: &[u8]) -> Line {
    let Ok(v) = serde_json::from_slice::<Value>(line) else { return Line::Other };
    if let Some(e) = v.get("error") {
        let s = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        return Line::Error { code: s("code"), message: s("message") };
    }
    if let (Some(stream), Some(data)) = (v.get("stream").and_then(Value::as_str), v.get("data").and_then(Value::as_str)) {
        return match stream {
            "stdout" => Line::Out { stderr: false, data: data.to_string() },
            "stderr" => Line::Out { stderr: true, data: data.to_string() },
            "console" => Line::Console { data: data.to_string() },
            _ => Line::Other,
        };
    }
    if let Some(cut) = v.get("cut").and_then(Value::as_bool) {
        return Line::Cut { cut };
    }
    if v.get("running").and_then(Value::as_bool) == Some(true) {
        return Line::Running;
    }
    if v.get("exit_code").is_some() || v.get("duration_ms").is_some() {
        return Line::Exit {
            code: v.get("exit_code").and_then(Value::as_i64),
            duration_ms: v.get("duration_ms").and_then(Value::as_u64),
            timed_out: v.get("timed_out").and_then(Value::as_bool).unwrap_or(false),
            capped: v.get("capped").and_then(Value::as_bool).unwrap_or(false),
        };
    }
    Line::Other
}

/// Bytes in, whole lines out: a line may arrive across several reads.
#[derive(Default)]
pub struct Splitter {
    buf: Vec<u8>,
}

impl Splitter {
    pub fn push(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        // What was kept has no newline in it: only the chunk is looked through, and the whole
        // lines go from the front once, not one at a time.
        let mut from = self.buf.len();
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        let mut start = 0;
        while let Some(i) = self.buf[from..].iter().position(|b| *b == b'\n') {
            let line = &self.buf[start..from + i];
            if !line.iter().all(u8::is_ascii_whitespace) {
                out.push(line.to_vec());
            }
            from += i + 1;
            start = from;
        }
        self.buf.drain(..start);
        out
    }

    /// What is left without a newline: the last line, if its newline was not sent.
    pub fn rest(&mut self) -> Option<Vec<u8>> {
        let rest = std::mem::take(&mut self.buf);
        (!rest.iter().all(u8::is_ascii_whitespace)).then_some(rest)
    }
}

/// How a stream ended.
#[derive(Debug, PartialEq)]
pub enum End {
    Exit { code: Option<i64>, duration_ms: Option<u64>, timed_out: bool, capped: bool },
    Error { code: String, message: String },
    /// A console's last line.
    Cut(bool),
    /// A snapshot's last line: the command still runs.
    Running,
    /// No last line: the connection broke (why).
    Broke(String),
}

pub const EXIT_TIMED_OUT: i32 = 124;
pub const EXIT_NOT_STARTED: i32 = 127;
pub const EXIT_FAILED: i32 = 255;

/// The exit status a stream's end gives this program, and what to say on
/// stderr, if anything.
pub fn outcome(end: &End) -> (i32, Option<String>) {
    match end {
        End::Exit { code: Some(c), timed_out: false, capped, .. } => {
            (if (0..=255).contains(c) { *c as i32 } else { EXIT_FAILED }, capped.then(|| "output past the cap was not kept".into()))
        }
        End::Exit { code, timed_out: true, capped, .. } => {
            let code = code.map(|c| c.to_string()).unwrap_or_else(|| "none".into());
            (EXIT_TIMED_OUT, Some(format!("the command reached its timeout and was killed (its exit code: {code}){}", if *capped { "; output past the cap was not kept" } else { "" })))
        }
        End::Exit { code: None, capped, .. } => {
            (EXIT_NOT_STARTED, Some(format!("the command could not be started in the sandbox (no exit code){}", if *capped { "; output past the cap was not kept" } else { "" })))
        }
        End::Error { code, message } => (EXIT_FAILED, Some(format!("{}: {}", hostside_frame::escape_terminal(code), hostside_frame::escape_terminal(message)))),
        // No command's stream ends so: one that does is no command's.
        End::Cut(_) => (EXIT_FAILED, Some("the output stream ended with a console's last line".into())),
        // What there is now of a command that runs on: read, and nothing failed.
        End::Running => (0, None),
        End::Broke(why) => (EXIT_FAILED, Some(format!("the output stream ended without an exit line: {why}"))),
    }
}

/// Why a body broke off: our ssh connection's own word when it was that, else hyper's.
fn broke(e: &hyper::Error) -> String {
    let mut at: Option<&dyn std::error::Error> = Some(e);
    while let Some(x) = at {
        if x.to_string() == crate::ssh::LOST {
            return crate::ssh::LOST.into();
        }
        at = x.source();
    }
    format!("the connection broke: {e}")
}

/// Reads a stream to its end, handing each line to `each` (its parsed form and its bytes).
pub async fn follow(body: hyper::body::Incoming, mut each: impl FnMut(&Line, &[u8])) -> End {
    use http_body_util::BodyExt;
    let mut body = body;
    let mut split = Splitter::default();
    let mut end: Option<End> = None;
    let mut take = |raw: Vec<u8>, end: &mut Option<End>| {
        if end.is_some() {
            return;
        }
        let l = parse(&raw);
        each(&l, &raw);
        match l {
            Line::Exit { code, duration_ms, timed_out, capped } => *end = Some(End::Exit { code, duration_ms, timed_out, capped }),
            Line::Error { code, message } => *end = Some(End::Error { code, message }),
            Line::Cut { cut } => *end = Some(End::Cut(cut)),
            Line::Running => *end = Some(End::Running),
            _ => {}
        }
    };
    loop {
        match body.frame().await {
            None => break,
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    for raw in split.push(&data) {
                        take(raw, &mut end);
                    }
                }
            }
            Some(Err(e)) => {
                return end.unwrap_or_else(|| End::Broke(broke(&e)));
            }
        }
    }
    if let Some(raw) = split.rest() {
        take(raw, &mut end);
    }
    end.unwrap_or_else(|| End::Broke("the broker closed the stream".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_shapes() {
        assert_eq!(parse(br#"{"stream":"stdout","data":"hi\n"}"#), Line::Out { stderr: false, data: "hi\n".into() });
        assert_eq!(parse(br#"{"stream":"stderr","data":"\u00e9"}"#), Line::Out { stderr: true, data: "\u{e9}".into() });
        assert_eq!(
            parse(br#"{"exit_code":3,"duration_ms":12}"#),
            Line::Exit { code: Some(3), duration_ms: Some(12), timed_out: false, capped: false }
        );
        assert_eq!(
            parse(br#"{"exit_code":137,"duration_ms":5000,"timed_out":true}"#),
            Line::Exit { code: Some(137), duration_ms: Some(5000), timed_out: true, capped: false }
        );
        assert_eq!(
            parse(br#"{"exit_code":null,"duration_ms":1}"#),
            Line::Exit { code: None, duration_ms: Some(1), timed_out: false, capped: false }
        );
        assert_eq!(
            parse(br#"{"error":{"code":"broker_stream_cap","message":"the stream reached its cap"}}"#),
            Line::Error { code: "broker_stream_cap".into(), message: "the stream reached its cap".into() }
        );
        assert_eq!(parse(br#"{"stream":"console","data":"[ 0.1] boot\n"}"#), Line::Console { data: "[ 0.1] boot\n".into() });
        assert_eq!(parse(br#"{"cut":true}"#), Line::Cut { cut: true });
        assert_eq!(parse(br#"{"cut":false}"#), Line::Cut { cut: false });
        assert_eq!(parse(br#"{"cut":"yes"}"#), Line::Other);
        assert_eq!(parse(br#"{"running":true}"#), Line::Running);
        assert_eq!(parse(br#"{"running":false}"#), Line::Other);
        assert_eq!(parse(b"not json"), Line::Other);
        assert_eq!(parse(br#"{"stream":"other","data":"x"}"#), Line::Other);
        assert_eq!(parse(br#"{"something":"new"}"#), Line::Other);
    }

    #[test]
    fn lines_across_reads() {
        let mut s = Splitter::default();
        assert!(s.push(br#"{"stream":"std"#).is_empty());
        assert_eq!(s.push(b"out\",\"data\":\"a\"}\n{\"x\":1}\n\n{\"y\""), vec![br#"{"stream":"stdout","data":"a"}"#.to_vec(), br#"{"x":1}"#.to_vec()]);
        assert_eq!(s.push(b":2}"), Vec::<Vec<u8>>::new());
        assert_eq!(s.rest(), Some(br#"{"y":2}"#.to_vec()));
        assert_eq!(s.rest(), None);
    }

    /// Many lines in one chunk, cut at every place: the same lines, and the same rest.
    #[test]
    fn lines_do_not_depend_on_where_the_reads_fall() {
        let text = b"a\n\n  \nbb\nccc\n\ndddd";
        for size in 1..=text.len() {
            let mut s = Splitter::default();
            let got: Vec<Vec<u8>> = text.chunks(size).flat_map(|c| s.push(c)).collect();
            assert_eq!(got, [b"a".to_vec(), b"bb".to_vec(), b"ccc".to_vec()], "reads of {size}");
            assert_eq!(s.rest(), Some(b"dddd".to_vec()), "reads of {size}");
        }
    }

    #[test]
    fn stream_error_outcome_escapes_untrusted_terminal_text() {
        let end = End::Error { code: "bad\x1b[31m".into(), message: "x\u{9d}\u{202e}".into() };
        assert_eq!(outcome(&end), (EXIT_FAILED, Some("bad\\x1B[31m: x\\x9D\\u{202e}".into())));
    }

    #[test]
    fn outcomes() {
        let exit = |c: Option<i64>, t: bool| End::Exit { code: c, duration_ms: Some(1), timed_out: t, capped: false };
        assert_eq!(outcome(&exit(Some(0), false)), (0, None));
        assert_eq!(outcome(&exit(Some(3), false)), (3, None));
        let capped = End::Exit { code: Some(3), duration_ms: Some(1), timed_out: false, capped: true };
        assert_eq!(outcome(&capped), (3, Some("output past the cap was not kept".into())));
        let timed_capped = End::Exit { code: Some(137), duration_ms: Some(1), timed_out: true, capped: true };
        assert!(outcome(&timed_capped).1.unwrap().contains("output past the cap was not kept"));
        assert_eq!(outcome(&exit(Some(137), false)), (137, None));
        assert_eq!(outcome(&exit(Some(300), false)).0, EXIT_FAILED);
        let (st, msg) = outcome(&exit(Some(137), true));
        assert_eq!(st, EXIT_TIMED_OUT);
        assert!(msg.unwrap().contains("timeout"));
        // A timed-out command whose own exit code was 0 still fails.
        assert_eq!(outcome(&exit(Some(0), true)).0, EXIT_TIMED_OUT);
        assert_eq!(outcome(&exit(None, false)).0, EXIT_NOT_STARTED);
        let (st, msg) = outcome(&End::Error { code: "broker_stream_cap".into(), message: "capped".into() });
        assert_eq!((st, msg.as_deref()), (EXIT_FAILED, Some("broker_stream_cap: capped")));
        let (st, msg) = outcome(&End::Broke("gone".into()));
        assert_eq!(st, EXIT_FAILED);
        assert!(msg.unwrap().contains("without an exit line"));
    }
}
