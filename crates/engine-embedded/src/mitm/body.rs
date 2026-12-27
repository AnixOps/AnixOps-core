//! What the relay holds of a message body for the rules, and how a body it
//! does not hold goes on.
//!
//! A body a rule reads is held whole when it is at most [`MAX_BODY_BYTES`]
//! and the engine's body budget has room for it. Otherwise it is
//! [`Unheld`], like a body no rule reads: only the message's head is
//! planned and the body is forwarded as it arrives, framed as on the wire.

use std::io;
use std::time::Duration;

use futures::FutureExt as _;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;

use super::http1::{Body, Conn, Framing, Rest};
use super::{http2, remove, response_status, MAX_BODY_BYTES};
use crate::capture::{CapturedBody, MAX_HTTP_BODY_BYTES};

/// Bytes an HTTP/1.1 exchange takes from the engine's body budget before
/// it reads a body framed by `framing` for rules: its announced length, or
/// the most a held body grows to when no length is announced.
pub(super) fn body_reservation(framing: Framing) -> usize {
    match framing {
        Framing::Length(length) => length.min(MAX_BODY_BYTES),
        Framing::Chunked | Framing::UntilClose => MAX_BODY_BYTES,
    }
}

/// Bytes a response takes from the engine's body budget before rules read
/// its body. A response that carries no body (`HEAD`, `204`, `304`) takes
/// nothing, even when it names a `Content-Encoding`; a coded body may
/// decode to up to [`MAX_BODY_BYTES`], so it takes that much; any other
/// body takes what [`body_reservation`] gives for its framing.
pub(super) fn response_body_reservation(no_body: bool, coded: bool, framing: Framing) -> usize {
    if no_body {
        0
    } else if coded {
        MAX_BODY_BYTES
    } else {
        body_reservation(framing)
    }
}

/// How long an origin that stopped taking an upload has to hand over an
/// answer it sent.
const EARLY_ANSWER_WAIT: Duration = Duration::from_secs(2);

/// Whether a response with `status` is followed by the real one.
pub(super) fn is_interim(status: u16) -> bool {
    (100..200).contains(&status) && status != 101
}

/// What became of a request body that was not held.
pub(super) struct Uploaded {
    /// What capture keeps of the body, as far as it went.
    pub(super) captured: Option<CapturedBody>,
    /// The origin answered before it had the whole body: the answer is
    /// buffered, neither connection can carry another request.
    pub(super) cut_short: bool,
}

/// A body that is not held: what was read of it and what is still to come.
pub(super) struct Unheld {
    /// Why a body a rule reads is not held (`too_large`, `busy`); `None`
    /// when no rule reads it.
    pub(super) note: Option<&'static str>,
    /// The bytes read so far, still framed as on the wire.
    raw: Vec<u8>,
    /// The first of them without chunk framing, for capture.
    body: Vec<u8>,
    /// Body bytes read so far.
    size: u64,
    rest: Rest,
}

impl Unheld {
    /// A body nothing was read of, because no rule reads it.
    pub(super) fn unread(framing: Framing) -> Self {
        Self {
            note: None,
            raw: Vec::new(),
            body: Vec::new(),
            size: 0,
            rest: Rest::Body(framing),
        }
    }

    /// What capture has of the body before the rest of it is relayed.
    pub(super) fn captured_prefix(&self) -> CapturedBody {
        CapturedBody {
            data: self.body.clone(),
            size: self.size,
        }
    }

    /// [`Unheld::relay`] for a request body, reading the origin meanwhile:
    /// interim responses (`100 Continue`) go on to the client at once, and a
    /// refusal (`3xx` to `5xx`) ends the upload, as does a failed write once
    /// the origin's answer is in. An early `2xx` does not: such an origin
    /// answers while it reads, so the body still goes whole. The head of the
    /// answer is left buffered in `origin`.
    ///
    /// Cancel safety: only the upload is ever dropped unfinished, and then
    /// the request is abandoned with whatever it had read of the client and
    /// half written to the origin. The origin is read with
    /// [`Conn::peek_head`], which loses nothing when dropped, and the client
    /// is written outside the `select!`, so never in part.
    pub(super) async fn upload<C, O>(
        self,
        client: &mut Conn<C>,
        origin: &mut Conn<O>,
        held: &mut http2::Held<'_>,
        capture: bool,
    ) -> io::Result<Uploaded>
    where
        C: AsyncRead + AsyncWrite + Unpin,
        O: AsyncRead + AsyncWrite + Unpin,
    {
        // Nothing to upload, so nothing to read the origin beside.
        if self.rest == Rest::Body(Framing::Length(0)) {
            let captured = self.relay(client, origin, held, capture).await?;
            return Ok(Uploaded {
                captured,
                cut_short: false,
            });
        }
        let (mut body_in, mut interim_out) = client.split();
        let (mut answer_in, mut body_out) = origin.split();
        // `Some` when the whole body went, `None` when it was cut short.
        let sent = {
            let mut upload = std::pin::pin!(self.relay(&mut body_in, &mut body_out, held, capture));
            let mut failed = None;
            let mut listening = true;
            let mut deadline = Instant::now();
            loop {
                // The origin first: a busy upload would otherwise use up the
                // task's budget and never let it be read.
                let head = tokio::select! {
                    biased;
                    head = answer_in.peek_head(), if listening => head,
                    sent = &mut upload, if failed.is_none() => match sent {
                        Ok(captured) => break Some(captured),
                        Err(error) => {
                            failed = Some(error);
                            listening = true;
                            deadline = Instant::now() + EARLY_ANSWER_WAIT;
                            continue;
                        }
                    },
                    () = tokio::time::sleep_until(deadline), if failed.is_some() => {
                        return Err(failed.unwrap_or_else(|| io::ErrorKind::TimedOut.into()));
                    }
                };
                let head = head.ok().flatten().and_then(|(head, length)| {
                    let status = response_status(&head.start_line).ok()?;
                    Some((head, length, status))
                });
                match head {
                    Some((head, length, status)) if is_interim(status) => {
                        answer_in.consume(length);
                        interim_out.write_all(&head.encode()).await?;
                    }
                    // `101` only follows a whole request.
                    Some((_, _, status))
                        if status >= 300 || (failed.is_some() && status != 101) =>
                    {
                        // The last of the body may have just gone.
                        let done = match failed {
                            None => upload.as_mut().now_or_never(),
                            Some(_) => None,
                        };
                        break done.and_then(Result::ok);
                    }
                    // Nothing to deliver yet: the response phase deals with
                    // what the origin sent, or the upload's error stands.
                    _ => match failed.take() {
                        Some(error) => return Err(error),
                        None => listening = false,
                    },
                }
            }
        };
        let cut_short = sent.is_none();
        let captured = match sent {
            Some(captured) => captured,
            None => body_in
                .take_tap()
                .map(|(data, size)| CapturedBody { data, size }),
        };
        held.release();
        let (from_client, from_origin) = (body_in.into_parts().1, answer_in.into_parts().1);
        drop((interim_out, body_out));
        client.unsplit(from_client);
        origin.unsplit(from_origin);
        Ok(Uploaded {
            captured,
            cut_short,
        })
    }

    /// Sends the body on from `src` to `dst`, giving back what `held` took
    /// once the bytes read are sent. With `capture`, returns what capture
    /// keeps of the whole body.
    pub(super) async fn relay<S, W>(
        self,
        src: &mut Conn<S>,
        dst: &mut Conn<W>,
        held: &mut http2::Held<'_>,
        capture: bool,
    ) -> io::Result<Option<CapturedBody>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        W: AsyncRead + AsyncWrite + Unpin,
    {
        let Self {
            raw,
            body,
            size,
            rest,
            ..
        } = self;
        if capture {
            src.start_tap_after(MAX_HTTP_BODY_BYTES, &body, size);
        }
        drop(body);
        if !raw.is_empty() {
            dst.write_all(&raw).await?;
        }
        drop(raw);
        held.release();
        src.copy_rest(rest, dst).await?;
        Ok(src
            .take_tap()
            .map(|(data, size)| CapturedBody { data, size }))
    }
}

/// Reads a body a rule reads, taking `reservation` bytes of `held`'s budget
/// first: the body whole, or what to relay when it is too large or the
/// budget has no room for it.
///
/// `answer_continue` says the client waits for `100 Continue` before it sends
/// the body: it is sent when the body is about to be read, and cleared when
/// it is not.
pub(super) async fn hold_body<S>(
    conn: &mut Conn<S>,
    framing: Framing,
    reservation: usize,
    held: &mut http2::Held<'_>,
    answer_continue: &mut bool,
) -> io::Result<Result<Vec<u8>, Unheld>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !held.grow(reservation) {
        *answer_continue = false;
        return Ok(Err(Unheld {
            note: Some("busy"),
            ..Unheld::unread(framing)
        }));
    }
    *answer_continue &= !matches!(framing, Framing::Length(n) if n == 0 || n > MAX_BODY_BYTES);
    if *answer_continue {
        conn.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
    }
    Ok(match conn.read_body(framing, MAX_BODY_BYTES).await? {
        Body::Complete(body) => Ok(body),
        Body::TooLarge {
            raw,
            body,
            size,
            rest,
        } => Err(Unheld {
            note: Some("too_large"),
            raw,
            body,
            size,
            rest,
        }),
    })
}

/// A response body a rule reads, decoded when the origin sent it with a
/// `Content-Encoding` although the request asked for `identity`, so rules
/// and scripts see the text; the header goes and the body is sent on
/// decoded (the caller sets its length). A body that does not decode whole
/// within [`MAX_BODY_BYTES`] and the extension's window limit is left as it
/// came, with its header.
pub(super) fn decoded_for_rules(headers: &mut Vec<(String, String)>, body: Vec<u8>) -> Vec<u8> {
    use crate::capture::decode::{codings, decode_body, DecodeLimits};

    let Some(coding) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, value)| value.clone())
        .filter(|value| !codings(value).is_empty())
    else {
        return body;
    };
    let limits = DecodeLimits {
        output: MAX_BODY_BYTES,
        ..DecodeLimits::EXTENSION
    };
    match decode_body(&body, &coding, true, limits) {
        Ok(decoded) if !decoded.truncated => {
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case("content-encoding"));
            decoded.data
        }
        _ => body,
    }
}

/// Headers that frame and encode a body.
const BODY_FRAMING_HEADERS: [&str; 3] = ["Content-Length", "Transfer-Encoding", "Content-Encoding"];

/// A streamed body goes on exactly as `original` framed and encoded it, so
/// those headers stay the original's whatever a rule or a script without
/// `requires-body` did to the head (a script's `$done({headers})` replaces
/// all of them).
pub(super) fn keep_streamed_body_headers(
    headers: &mut Vec<(String, String)>,
    original: &[(String, String)],
) {
    for name in BODY_FRAMING_HEADERS {
        remove(headers, name);
        headers.extend(
            original
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                .cloned(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A response with no body (HEAD, 204, 304) takes nothing from the
    /// engine's body budget, even when it names a Content-Encoding, so it
    /// never goes busy for bytes it does not carry.
    #[test]
    fn bodiless_responses_reserve_no_body_budget() {
        for framing in [Framing::Length(0), Framing::Chunked, Framing::UntilClose] {
            assert_eq!(response_body_reservation(true, true, framing), 0);
            assert_eq!(response_body_reservation(true, false, framing), 0);
        }
        assert_eq!(
            response_body_reservation(false, true, Framing::Length(10)),
            MAX_BODY_BYTES
        );
        assert_eq!(
            response_body_reservation(false, false, Framing::Length(10)),
            10
        );
        assert_eq!(
            response_body_reservation(false, false, Framing::Length(MAX_BODY_BYTES * 2)),
            MAX_BODY_BYTES
        );
        assert_eq!(
            response_body_reservation(false, false, Framing::Chunked),
            MAX_BODY_BYTES
        );
        let budget = http2::BodyBudget::new(0);
        let mut held = http2::Held::new(&budget);
        assert!(held.grow(response_body_reservation(true, true, Framing::Length(0))));
    }

    /// A body the budget has no room for is not read at all (`busy`): all of
    /// it is relayed, and the next message stays buffered.
    #[tokio::test]
    async fn a_body_with_no_room_left_is_relayed_unread() {
        let (near, _far) = tokio::io::duplex(64);
        let mut src = Conn::new(near, b"helloNEXT".to_vec());
        let (out, _peer) = tokio::io::duplex(64);
        let mut dst = Conn::new(out, Vec::new());
        let budget = http2::BodyBudget::new(4);
        let mut held = http2::Held::new(&budget);
        let Ok(Err(unheld)) =
            hold_body(&mut src, Framing::Length(5), 5, &mut held, &mut false).await
        else {
            panic!("there is no room");
        };
        assert_eq!(unheld.note, Some("busy"));
        let captured = unheld
            .relay(&mut src, &mut dst, &mut held, true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (captured.data.as_slice(), captured.size),
            (&b"hello"[..], 5)
        );
        assert_eq!(src.into_parts().1, b"NEXT");
    }
}
