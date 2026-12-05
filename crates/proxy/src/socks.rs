//! The SOCKS5 handshake, the server's side (RFC 1928), as the proxy takes
//! it (docs/runner.md, *One connection*, steps 1 and 2): method 0 alone in
//! the greeting, `CONNECT` to a name alone in the request. The guest's
//! bridge speaks exactly this (crates/agent, `bridge.rs`).
//!
//! A handshake that is refused gets its reply ([`Refusal::reply`]) and the
//! connection is closed by the caller; one the guest ends is [`Step::Closed`],
//! which is nothing the proxy did. Nothing here is logged: a name is the
//! guest's.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::refusal::Refusal;

/// How a handshake step ended without a request.
pub enum Step {
    /// The guest's connection ended, or failed, before the step was whole.
    Closed,
    /// The step was refused; its reply is [`Refusal::reply`], the caller's
    /// to write.
    Refused(Refusal),
    /// The request's head is not SOCKS5's (its version or its reserved
    /// byte): counted as [`Refusal::Greeting`], answered `01`.
    Malformed,
}

/// A `CONNECT` request to a name: the name as the guest wrote it (1 to 255
/// bytes, judged after, by [`crate::name`]), and the port. Never logged.
pub struct Request {
    pub name: Vec<u8>,
    pub port: u16,
}

async fn read_exact<S: AsyncRead + Unpin>(guest: &mut S, buf: &mut [u8]) -> Result<(), Step> {
    if buf.is_empty() {
        return Ok(());
    }
    guest.read_exact(buf).await.map(|_| ()).map_err(|_| Step::Closed)
}

/// Step 1, the greeting: `VER NMETHODS METHODS`. Version 5 and method 0
/// among the methods → `05 00`; otherwise [`Step::Refused`] with
/// [`Refusal::Greeting`], whose reply is `05 ff`.
pub async fn greeting<S: AsyncRead + AsyncWrite + Unpin>(guest: &mut S) -> Result<(), Step> {
    let mut head = [0u8; 2];
    read_exact(guest, &mut head).await?;
    let [ver, nmethods] = head;
    let mut methods = [0u8; 255];
    read_exact(guest, &mut methods[..nmethods as usize]).await?;
    let offered = &methods[..nmethods as usize];
    if ver != 5 || !offered.contains(&0) {
        // Its reply (`05 ff`) is the caller's to write, with every refusal's.
        return Err(Step::Refused(Refusal::Greeting));
    }
    guest.write_all(&[5, 0]).await.map_err(|_| Step::Closed)?;
    Ok(())
}

/// Step 2, the request: `VER CMD RSV ATYP ADDRESS PORT`. `CONNECT` to a
/// name alone is taken; a command other than `CONNECT` is `07`
/// ([`Refusal::Command`]), an address type other than a name is `08`
/// ([`Refusal::AddressType`]), and a request that is not SOCKS5's in its
/// version or reserved byte is `01` ([`Step::Malformed`], counted as
/// [`Refusal::Greeting`]: not SOCKS5, as a refused greeting is). A request
/// refused by its command or its address type is still read to its end
/// first, so that the close is clean (a Unix socket closed with data
/// unread resets its peer).
pub async fn request<S: AsyncRead + AsyncWrite + Unpin>(guest: &mut S) -> Result<Request, Step> {
    let mut head = [0u8; 4];
    read_exact(guest, &mut head).await?;
    let [ver, cmd, rsv, atyp] = head;
    // Each refusal's reply is the caller's to write, after the request is
    // drained, with every refusal's.
    if ver != 5 || rsv != 0 {
        drain(guest, atyp).await;
        return Err(Step::Malformed);
    }
    if cmd != CMD_CONNECT {
        drain(guest, atyp).await;
        return Err(Step::Refused(Refusal::Command));
    }
    if atyp != ATYP_NAME {
        drain(guest, atyp).await;
        return Err(Step::Refused(Refusal::AddressType));
    }
    let mut len = [0u8; 1];
    read_exact(guest, &mut len).await?;
    let mut name = vec![0u8; len[0] as usize];
    read_exact(guest, &mut name).await?;
    let mut port = [0u8; 2];
    read_exact(guest, &mut port).await?;
    Ok(Request { name, port: u16::from_be_bytes(port) })
}

/// The address and port fields of a request whose command or address type
/// is refused, as far as their length is known, so the connection is closed
/// with nothing unread.
async fn drain<S: AsyncRead + Unpin>(guest: &mut S, atyp: u8) {
    let skip = match atyp {
        ATYP_IPV4 => 4 + 2,
        ATYP_IPV6 => 16 + 2,
        ATYP_NAME => {
            let mut len = [0u8; 1];
            if read_exact(guest, &mut len).await.is_err() {
                return;
            }
            len[0] as usize + 2
        }
        _ => return,
    };
    let mut rest = [0u8; 255 + 2];
    let _ = read_exact(guest, &mut rest[..skip]).await;
}

/// The command `CONNECT`.
pub const CMD_CONNECT: u8 = 1;
/// The address types of RFC 1928.
pub const ATYP_IPV4: u8 = 1;
pub const ATYP_NAME: u8 = 3;
pub const ATYP_IPV6: u8 = 4;
