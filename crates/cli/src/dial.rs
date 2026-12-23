//! `hostside dial-stdio`: the far end of an `ssh://` address (ssh.rs). It joins its stdin and stdout to
//! this user's own socket, and says on one line first whether it could. A program runs it, over
//! ssh: it is in no help text.

use hostside_client::api::Client;
use hostside_client::display::escape_display;
use hostside_client::ssh::{FRAME_MAX, HELLO};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The exit status. A failure is said on stdout, where the caller looks for it.
pub async fn run(client: Result<Client, String>) -> i32 {
    let up = match client {
        Ok(c) if c.sock.to_str().is_some_and(|s| s.starts_with("ssh://")) => Err("HOSTSIDE_SOCK there is an ssh:// address too: it must be a socket on that host".into()),
        Ok(c) => c.local().await.map_err(|e| e.one_line()),
        Err(e) => Err(e),
    };
    let mut out = tokio::io::stdout();
    let mut say = async |line: String| -> std::io::Result<()> {
        out.write_all(line.as_bytes()).await?;
        out.flush().await
    };
    let up = match up {
        Ok(s) => s,
        Err(why) => {
            let _ = say(format!("{HELLO} err {}\n", escape_display(&why))).await;
            return 1;
        }
    };
    if say(format!("{HELLO} ok\n")).await.is_err() {
        return 1;
    }
    let (mut rd, mut wr) = up.into_split();
    let there = async {
        let mut inp = tokio::io::stdin();
        let mut buf = vec![0u8; FRAME_MAX];
        loop {
            let n = inp.read_u32().await? as usize;
            if n > FRAME_MAX {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            if n == 0 {
                break;
            }
            inp.read_exact(&mut buf[..n]).await?;
            wr.write_all(&buf[..n]).await?;
        }
        wr.shutdown().await?;
        // Nothing more comes but the end of stdin: the caller is gone.
        inp.read_u8().await.map(|_| ())
    };
    let back = async {
        let mut buf = vec![0u8; 4 + FRAME_MAX];
        loop {
            // The end of the socket is a frame of 0, and then only the caller's going ends this program.
            let n = rd.read(&mut buf[4..]).await?;
            buf[..4].copy_from_slice(&(n as u32).to_be_bytes());
            out.write_all(&buf[..4 + n]).await?;
            out.flush().await?;
            if n == 0 {
                return Ok(());
            }
        }
    };
    // Without the caller's own end first, the socket is dropped and not half-closed: what was cut short is
    // not taken for whole.
    i32::from(tokio::try_join!(there, back).is_err())
}
