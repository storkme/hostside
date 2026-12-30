//! A signal to a command.

use super::{on_guest, open_agent_raw, read_json, Ctx, Meta};
use crate::agent::AgentError;
use crate::db::Row;
use crate::error::BrokerError;
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use hostside_proto::proto::{self, ty};

/// `POST …/commands/{id}/kill`: a signal to one of the running session's commands.
pub(super) async fn kill(ctx: &Ctx, meta: &mut Meta, row: Row, cid: String, body: Body) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    let (m, n) = read_json(body, true).await?;
    meta.bytes_in = n;
    let signal = match m.get("signal") {
        None => 15,
        Some(v) => v
            .as_u64()
            .filter(|s| (1..=64).contains(s))
            .ok_or_else(|| BrokerError::bad("signal must be 1..=64"))? as i64,
    };
    let name = crate::signal_name(signal).map(str::to_string).unwrap_or_else(|| signal.to_string());
    app.start_settled(row.id, &cid).await.map_err(|e| on_guest(app, e, &row, "a kill"))?;
    if app.db().command_on(&cid, row.id)?.is_some_and(|c| c.kind == "plain") {
        let r = meta.timings.timed("exec", app.kill_plain(&row, &cid, &name)).await;
        return r.map(|()| StatusCode::NO_CONTENT.into_response()).map_err(|e| on_guest(app, e, &row, "a kill"));
    }
    let r = meta.timings.timed("exec", async {
        let opened = crate::agent::within(crate::agent::ANSWER_TIMEOUT, "a kill", async {
            // Opened by the guest's id, which a resume keeps, so it may reach a later session's
            // agent: the kill names a command id, never given out twice, so that agent has no
            // such command and nothing of its session is touched.
            let mut ag = open_agent_raw(app, &row).await?;
            let k = proto::CmdKill { id: cid.clone(), signal: name };
            ag.send_json(ty::CMD_KILL, &k).await?;
            Ok::<_, AgentError>(ag)
        }).await;
        if signal == 9 {
            // A failed open or send still leaves the command's end due.
            app.kill_sent(&row, &cid, false);
        }
        match opened {
            Ok(mut ag) => ag.expect_json_prompt::<proto::Ok>(ty::OK).await,
            Err(e) => Err(e),
        }
    }).await;
    match r {
        // A command the agent no longer has is nothing left to kill.
        Ok(_) => Ok(StatusCode::NO_CONTENT.into_response()),
        Err(AgentError::Refused { code, .. }) if code == proto::code::NO_SUCH_COMMAND => {
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Err(e) => Err(on_guest(app, e, &row, "a kill")),
    }
}
