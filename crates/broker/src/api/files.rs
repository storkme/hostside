//! Files into a running session and out of it.

use super::command::runs_in;
use super::{audit, body_bytes, locked, on_guest, open_agent, open_agent_raw, raw_stream, session, under_sb_dir, unless_gone, Ctx, InUse, Meta, Query};
use crate::audit::kind;
use crate::config::Profile;
use crate::db::Row;
use crate::error::BrokerError;
use crate::{agent, rules};
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use hostside_proto::proto::{self, ty};
use serde_json::{json, Value};
use tracing::info;

/// `PUT …/files`: an upload into a running session.
pub(super) async fn put(ctx: &Ctx, meta: &mut Meta, row: Row, q: &Query, body: Body) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    if crate::net_grants::now(&app.cfg(), &row).union == Profile::AllowAll {
        return Err(BrokerError::refused(
            "files can't be written while the network is allow-all",
        ));
    }
    let cwd = q.text("cwd")?.map(String::from);
    let dest = rules::resolve_path(cwd.as_deref().or(row.cwd.as_deref()), "");
    if under_sb_dir(&dest) {
        return Err(BrokerError::bad("the agent refused the request (not_under_work)"));
    }
    // In flight from here (SEC-NET-07): while an upload is under way, `PUT /profile` on
    // this sandbox refuses a switch to `allow-all` under the row's lock, and the row's
    // profile is read under that lock below, before the guest is written to.
    let _active = app.upload_active(row.id);
    // Uploads to one sandbox take turns among themselves (`upload_turn`), and a body
    // is read only by the one whose turn it is: a body is kept in memory until the
    // guest has it, and the guest sets that pace, so each sandbox holds one body at
    // most and an upload waits (its body unread) on nothing but its own sandbox's.
    // The client's count after it is a ceiling, as many as it may have sandboxes: its
    // guests cannot take it all, since each holds one place at most and they are
    // fewer than that with another sandbox to upload to. It holds only against a
    // client that keeps sending bodies for sandboxes it has since stopped or deleted.
    let _upload = app.upload_turn(row.id).await;
    let _room = ctx.uploads.take().await;
    // The body's limits and checks by the version in force once its turn and place came.
    let cfg = app.cfg();
    let max = cfg.limits.upload_max_bytes;
    let data = body_bytes(body, max, &format!("uploads are capped at {max} bytes")).await?;
    meta.bytes_in = data.len() as u64;
    let (app2, d, cap) = (
        app.clone(),
        data.clone(),
        cfg.limits.upload_unpacked_max_bytes,
    );
    // By default an upload is taken with a secret shape in it, and its audit row names
    // the first one found; a client with `uploads_secret_check` on is refused. The
    // other checks are the same for both.
    let check = cfg.client(&ctx.client).uploads_secret_check;
    let found: Option<rules::FoundShape> = tokio::task::spawn_blocking(move || {
        if check {
            app2.secrets.check_targz(&d, cap).map(|()| None)
        } else {
            app2.secrets.scan_targz(&d, cap)
        }
    })
    .await
    .map_err(|_| BrokerError::internal())??;
    // The body is in and checked. The sandbox's own turn is held only to judge the row
    // and record the taint. The exchange with the guest's agent, whose pace the guest
    // sets, is outside it: a stop, a delete, a revoke or the sweep's cut never waits
    // on it, and an upload whose guest is taken away meanwhile fails as any call on a
    // guest that went. (A sandbox that is not allow-all here cannot become it: no
    // switch widens to allow-all, `profiles::check_switch`.)
    let (row, sid) = {
        let (_held, row) = locked(ctx, &row).await?;
        let sid = session(&row)?;
        // The row judged and the taint written by the version in force under the turn.
        let cfg = app.cfg();
        let a = cfg.client(&ctx.client);
        if crate::net_grants::now(&cfg, &row).union == Profile::AllowAll {
            return Err(BrokerError::refused(
                "files can't be written while the network is allow-all",
            ));
        }
        // Recorded before the write, so one that fails part-way still counts.
        if a.uploads_taint && app.db().taint(row.id)? {
            info!(client = %ctx.client, sandbox = %row.name, "tainted: an upload from its client");
            let off_deny = crate::App::off_deny_all(&cfg, &row);
            // The menu's grants alone: a granted name of the client's is no menu grant, egress or not
            // (proposal 0016, `R-88`).
            if off_deny || a.has_egress_grant(&row.menu_grants()) {
                let how = if off_deny {
                    "an upload while off deny-all"
                } else {
                    "an upload while holding an egress grant"
                };
                let whole = crate::net_grants::now(&cfg, &row);
                app.tainted_open(&ctx.client, &row.name, &whole.list, &whole.names, how);
            }
        }
        (row, sid)
    };
    // In use while the client has it, as a file read is: the sandbox is not idle.
    let _in_use = InUse::begin(app, row.id);
    let put = proto::FilesPut {
        path: dest.trim_end_matches('/').to_string(),
        format: proto::Format::TarGz,
        size: Some(data.len() as u64),
    };
    let r = meta.timings.timed("files", async {
        // The guest's id is kept by a resume, so the agent may be opened in a later session than
        // the one judged above: nothing is written unless the sandbox runs that session still once
        // the connection is made, which is to the guest that ran then (SEC-STATE-01). Whatever the
        // open came to, a later session's is not this upload's.
        let opened = open_agent_raw(app, &row).await;
        if !runs_in(&app.db(), row.id, &sid)? {
            return Err(BrokerError::not_running(&row));
        }
        let mut ag = opened.map_err(|e| on_guest(app, e, &row, "an agent call"))?;
        // The sends and the `ok` under one end: a guest that stops reading holds the
        // request no longer than one that stops answering.
        crate::agent::within(crate::agent::UPLOAD_TIMEOUT, "an upload", async {
            ag.send_json(ty::FILES_PUT, &put).await?;
            for chunk in data.chunks(hostside_proto::frame::DATA_MAX) {
                ag.send(ty::DATA, chunk).await?;
            }
            ag.send(ty::END, b"{}").await?;
            ag.expect_json::<proto::Ok>(ty::OK).await
        })
        .await
        .map_err(|e| agent::map_refusal(e, "an upload"))
    }).await;
    match r {
        Ok(_) => {
            let mut d = serde_json::Map::new();
            crate::audit::put(&mut d, "path", &put.path);
            d.insert("size".into(), json!(data.len()));
            if let Some(f) = &found {
                crate::audit::put(&mut d, "secret_shape", &f.shape);
                if let Some(file) = &f.file {
                    crate::audit::put(&mut d, "secret_shape_file", file);
                }
            }
            audit(ctx, meta, kind::FILES_PUT, None, Value::Object(d));
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Err(e) => Err(e),
    }
}

/// `GET …/files`: a file of a running session, streamed.
pub(super) async fn get(ctx: &Ctx, meta: &mut Meta, row: Row, q: &Query) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    let path = q
        .text("path")?
        .ok_or_else(|| BrokerError::bad("path is required"))?;
    let full = rules::resolve_path(q.text("cwd")?.or(row.cwd.as_deref()), path);
    // The agent's own directory under `/work` (SEC-BOUND-02): never read through the
    // broker, whatever `cwd` and `path` are written as.
    if under_sb_dir(&full) {
        return Err(BrokerError::bad("the agent refused the request (not_under_work)"));
    }
    // Streamed for as long as the client reads: a long call. It only
    // reads, so a hang-up before the client answers drops it.
    let slot = app.long_call(&ctx.client)?;
    let app2 = app.clone();
    let row2 = row.clone();
    let path = full.clone();
    let opened = async move {
        // Opened by the guest's id, which a resume keeps: a read whose agent opens after a resume
        // reads the file as the resumed session has it, as a read asked for then would, and its
        // audit row is written then. It only reads, so it is not held to the session.
        let mut ag = open_agent(&app2, &row2).await?;
        let get = proto::FilesGet { path: full };
        ag.send_json(ty::FILES_GET, &get).await.map_err(|e| agent::map_refusal(e, "a download"))?;
        let file: proto::File = ag
            .expect_json_prompt(ty::FILE)
            .await
            .map_err(|e| agent::map_refusal(e, "a download"))?;
        Ok::<_, BrokerError>((ag, file.size))
    };
    let (ag, size) = meta
        .timings
        .timed("files", async { unless_gone(&meta.hangup, opened).await })
        .await
        .unwrap_or_else(|| Err(BrokerError::client_gone()))?;
    let cap = app.cfg().limits.stream_byte_cap;
    if size > cap {
        return Err(BrokerError::too_large(format!("the file is over the broker's limit of {cap} bytes")));
    }
    // The body may end later or be dropped by its client. Its finish guard audits
    // the bytes actually forwarded and whether the guest's END was complete.
    meta.audited = true;
    Ok(raw_stream(ctx, &row, ag, slot, size, path))
}
