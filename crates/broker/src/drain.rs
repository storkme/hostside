//! The operator's drain switch (SPEC.md, *Draining a host*): while it is on, nothing new boots
//! (a create, a resume that boots), so that a host empties before an upgrade. Running sandboxes
//! run on. It is set and read on the control socket alone (`/control/v1/drain`), shown to every
//! client in `/v1/status`, and ends by itself at its time.
//!
//! The switch is one row of the database, kept beside the table in memory (`Db::drain_on`).
//! Admission reads it under the same database guard that writes a create's `starting` row and
//! a resume's claim (`App::check_caps`, `App::check_resume_caps`), and a PUT writes it under that
//! guard too. So a call either saw the switch on and was refused, or has its row in the table
//! before the PUT is answered, and the count the answer gives has it.

use crate::audit::kind;
use crate::control::no_fields;
use crate::error::BrokerError;
use crate::{now, rfc3339, App};
use axum::body::Body;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use tracing::{info, warn};

/// How long a switch lasts when the PUT gives no `for_secs`, and the most it may be given.
pub const FOR_SECS_DEFAULT: i64 = 3600;
pub const FOR_SECS_MAX: i64 = 86_400;
/// The most characters of an operator's reason.
pub const REASON_MAX: usize = 200;
/// The `client` of the audit's row for the switch: it is the host's, and no client's. Not a
/// name a client can have (the rule for names has no parentheses).
pub const AUDIT_CLIENT: &str = "(control)";

/// The switch, as the table has it. Unix seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drain {
    pub since: i64,
    pub until: i64,
    pub reason: Option<String>,
}

impl Drain {
    /// What a client's `/v1/status` shows, and the control answer's middle three.
    pub fn shown(&self) -> Value {
        json!({"since": rfc3339(self.since), "until": rfc3339(self.until), "reason": self.reason})
    }
}

/// The body of a PUT, judged.
#[derive(Debug, PartialEq, Eq)]
pub struct Ask {
    pub for_secs: i64,
    pub reason: Option<String>,
}

/// `{"reason": text or absent, "for_secs": 1 to 86400 or absent}`; an empty body is both absent.
/// Anything else (an unknown key, a wrong type, a number out of range, a long reason or one with
/// a control character) is `bad_request`.
pub fn parse_ask(bytes: &[u8]) -> Result<Ask, BrokerError> {
    let m: Map<String, Value> = if bytes.is_empty() {
        Map::new()
    } else {
        match serde_json::from_slice(bytes) {
            Ok(Value::Object(m)) => m,
            _ => return Err(BrokerError::bad("body must be a JSON object")),
        }
    };
    if let Some(k) = m.keys().find(|k| !matches!(k.as_str(), "reason" | "for_secs")) {
        return Err(BrokerError::bad(format!("{k:?} is not a field of a drain: it takes reason and for_secs")));
    }
    let for_secs = match m.get("for_secs") {
        None => FOR_SECS_DEFAULT,
        Some(v) => v
            .as_i64()
            .filter(|n| (1..=FOR_SECS_MAX).contains(n))
            .ok_or_else(|| BrokerError::bad(format!("for_secs must be a whole number from 1 to {FOR_SECS_MAX}")))?,
    };
    let reason = match m.get("reason") {
        None => None,
        Some(Value::String(s)) if s.chars().count() <= REASON_MAX && !s.chars().any(char::is_control) => Some(s.clone()),
        Some(_) => {
            return Err(BrokerError::bad(format!(
                "reason must be text of at most {REASON_MAX} characters with no control characters"
            )))
        }
    };
    Ok(Ask { for_secs, reason })
}

/// What `/v1/status` says of the switch: `null` when it is off, else since, until and reason.
pub fn status_value(app: &App) -> Value {
    app.db().drain_on(now()).map_or(Value::Null, Drain::shown)
}

impl App {
    /// The refusal of a call that would boot, while the switch is on. Judged under the database
    /// guard the call's row is written under.
    pub(crate) fn check_drain(&self, db: &crate::Db) -> Result<(), BrokerError> {
        match db.drain_on(now()) {
            Some(d) => Err(BrokerError::draining(d.until, d.reason.as_deref())),
            None => Ok(()),
        }
    }

    /// The switch as it is now, for the metric: 1 or 0, from the same reading as the refusals.
    pub(crate) fn note_draining(&self) {
        let on = self.db().drain_on(now()).is_some();
        self.metrics.set("hostside_draining", &[], i64::from(on));
    }
}

/// How many sandboxes run or boot now: for each runner, the larger of what the table says of it
/// (`starting`, `running`, and resumes in flight) and what the runner says (its guests of this
/// database's tag that are not stopped), summed. `None` when any runner did not answer: the table
/// alone may miss a guest (the sweep can fail an abandoned `starting` row before it has listed
/// the runner), so the number is not known, and the log says which runner. `None` too while a
/// resume's boot was asked of a runner and its answer was lost: the runner may still boot it, and
/// shows it stopped until then. Nothing is held while the runners are asked.
pub async fn running(app: &Arc<App>) -> Result<Option<i64>, BrokerError> {
    let a = app.clone();
    let (mut per_runner, tag, unsettled) = tokio::task::spawn_blocking(move || {
        let db = a.db();
        Ok::<_, rusqlite::Error>((db.active_by_runner()?, db.tag(), db.boot_unsettled()?))
    })
    .await
    .map_err(|_| BrokerError::internal())??;
    let prefix = format!("v-{tag}-");
    let asks = app.runners_map().iter().map(|(name, runner)| async move { (name, runner.list().await) });
    let mut known = !unsettled;
    for (name, listed) in futures_util::future::join_all(asks).await {
        match listed {
            Ok(guests) => {
                let n = guests.iter().filter(|g| g.id.starts_with(&prefix) && g.state != "stopped").count() as i64;
                let e = per_runner.entry(name.clone()).or_insert(0);
                *e = (*e).max(n);
            }
            Err(e) => {
                known = false;
                warn!(runner = %name, error = ?e, "the runner did not list its guests: what runs on it is not known");
            }
        }
    }
    Ok(known.then(|| per_runner.values().sum()))
}

/// The control answer: every key, the middle three null when the switch is off, and `running`
/// null when it is not known.
fn answer(d: Option<&Drain>, running: Option<i64>) -> Response {
    let mut o = BTreeMap::new();
    o.insert("draining", json!(d.is_some()));
    o.insert("since", d.map_or(Value::Null, |d| json!(rfc3339(d.since))));
    o.insert("until", d.map_or(Value::Null, |d| json!(rfc3339(d.until))));
    o.insert("reason", d.map_or(Value::Null, |d| json!(d.reason)));
    o.insert("running", json!(running));
    Json(o).into_response()
}

/// The switch, and what runs, as one reading. An answer of `draining: true` with `running: 0`
/// must mean that nothing runs and nothing can start. So a count is taken only when the same
/// switching-on was on before it and after it: one that began meanwhile may have let a boot in
/// that the count did not see. Such a count is taken again, and is unknown after the third.
async fn read(app: &Arc<App>) -> Result<Response, BrokerError> {
    let mut before = on_now(app).await?.map(|(_, epoch)| epoch);
    for _ in 0..3 {
        let n = running(app).await?;
        let Some((d, epoch)) = on_now(app).await? else { return Ok(answer(None, n)) };
        if n.is_none() || before == Some(epoch) {
            return Ok(answer(Some(&d), n));
        }
        before = Some(epoch);
    }
    let d = on_now(app).await?.map(|(d, _)| d);
    Ok(answer(d.as_ref(), None))
}

/// `GET /control/v1/drain`.
pub(crate) async fn get(app: &Arc<App>, body: Body) -> Result<Response, BrokerError> {
    no_fields(body).await?;
    read(app).await
}

async fn on_now(app: &Arc<App>) -> Result<Option<(Drain, u64)>, BrokerError> {
    let a = app.clone();
    tokio::task::spawn_blocking(move || {
        let (db, t) = (a.db(), now());
        db.drain_on(t).cloned().zip(db.drain_epoch_on(t))
    })
    .await
    .map_err(|_| BrokerError::internal())
}

/// `PUT /control/v1/drain`. The switch is written under the database guard every admission reads
/// it under, then waiting calls are woken, then the sandboxes that run are counted: so the count
/// has every boot that was admitted before the write. The switch is read again after the count
/// and that reading is answered: a switch whose time ran out meanwhile answers `draining: false`.
pub(crate) async fn put(app: &Arc<App>, body: Body) -> Result<Response, BrokerError> {
    let bytes = crate::api::body_bytes(body, 4096, "a drain's body is at most 4 KiB").await?;
    let ask = parse_ask(&bytes)?;
    let a = app.clone();
    let (d, replaced) = tokio::task::spawn_blocking(move || -> rusqlite::Result<(Drain, bool)> {
        let mut db = a.db();
        let t = now();
        let was = db.drain_on(t).cloned();
        let d = Drain { since: was.as_ref().map_or(t, |w| w.since), until: t + ask.for_secs, reason: ask.reason };
        db.set_drain(d.clone())?;
        let mut row = json!({"by": "control", "on": true, "since": rfc3339(d.since), "until": rfc3339(d.until), "for_secs": ask.for_secs, "reason": d.reason});
        if was.is_some() {
            row["replaced"] = json!(true);
        }
        App::audit_in(&db, AUDIT_CLIENT, None, kind::DRAIN, None, row);
        Ok((d, was.is_some()))
    })
    .await
    .map_err(|_| BrokerError::internal())??;
    app.metrics.inc("hostside_control_actions_total", &[("action", "drain")]);
    info!(until = %rfc3339(d.until), reason = ?d.reason, replaced, "draining (control)");
    // Waiters read the new end: one that waits for the old one wakes to a shorter time.
    app.waiting.wake_capacity_heads();
    read(app).await
}

/// `DELETE /control/v1/drain`: off. A switch that is off is a 200 with the same body, and
/// nothing is written.
pub(crate) async fn delete(app: &Arc<App>, body: Body) -> Result<Response, BrokerError> {
    no_fields(body).await?;
    let a = app.clone();
    let was = tokio::task::spawn_blocking(move || -> rusqlite::Result<Option<Drain>> {
        let mut db = a.db();
        let was = db.drain_on(now()).cloned();
        // A row that ran out is taken out of the table too, with no audit row: nothing changed.
        db.clear_drain()?;
        if let Some(w) = &was {
            let row = json!({"by": "control", "on": false, "since": rfc3339(w.since), "until": rfc3339(w.until), "reason": w.reason});
            App::audit_in(&db, AUDIT_CLIENT, None, kind::DRAIN, None, row);
        }
        Ok(was)
    })
    .await
    .map_err(|_| BrokerError::internal())??;
    if was.is_some() {
        app.metrics.inc("hostside_control_actions_total", &[("action", "drain_off")]);
        info!("draining ended (control)");
    }
    app.waiting.wake_capacity_heads();
    let n = running(app).await?;
    Ok(answer(None, n))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bad(b: &str) -> String {
        let e = parse_ask(b.as_bytes()).unwrap_err();
        assert_eq!(e.code, "broker_bad_request", "{b}");
        e.message.clone()
    }

    #[test]
    fn an_empty_ask_is_the_default_hour() {
        for b in ["", "{}"] {
            assert_eq!(parse_ask(b.as_bytes()).unwrap(), Ask { for_secs: 3600, reason: None });
        }
    }

    #[test]
    fn for_secs_is_one_to_a_day() {
        assert_eq!(parse_ask(br#"{"for_secs": 1}"#).unwrap().for_secs, 1);
        assert_eq!(parse_ask(br#"{"for_secs": 86400}"#).unwrap().for_secs, 86_400);
        for b in [r#"{"for_secs": 0}"#, r#"{"for_secs": -5}"#, r#"{"for_secs": 86401}"#, r#"{"for_secs": "60"}"#, r#"{"for_secs": 1.5}"#, r#"{"for_secs": null}"#, r#"{"for_secs": true}"#] {
            assert!(bad(b).starts_with("for_secs must be"), "{b}");
        }
    }

    #[test]
    fn a_reason_is_plain_and_short() {
        assert_eq!(parse_ask(r#"{"reason": "kernel upgrade, back by 14:00"}"#.as_bytes()).unwrap().reason.as_deref(), Some("kernel upgrade, back by 14:00"));
        let long = "é".repeat(200);
        assert_eq!(parse_ask(json!({"reason": long}).to_string().as_bytes()).unwrap().reason.as_deref(), Some(long.as_str()));
        for b in [json!({"reason": "é".repeat(201)}), json!({"reason": "a\nb"}), json!({"reason": "a\u{7}"}), json!({"reason": "tab\there"}), json!({"reason": "c1\u{85}"}), json!({"reason": 5}), json!({"reason": null}), json!({"reason": ["a"]})] {
            assert!(bad(&b.to_string()).starts_with("reason must be text"), "{b}");
        }
    }

    #[test]
    fn an_unknown_key_or_a_wrong_body_is_refused() {
        assert!(bad(r#"{"for": 5}"#).contains("not a field of a drain"));
        assert!(bad(r#"{"for_secs": 5, "wait": true}"#).contains("not a field"));
        for b in ["[]", "5", "null", "not json", r#""x""#] {
            assert_eq!(bad(b), "body must be a JSON object");
        }
    }
}
