//! The upstreams that are reached over a network, as they run: where each
//! is, how it is connected to, and the credential that goes with a call
//! (proposal 0005, `H-15`, `H-19`, `R-17`).
//!
//! This is the one place a credential is held. A static one is a header,
//! read from a file of this user's alone at the start and on `SIGHUP`. A
//! GitHub App's is its private key, from which a token is minted for each
//! call's one repository (`crate::github`). Neither is ever logged, put in
//! an error, or sent anywhere but its own upstream.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use hyper::header::{HeaderName, HeaderValue, AUTHORIZATION};

use crate::config::{Auth, Upstream};
use crate::github::{App, AppKey, Minter, Token};
use crate::outbound::{Base, Own, Target};
use crate::secret;

/// A header that carries a credential.
pub struct Credential {
    pub name: HeaderName,
    pub value: HeaderValue,
}

fn sensitive(text: &str) -> Result<HeaderValue, String> {
    let mut v = HeaderValue::from_str(text).map_err(|_| "not a header's value".to_string())?;
    v.set_sensitive(true);
    Ok(v)
}

fn basic(line: &str) -> String {
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(line.as_bytes()))
}

impl Credential {
    fn read(auth: &Auth) -> Result<Credential, String> {
        let line = secret::read(auth.file())?;
        let bad = |e: String| format!("{}: {e}", auth.file().display());
        match auth {
            Auth::BearerFile { .. } => Ok(Credential { name: AUTHORIZATION, value: sensitive(&format!("Bearer {}", line.as_str())).map_err(bad)? }),
            Auth::BasicFile { .. } => {
                if !line.contains(':') {
                    return Err(bad("a basic_file holds user:password".into()));
                }
                Ok(Credential { name: AUTHORIZATION, value: sensitive(&basic(line.as_str())).map_err(bad)? })
            }
            Auth::HeaderFile { header, .. } => {
                let name = HeaderName::from_bytes(header.to_ascii_lowercase().as_bytes()).map_err(|_| bad("not a header's name".into()))?;
                Ok(Credential { name, value: sensitive(line.as_str()).map_err(bad)? })
            }
        }
    }

    /// A minted token as an API takes it.
    pub fn bearer(token: &Token) -> Option<Credential> {
        sensitive(&format!("Bearer {}", token.as_str())).ok().map(|value| Credential { name: AUTHORIZATION, value })
    }

    /// A minted token as Git over HTTP takes it.
    pub fn git(token: &Token) -> Option<Credential> {
        sensitive(&basic(&format!("x-access-token:{}", token.as_str()))).ok().map(|value| Credential { name: AUTHORIZATION, value })
    }

    /// A key of a trusted client's own, sent as `Authorization: Bearer <key>`
    /// (proposal 0013). Read from no file and reloaded never: an error says
    /// why, and never the key.
    pub(crate) fn bearer_value(key: &str) -> Result<Credential, String> {
        sensitive(&format!("Bearer {key}")).map(|value| Credential { name: AUTHORIZATION, value })
    }

    /// A key of a trusted client's own, sent as `<header>: <key>`. The header
    /// is the menu's rule's to check ([`crate::config::credential_header_ok`]).
    pub(crate) fn header_value(header: &str, key: &str) -> Result<Credential, String> {
        let name = HeaderName::from_bytes(header.to_ascii_lowercase().as_bytes()).map_err(|_| "not a header's name".to_string())?;
        sensitive(key).map(|value| Credential { name, value })
    }
}

/// An `http` upstream.
pub struct HttpUp {
    pub name: String,
    pub target: Target,
    pub timeout: Duration,
    /// The `user-agent` of every call to it, checked at load.
    pub user_agent: HeaderValue,
    from: Option<Auth>,
    credential: Mutex<Option<Arc<Credential>>>,
}

impl HttpUp {
    pub fn credential(&self) -> Option<Arc<Credential>> {
        self.credential.lock().unwrap().clone()
    }

    /// An own part's upstream (proposal 0013): its key in hand, read from no
    /// file and never reloaded, and its certificate verified by the public
    /// roots alone.
    pub(crate) fn own(name: &str, target: Target, timeout: Duration, credential: Option<Credential>) -> HttpUp {
        HttpUp { name: name.to_string(), target, timeout, user_agent: HeaderValue::from_static("hostside-gateway"), from: None, credential: Mutex::new(credential.map(Arc::new)) }
    }
}

/// A `github_app` upstream.
pub struct AppUp {
    pub app: App,
    /// Where Git over HTTP is served.
    pub git: Target,
    pub installations: BTreeMap<String, u64>,
    pub timeout: Duration,
    key_file: Option<PathBuf>,
}

impl AppUp {
    /// A client's App, whose key is already in memory and is never reloaded from a file.
    pub(crate) fn own(name: String, app_id: u64, api: Target, git: Target, installations: BTreeMap<String, u64>, timeout: Duration, key: AppKey) -> AppUp {
        AppUp { app: App::new(name, app_id, api, timeout, key), git, installations, timeout, key_file: None }
    }
}

pub struct Net {
    /// This host's own addresses, which no upstream's name may resolve to.
    /// Shared with every own set's net (proposal 0013): one list, refreshed
    /// by the gateway's sweep.
    pub own: Arc<Own>,
    pub minter: Minter,
    pub http: BTreeMap<String, Arc<HttpUp>>,
    pub apps: BTreeMap<String, Arc<AppUp>>,
}

fn target(text: &str, allow_private: bool, ca_file: Option<&PathBuf>) -> Result<Target, String> {
    Target::new(Base::parse(text)?, allow_private, ca_file.map(|p| p.as_path()))
}

fn key(file: &std::path::Path) -> Result<AppKey, String> {
    let pem = secret::read_pem(file)?;
    AppKey::from_pem(&pem).map_err(|e| format!("{}: {e}", file.display()))
}

impl Net {
    /// Reads every credential and builds every target. Every problem is
    /// returned, each naming its upstream and its file and never a byte of
    /// what a file held.
    pub fn build(upstreams: &BTreeMap<String, Upstream>) -> Result<Net, Vec<String>> {
        let mut bad = Vec::new();
        let mut http = BTreeMap::new();
        let mut apps = BTreeMap::new();
        for (name, up) in upstreams {
            match up {
                Upstream::Unix { .. } => {}
                Upstream::Http { base, auth, timeout_secs, allow_private, ca_file, user_agent } => {
                    let credential = match auth.as_ref().map(Credential::read).transpose() {
                        Ok(c) => c.map(Arc::new),
                        Err(e) => {
                            bad.push(format!("upstreams.{name}.auth: {e}"));
                            None
                        }
                    };
                    match target(base, *allow_private, ca_file.as_ref()) {
                        Ok(target) => {
                            http.insert(
                                name.clone(),
                                Arc::new(HttpUp { name: name.clone(), target, timeout: Duration::from_secs(*timeout_secs), user_agent: user_agent.as_deref().and_then(|a| HeaderValue::from_str(a).ok()).unwrap_or_else(|| HeaderValue::from_static("hostside-gateway")), from: auth.clone(), credential: Mutex::new(credential) }),
                            );
                        }
                        Err(e) => bad.push(format!("upstreams.{name}.base: {e}")),
                    }
                }
                Upstream::GithubApp { app_id, installations, private_key_file, api_base, git_base, allow_private, ca_file, timeout_secs } => {
                    let api = target(api_base, *allow_private, ca_file.as_ref()).map_err(|e| bad.push(format!("upstreams.{name}.api_base: {e}")));
                    let git = target(git_base, *allow_private, ca_file.as_ref()).map_err(|e| bad.push(format!("upstreams.{name}.git_base: {e}")));
                    let key = key(private_key_file).map_err(|e| bad.push(format!("upstreams.{name}.private_key_file: {e}")));
                    if let (Ok(api), Ok(git), Ok(key)) = (api, git, key) {
                        let timeout = Duration::from_secs(*timeout_secs);
                        apps.insert(
                            name.clone(),
                            Arc::new(AppUp {
                                app: App::new(name.clone(), *app_id, api, timeout, key),
                                git,
                                installations: installations.clone(),
                                timeout,
                                key_file: Some(private_key_file.clone()),
                            }),
                        );
                    }
                }
            }
        }
        let own = match Own::read() {
            Ok(own) => Some(own),
            Err(e) => {
                bad.push(format!("this host's own addresses could not be read: {e}"));
                None
            }
        };
        match own {
            Some(own) if bad.is_empty() => Ok(Net { own: Arc::new(own), minter: Minter::new(), http, apps }),
            _ => Err(bad),
        }
    }

    /// One slot’s own upstreams and minter, sharing only the host address list.
    pub(crate) fn with_own(http: BTreeMap<String, Arc<HttpUp>>, apps: BTreeMap<String, Arc<AppUp>>, own: Arc<Own>) -> Net {
        Net { own, minter: Minter::new(), http, apps }
    }

    /// The upstreams the address rule does not guard, for a warning at the start.
    pub fn private(upstreams: &BTreeMap<String, Upstream>) -> Vec<&str> {
        upstreams
            .iter()
            .filter(|(_, u)| matches!(u, Upstream::Http { allow_private: true, .. } | Upstream::GithubApp { allow_private: true, .. }))
            .map(|(n, _)| n.as_str())
            .collect()
    }

    /// `SIGHUP`: every credential file is read again, and every minted
    /// token forgotten. A file that no longer reads leaves what was held in
    /// place, and its upstream's name is returned.
    pub fn reload(&self) -> Vec<String> {
        let mut failed = Vec::new();
        for (name, up) in &self.http {
            if let Some(auth) = &up.from {
                match Credential::read(auth) {
                    Ok(c) => *up.credential.lock().unwrap() = Some(Arc::new(c)),
                    Err(_) => failed.push(name.clone()),
                }
            }
        }
        for (name, up) in &self.apps {
            let Some(file) = &up.key_file else { continue };
            match key(file) {
                Ok(k) => up.app.set_key(k),
                Err(_) => failed.push(name.clone()),
            }
        }
        self.minter.flush();
        failed
    }
}
