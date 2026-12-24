//! The tools a sandbox's grants make, and the one request a tool call is.
//!
//! The input is `GET /_grants` as the gateway answers it (`crates/cap-gateway/src/serve.rs`,
//! `grants_page`): per capability its `kind` and what that kind lists. Nothing here decides what is
//! allowed. A tool call becomes one request on the capability, and the gateway judges it as it
//! judges every call; this code only refuses to send a request the caller did not describe: a
//! missing or unknown argument, an argument of the wrong type, a path that is not one path.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::http::encode_component;

/// A capability whose name starts with this is never a tool. The agent that starts this program
/// is already talking to its model; a tool that calls a model is a way to spend the budget twice.
/// Fixed: no setting turns it off.
pub const MODEL_PREFIX: &str = "model.";

/// The longest tool name MCP clients and model APIs take.
const NAME_MAX: usize = 64;

/// One tool: its name, the capability it calls and how its arguments make the request.
#[derive(Debug, Clone)]
pub struct Tool {
    pub name: String,
    /// The capability's name, as the grants list it: the call is `/call/<cap>…`.
    pub cap: String,
    /// What `tools/list` says of it: `name`, `description`, `inputSchema`.
    pub def: Value,
    shape: Shape,
}

#[derive(Debug, Clone)]
enum Shape {
    Route(Route),
    /// A `backend` or an `http_api`: a prefix of paths, not one operation.
    Prefix,
}

/// An `http_route`: one operation.
#[derive(Debug, Clone)]
struct Route {
    /// The capability's first listed method.
    method: String,
    /// The path template, `{placeholders}` in it.
    path: String,
    placeholders: Vec<String>,
    /// (the argument's name, the query key it is sent under)
    query: Vec<(String, String)>,
    body: Body,
}

#[derive(Debug, Clone)]
enum Body {
    /// The route takes no body.
    None,
    /// `body_keys`: (the argument's name, the body key it is sent under).
    Keys(Vec<(String, String)>),
    /// A body the menu puts no rule on: one argument holds all of it.
    Free(String),
}

/// A request a tool call makes.
#[derive(Debug, PartialEq, Eq)]
pub struct Built {
    pub method: String,
    /// `/call/<cap><path>[?<query>]`
    pub target: String,
    pub body: Option<Vec<u8>>,
}

/// The tools the grants make, by capability name. The same grants give the same tools in the same
/// order with the same names.
pub fn derive(grants: &Value) -> Vec<Tool> {
    let Some(caps) = grants.get("capabilities").and_then(Value::as_object) else { return Vec::new() };
    // The capabilities in the order of their names, whatever order the answer listed them in.
    let sorted: BTreeMap<&String, &Value> = caps.iter().collect();
    let mut made: Vec<(String, String, Value, Shape)> = Vec::new(); // (capability, base name, definition, shape)
    for (cap, c) in sorted {
        if cap.starts_with(MODEL_PREFIX) {
            continue;
        }
        let desc = c.get("description").and_then(Value::as_str).unwrap_or("");
        let (def, shape) = match c.get("kind").and_then(Value::as_str) {
            Some("http_route") => match route_tool(c, desc) {
                Some(t) => t,
                None => continue,
            },
            Some("backend" | "http_api") => prefix_tool(c, desc),
            // `git_fetch` and `git_push` carry a pack protocol: git speaks it through `git-remote-cap`.
            // A kind this does not know is not a tool.
            _ => continue,
        };
        made.push((cap.clone(), base_name(cap), def, shape));
    }
    let names = unique_names(&made.iter().map(|(cap, base, _, _)| (cap.as_str(), base.as_str())).collect::<Vec<_>>());
    made.into_iter()
        .zip(names)
        .map(|((cap, _, mut def, shape), name)| {
            def["name"] = json!(name);
            Tool { name, cap, def, shape }
        })
        .collect()
}

/// A capability's name as a tool name: every character outside `[A-Za-z0-9_-]` is `_`, at most 64.
fn base_name(cap: &str) -> String {
    cap.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' }).take(NAME_MAX).collect()
}

/// The names the tools go by. A base name only one capability makes is the name. Capabilities
/// that make the same one (`a.b` and `a_b`) take, in the order of their capability names, the suffixes
/// `_1`, `_2`, ... (the first one not already some tool's name), the base shortened where the
/// suffix would not fit in 64. `made` is in the order of capability names.
fn unique_names(made: &[(&str, &str)]) -> Vec<String> {
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    for (_, base) in made {
        *count.entry(base).or_default() += 1;
    }
    // Every name a tool keeps as it is is taken first, so a suffixed one never lands on it.
    let mut taken: BTreeSet<String> = made.iter().filter(|(_, b)| count[b] == 1).map(|(_, b)| b.to_string()).collect();
    let mut next: BTreeMap<&str, usize> = BTreeMap::new();
    made.iter()
        .map(|(_, base)| {
            if count[base] == 1 {
                return base.to_string();
            }
            loop {
                let n = next.entry(base).or_insert(0);
                *n += 1;
                let suffix = format!("_{n}");
                let keep: String = base.chars().take(NAME_MAX - suffix.len()).collect();
                let name = format!("{keep}{suffix}");
                if taken.insert(name.clone()) {
                    return name;
                }
            }
        })
        .collect()
}

/// The `{name}`s of a path template, in order, once each.
fn template_placeholders(path: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else { break };
        let name = &after[..close];
        if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && !out.iter().any(|n| n == name) {
            out.push(name.to_string());
        }
        rest = &after[close + 1..];
    }
    out
}

/// A name for an argument that is not already one: `key`, else `prefix` before it until it is free.
fn free_name(used: &BTreeSet<String>, key: &str, prefix: &str) -> String {
    let mut name = key.to_string();
    while used.contains(&name) {
        name = format!("{prefix}{name}");
    }
    name
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

fn route_tool(c: &Value, menu_desc: &str) -> Option<(Value, Shape)> {
    let path = c.get("path").and_then(Value::as_str)?.to_string();
    let methods = strings(c.get("methods"));
    let method = methods.first()?.clone();
    let scope = c.get("scope").and_then(Value::as_object).cloned().unwrap_or_default();

    let mut props = Map::new();
    let mut required: Vec<String> = Vec::new();
    let mut used: BTreeSet<String> = BTreeSet::new();

    let placeholders = template_placeholders(&path);
    for p in &placeholders {
        let mut d = json!({"type": "string", "description": format!("the {{{p}}} segment of the path {path}")});
        // A placeholder the grant lists values for takes those and no others.
        let allowed = strings(scope.get(p));
        if !allowed.is_empty() {
            d["enum"] = json!(allowed);
        }
        props.insert(p.clone(), d);
        required.push(p.clone());
        used.insert(p.clone());
    }

    let mut query = Vec::new();
    for key in strings(c.get("query")) {
        let name = free_name(&used, &key, "query_");
        props.insert(name.clone(), json!({"type": "string", "description": format!("the query parameter {key}")}));
        used.insert(name.clone());
        query.push((name, key));
    }

    let mut renamed: Vec<(String, String)> = Vec::new();
    let body = if let Some(keys) = c.get("body_keys").and_then(Value::as_array) {
        let values = c.get("body_values").and_then(Value::as_object);
        let no_mentions = strings(c.get("no_mentions"));
        let mut list = Vec::new();
        for key in keys.iter().filter_map(Value::as_str) {
            let name = free_name(&used, key, "body_");
            let mut d = Map::new();
            if let Some(allowed) = values.and_then(|v| v.get(key)).map(|v| strings(Some(v))).filter(|a| !a.is_empty()) {
                d.insert("type".into(), json!("string"));
                d.insert("enum".into(), json!(allowed));
            }
            let mut text = format!("'{key}' in the request's JSON body");
            if no_mentions.iter().any(|k| k == key) {
                text.push_str("; it may hold no @ and no character reference (&#)");
            }
            d.insert("description".into(), json!(text));
            props.insert(name.clone(), Value::Object(d));
            used.insert(name.clone());
            if name != key {
                renamed.push((name.clone(), key.to_string()));
            }
            list.push((name, key.to_string()));
        }
        for key in strings(c.get("body_require")) {
            if let Some((name, _)) = list.iter().find(|(_, k)| *k == key) {
                if !required.contains(name) {
                    required.push(name.clone());
                }
            }
        }
        Body::Keys(list)
    } else if !matches!(method.as_str(), "GET" | "HEAD") {
        // The menu puts no rule on this route's body: any JSON, held as one argument.
        let name = free_name(&used, "body", "body_");
        props.insert(name.clone(), json!({"description": "the request's JSON body: give the object or array itself, not a string holding it (a string is sent as a JSON string, not parsed)"}));
        used.insert(name.clone());
        Body::Free(name)
    } else {
        Body::None
    };

    let mut lines = Vec::new();
    if !menu_desc.is_empty() {
        lines.push(menu_desc.to_string());
    }
    lines.push(format!("Calls: {method} {path}"));
    let repos = strings(scope.get("repos"));
    if !repos.is_empty() {
        lines.push(format!("Allowed repositories: {} (as owner/repo).", repos.join(", ")));
    }
    let prefix = c.get("github_pull_head_prefix").and_then(Value::as_str).or_else(|| scope.get("branch_prefix").and_then(Value::as_str));
    if let Some(prefix) = prefix {
        if c.get("github_pull_head_key").is_some() {
            lines.push(format!("The head branch must start with {prefix}"));
        } else if c.get("github_pull_placeholder").is_some() {
            lines.push(format!("Only pull requests whose head branch starts with {prefix} can be used."));
        } else {
            lines.push(format!("Branch prefix: {prefix}"));
        }
    }
    for (name, key) in &renamed {
        lines.push(format!("The body key {key} is the argument {name} here; it is sent as {key}."));
    }

    let def = json!({
        "name": "",
        "description": lines.join("\n"),
        "inputSchema": {"type": "object", "properties": props, "required": required, "additionalProperties": false},
    });
    Some((def, Shape::Route(Route { method, path, placeholders, query, body })))
}

fn prefix_tool(c: &Value, menu_desc: &str) -> (Value, Shape) {
    let methods = strings(c.get("methods"));
    let prefixes = strings(c.get("paths"));
    let shown_prefixes = if prefixes.is_empty() { vec!["/".to_string()] } else { prefixes };
    let query_note = match c.get("query") {
        Some(Value::Bool(true)) => "any query".to_string(),
        Some(Value::Array(keys)) if !keys.is_empty() => format!("only these keys: {}", keys.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")),
        _ => "none allowed".to_string(),
    };
    let mut lines = Vec::new();
    if !menu_desc.is_empty() {
        lines.push(menu_desc.to_string());
    }
    lines.push(format!("Methods: {}.", methods.join(", ")));
    lines.push(format!("Paths under: {}.", shown_prefixes.join(", ")));
    lines.push(format!("Query: {query_note}."));
    let def = json!({
        "name": "",
        "description": lines.join("\n"),
        "inputSchema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "enum": methods, "description": "the HTTP method"},
                "path": {"type": "string", "description": format!("a path under one of: {}", shown_prefixes.join(", "))},
                "query": {"type": "object", "additionalProperties": {"type": "string"}, "description": format!("query parameters, name to string value ({query_note})")},
                "body": {"description": "the request's JSON body, if the method takes one: give the object or array itself, not a string holding it (a string is sent as a JSON string, not parsed)"},
            },
            "required": ["method", "path"],
            "additionalProperties": false,
        },
    });
    (def, Shape::Prefix)
}

fn type_of(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

/// Holds `args` to an `inputSchema` as this module writes them: every `required` key there, no key the
/// `properties` do not have, and for each property its `type` (`string` or `object`; none: anything)
/// and its `enum`. `Err` is a sentence naming the key.
fn validate(schema: &Value, args: &Map<String, Value>) -> Result<(), String> {
    let props = schema["properties"].as_object().cloned().unwrap_or_default();
    if let Some(k) = args.keys().find(|k| !props.contains_key(*k)) {
        let known: Vec<&str> = props.keys().map(String::as_str).collect();
        return Err(format!("unknown argument \"{k}\": this tool takes {}", if known.is_empty() { "none".to_string() } else { known.join(", ") }));
    }
    for k in schema["required"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        if !args.contains_key(k) {
            return Err(format!("the argument \"{k}\" is required and missing"));
        }
    }
    for (k, v) in args {
        let p = &props[k];
        match p["type"].as_str() {
            Some("string") if !v.is_string() => return Err(format!("the argument \"{k}\" must be a string, not {}", type_of(v))),
            Some("object") if !v.is_object() => return Err(format!("the argument \"{k}\" must be an object, not {}", type_of(v))),
            _ => {}
        }
        // An object whose values the schema types: each is held to it (strings are all this module writes).
        if let (Some(obj), Some("string")) = (v.as_object(), p["additionalProperties"]["type"].as_str()) {
            if let Some((name, bad)) = obj.iter().find(|(_, x)| !x.is_string()) {
                return Err(format!("the argument \"{k}\" holds \"{name}\", which must be a string, not {}", type_of(bad)));
            }
        }
        if let Some(allowed) = p["enum"].as_array() {
            if !allowed.contains(v) {
                let list: Vec<String> = allowed.iter().map(|a| a.as_str().map_or(a.to_string(), str::to_string)).collect();
                return Err(format!("the argument \"{k}\" must be one of {}, not {v}", list.join(", ")));
            }
        }
    }
    Ok(())
}

impl Tool {
    /// The one request `args` make, or a sentence naming what does not fit the tool's schema. No
    /// request is sent for the second.
    pub fn build(&self, args: &Value) -> Result<Built, String> {
        let empty = Map::new();
        let args = match args {
            Value::Object(m) => m,
            Value::Null => &empty,
            other => return Err(format!("the arguments must be an object, not {}", type_of(other))),
        };
        // The schema `tools/list` showed is the schema the arguments are held to: one source.
        validate(&self.def["inputSchema"], args)?;
        match &self.shape {
            Shape::Route(r) => self.build_route(r, args),
            Shape::Prefix => self.build_prefix(args),
        }
    }

    fn build_route(&self, r: &Route, args: &Map<String, Value>) -> Result<Built, String> {
        let text = |name: &str| -> Result<Option<&str>, String> {
            match args.get(name) {
                None => Ok(None),
                Some(Value::String(s)) => Ok(Some(s)),
                Some(other) => Err(format!("the argument \"{name}\" must be a string, not {}", type_of(other))),
            }
        };
        // The template with each placeholder's value as one path segment.
        let mut path = String::new();
        let mut rest = r.path.as_str();
        while let Some(open) = rest.find('{') {
            let after = &rest[open + 1..];
            let name = after.find('}').map(|close| &after[..close]).filter(|n| r.placeholders.iter().any(|p| p == n));
            let Some(name) = name else {
                path.push_str(&rest[..=open]);
                rest = after;
                continue;
            };
            path.push_str(&rest[..open]);
            path.push_str(&encode_component(text(name)?.unwrap_or_default()));
            rest = &after[name.len() + 1..];
        }
        path.push_str(rest);
        let mut query = Vec::new();
        for (name, key) in &r.query {
            if let Some(v) = text(name)? {
                query.push(format!("{}={}", encode_component(key), encode_component(v)));
            }
        }
        let body = match &r.body {
            Body::None => None,
            Body::Keys(keys) => {
                let mut obj = Map::new();
                for (name, key) in keys {
                    if let Some(v) = args.get(name) {
                        obj.insert(key.clone(), v.clone());
                    }
                }
                (!obj.is_empty()).then_some(Value::Object(obj))
            }
            Body::Free(name) => args.get(name).cloned(),
        };
        Ok(self.request(&r.method, &path, &query, body))
    }

    fn build_prefix(&self, args: &Map<String, Value>) -> Result<Built, String> {
        let method = match args.get("method") {
            Some(Value::String(m)) => m,
            Some(other) => return Err(format!("the argument \"method\" must be a string, not {}", type_of(other))),
            None => return Err("the argument \"method\" is required and missing".into()),
        };
        // Held to the one shape of a method, so that it cannot reach past the request line.
        if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err("the argument \"method\" must be an HTTP method: letters only".into());
        }
        let path = match args.get("path") {
            Some(Value::String(p)) => p,
            Some(other) => return Err(format!("the argument \"path\" must be a string, not {}", type_of(other))),
            None => return Err("the argument \"path\" is required and missing".into()),
        };
        // One path, as it is written: the query has its own argument, and a byte that cannot sit in a
        // request line as it is would make the request say something else.
        if !path.starts_with('/') || !path.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b'?' && b != b'#') {
            return Err("the argument \"path\" must start with / and hold no space, no control character, no ? and no # (the query is the argument \"query\")".into());
        }
        let mut query = Vec::new();
        match args.get("query") {
            None => {}
            Some(Value::Object(q)) => {
                for (k, v) in q {
                    // `validate` has held every value to a string, as the schema says.
                    let v = v.as_str().unwrap_or_default();
                    query.push(format!("{}={}", encode_component(k), encode_component(v)));
                }
            }
            Some(other) => return Err(format!("the argument \"query\" must be an object, not {}", type_of(other))),
        }
        Ok(self.request(method, path, &query, args.get("body").cloned()))
    }

    fn request(&self, method: &str, path: &str, query: &[String], body: Option<Value>) -> Built {
        let mut target = format!("/call/{}{}", self.cap, path);
        if !query.is_empty() {
            target.push('?');
            target.push_str(&query.join("&"));
        }
        Built { method: method.to_string(), target, body: body.map(|b| b.to_string().into_bytes()) }
    }
}
