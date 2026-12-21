use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use toml::{Table, Value};

const DOMAINS: &[(&str, &str)] = &[
    ("identity", "ID"),
    ("isolation", "ISO"),
    ("vm", "VM"),
    ("network", "NET"),
    ("credentials", "CRED"),
    ("capability", "CAP"),
    ("quota", "QUOTA"),
    ("state", "STATE"),
    ("logging", "LOG"),
    ("boundary", "BOUND"),
];
const ATTACKERS: &[&str] = &[
    "guest_root",
    "broker_client",
    "trusted_client",
    "hostile_tool",
    "compromised_broker",
    "local_host_user",
];
const STATUSES: &[&str] = &["enforced", "gap_open", "known_gap", "manual_proof"];
const KEYS: &[&str] = &[
    "id",
    "domain",
    "claim",
    "attacker",
    "docs",
    "enforcers",
    "oracle",
    "status",
    "tests",
    "exceptions",
    "open_findings",
];

fn string<'a>(
    table: &'a Table,
    key: &str,
    where_: &str,
    errors: &mut Vec<String>,
) -> Option<&'a str> {
    match table.get(key).and_then(Value::as_str) {
        Some(s) if !s.trim().is_empty() && s == s.trim() => Some(s),
        _ => {
            errors.push(format!(
                "{where_}: {key} must be a non-empty trimmed string"
            ));
            None
        }
    }
}

fn strings<'a>(
    table: &'a Table,
    key: &str,
    required: bool,
    where_: &str,
    errors: &mut Vec<String>,
) -> Vec<&'a str> {
    let Some(value) = table.get(key) else {
        if required {
            errors.push(format!("{where_}: missing {key}"));
        }
        return Vec::new();
    };
    let Some(array) = value.as_array() else {
        errors.push(format!("{where_}: {key} must be an array"));
        return Vec::new();
    };
    let mut result = Vec::new();
    for item in array {
        match item.as_str() {
            Some(s) if !s.trim().is_empty() && s == s.trim() => result.push(s),
            _ => errors.push(format!(
                "{where_}: {key} contains a non-string, empty or untrimmed value"
            )),
        }
    }
    if required && array.is_empty() {
        errors.push(format!("{where_}: {key} must not be empty"));
    }
    result
}

fn repo_file(root: &Path, name: &str) -> bool {
    let path = Path::new(name);
    !name.is_empty()
        && path.components().all(|c| matches!(c, Component::Normal(_)))
        && root.join(path).is_file()
}

fn strip_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_string = false;
    let mut escape = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else if b == b'"' {
            in_string = true;
        } else if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn scan_code_brackets(code: &str) -> Vec<(usize, u8)> {
    let mut out = Vec::new();
    let mut in_string = false;
    let mut escape = false;
    for (i, &b) in code.as_bytes().iter().enumerate() {
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'[' | b']' => out.push((i, b)),
                _ => {}
            }
        }
    }
    out
}

fn is_test_attr(attr: &str) -> bool {
    let rest = attr
        .strip_prefix("#[test")
        .or_else(|| attr.strip_prefix("#[tokio::test"));
    rest.is_some_and(|r| r.is_empty() || r.starts_with([']', '(']) || r.starts_with(char::is_whitespace))
}

fn process_attr_line(code: &str, depth: &mut usize) -> Option<bool> {
    let brackets = scan_code_brackets(code);
    let mut need_close_at = if *depth == 0 {
        Some(code.len().checked_sub(1)?)
    } else {
        None
    };
    let mut line_found = false;
    for &(idx, ch) in brackets.iter().rev() {
        if let Some(expected) = need_close_at {
            if ch != b']' || idx != expected {
                return None;
            }
            need_close_at = None;
        }
        if ch == b']' {
            *depth += 1;
        } else {
            *depth = depth.checked_sub(1)?;
            if *depth == 0 {
                if idx == 0 || code.as_bytes()[idx - 1] != b'#' {
                    return None;
                }
                line_found |= is_test_attr(&code[idx - 1..]);
                let prefix = code[..idx - 1].trim_end();
                need_close_at = prefix.len().checked_sub(1);
            }
        }
    }
    if need_close_at.is_some() {
        return None;
    }
    Some(line_found)
}

// Only attributes attached to this function count. In particular, an attribute
// on the preceding function must not turn a nearby helper into a test.
fn has_test_attribute(lines: &[&str], function_line: usize) -> bool {
    let mut in_block_comment = false;
    let mut attr_depth = 0usize;
    let mut found = false;
    for line in lines[..function_line].iter().rev() {
        let line = line.trim();
        if in_block_comment {
            if let Some(start) = line.find("/*") {
                if !line[..start].trim().is_empty() {
                    break;
                }
                in_block_comment = false;
            }
        } else if line.is_empty() || line.starts_with("//") {
            continue;
        } else if line.ends_with("*/") {
            if let Some(start) = line.find("/*") {
                if !line[..start].trim().is_empty() {
                    break;
                }
            } else {
                in_block_comment = true;
            }
        } else {
            let code = strip_line_comment(line).trim();
            if code.is_empty() {
                continue;
            }
            let mut next_depth = attr_depth;
            let Some(line_found) = process_attr_line(code, &mut next_depth) else {
                break;
            };
            attr_depth = next_depth;
            found |= line_found;
        }
    }
    found && !in_block_comment && attr_depth == 0
}

fn is_script_target(target: &str) -> bool {
    target.starts_with("scripts/")
}

fn test_target(root: &Path, target: &str) -> bool {
    if is_script_target(target) {
        return repo_file(root, target);
    }
    let Some((file, name)) = target.split_once("::") else {
        return false;
    };
    if !file.ends_with(".rs")
        || name.is_empty()
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || !repo_file(root, file)
    {
        return false;
    }
    let Ok(source) = std::fs::read_to_string(root.join(file)) else {
        return false;
    };
    let lines: Vec<_> = source.lines().collect();
    lines.iter().enumerate().any(|(i, line)| {
        let s = line.trim_start();
        let signature = format!("fn {name}(");
        (s.starts_with(&signature) || s.starts_with(&format!("async {signature}")))
            && has_test_attribute(&lines, i)
    })
}

fn check_duplicates(values: &[&str], key: &str, label: &str, errors: &mut Vec<String>) {
    let mut seen = HashSet::new();
    for value in values {
        if !seen.insert(value) {
            errors.push(format!("{label}: duplicate {key} entry {value}"));
        }
    }
}

fn has_required_evidence(status: &str, tests: &[&str]) -> bool {
    match status {
        "enforced" => tests.iter().any(|target| !is_script_target(target)),
        "manual_proof" => !tests.is_empty(),
        _ => true,
    }
}

#[test]
fn test_attributes_must_belong_to_the_function() {
    let source = [
        "#[tokio::test(flavor = \"multi_thread\", worker_threads = 4)]",
        "/// A documented test.",
        "// Another comment.",
        "",
        "async fn actual() {}",
        "}",
        "fn helper() {}",
    ];
    assert!(has_test_attribute(&source, 4));
    assert!(!has_test_attribute(&source, 6));
    assert!(!has_test_attribute(&["// #[test]", "fn helper() {}"], 1));
    assert!(!has_test_attribute(
        &["#[test]", "call(); /* comment */", "fn helper() {}"],
        2
    ));
    assert!(!has_test_attribute(
        &["#[test] fn other() {}", "fn helper() {}"],
        1
    ));
    assert!(has_test_attribute(
        &["#[test]", "/* docs */", "fn test() {}"],
        2
    ));
}

#[test]
fn duplicate_entries_are_reported() {
    let mut errors = Vec::new();
    check_duplicates(&["one", "two", "one"], "docs", "contract #1", &mut errors);
    assert_eq!(errors, ["contract #1: duplicate docs entry one"]);
}

#[test]
fn wrapped_test_attributes_are_recognized() {
    let source = [
        "#[tokio::test(",
        "    flavor = \"multi_thread\",",
        "    worker_threads = 4,",
        ")]",
        "async fn actual() {}",
    ];
    assert!(has_test_attribute(&source, 4));

    let with_following_attr_and_comments = [
        "#[tokio::test(",
        "    flavor = \"multi_thread\", // [bracket in comment]",
        "    worker_threads = 4,",
        ")] // trailing comment",
        "#[allow(",
        "    clippy::too_many_lines,",
        ")]",
        "async fn actual() {}",
    ];
    assert!(has_test_attribute(&with_following_attr_and_comments, 7));

    let preceding_wrapped_fn = [
        "#[tokio::test(",
        "    flavor = \"multi_thread\",",
        ")]",
        "async fn other() {}",
        "fn helper() {}",
    ];
    assert!(!has_test_attribute(&preceding_wrapped_fn, 4));

    let inline_after_wrapped_attr = [
        "#[tokio::test(",
        "    flavor = \"multi_thread\",",
        ")] async fn other() {}",
        "fn helper() {}",
    ];
    assert!(!has_test_attribute(&inline_after_wrapped_attr, 3));

    let commented_wrapped_attr = [
        "// #[tokio::test(",
        "//     flavor = \"multi_thread\",",
        "// )]",
        "fn helper() {}",
    ];
    assert!(!has_test_attribute(&commented_wrapped_attr, 3));

    let non_attr_brackets = [
        "#[test]",
        "const X: usize = arr[0]",
        "fn helper() {}",
    ];
    assert!(!has_test_attribute(&non_attr_brackets, 2));
}

#[test]
fn scripts_are_proof_evidence_only() {
    assert!(!has_required_evidence("enforced", &[]));
    assert!(!has_required_evidence("enforced", &["scripts/kvm_proof.sh"]));
    assert!(has_required_evidence("manual_proof", &["scripts/kvm_proof.sh"]));
    assert!(has_required_evidence(
        "enforced",
        &["scripts/kvm_proof.sh", "crates/runner/src/jail.rs::build_links_and_modes"]
    ));
    assert!(!has_required_evidence("manual_proof", &[]));
}

#[test]
fn audit_scope_and_severity_match_the_threat_model() {
    let audit = include_str!("../../../docs/audit-2026-12-20-adversarial.md");
    assert!(audit.contains("run against commit `433f5c731861c977f3b1f07961aecaeef2179101`"));
    // The fixes on hs235-audit-fixes have moved or removed many of the lines the findings
    // cite, so the scope no longer says they match this branch's tree as it stands.
    assert!(audit.contains("line references were verified against the branch tree as the registry was written"));
    assert!(audit.contains("## Fixed on branch hs235-audit-fixes"));
    for (contract, location, severity, expect_reason) in [
        ("SEC-BOUND-02", "tarput.rs:84", "Low", true),
        ("SEC-BOUND-02", "files.rs:326", "Low", true),
        ("SEC-BOUND-02", "tarput.rs:55", "Low", true),
        ("SEC-BOUND-02", "files.rs:418", "Low", true),
        ("SEC-VM-07", "api.rs:2345", "Medium", true),
        ("SEC-BOUND-03", "outbound.rs:546", "Low", true),
        ("SEC-BOUND-03", "cap-front/src/lib.rs:748", "Low", true),
        ("SEC-BOUND-03", "api.rs:2227", "Medium", false),
        ("SEC-BOUND-05", "forward.rs:152", "Low", true),
    ] {
        let row = audit
            .lines()
            .find(|line| line.contains(contract) && line.contains(location))
            .unwrap_or_else(|| panic!("missing {contract} row at {location}"));
        assert!(row.starts_with(&format!("| {severity} |")), "{row}");
        if expect_reason {
            assert!(row.contains("Reason:"), "missing severity reason: {row}");
        }
    }
    let registry: Value = include_str!("../../../contract/security.toml")
        .parse()
        .unwrap();
    // The SEC-BOUND-05 finding is fixed on this branch: the redundant post-bind path chmod is
    // gone (the socket is verified against the bind's own dev/ino instead), so the registry
    // row no longer carries the finding and the doc's fixed column names the test.
    let forward = registry["contract"]
        .as_array()
        .unwrap()
        .iter()
        .find(|contract| contract["id"].as_str() == Some("SEC-BOUND-05"))
        .unwrap();
    assert_eq!(forward["status"].as_str(), Some("enforced"));
    assert!(forward
        .as_table()
        .unwrap()
        .get("open_findings")
        .is_none());
    assert!(forward["tests"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t.as_str() == Some("crates/cli/src/forward.rs::socket_verification_never_chmods_symlink_target")));
    let fixed = audit
        .lines()
        .find(|line| line.contains("SEC-BOUND-05") && line.contains("socket_verification_never_chmods_symlink_target"))
        .unwrap_or_else(|| panic!("the fixed section must name SEC-BOUND-05's test"));
    assert!(fixed.contains("umask") && fixed.contains("0600"));
}

#[test]
fn security_registry_is_valid() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = std::fs::read_to_string(root.join("contract/security.toml"))
        .expect("read security registry");
    let value: Value = source.parse().expect("parse security registry TOML");
    let top = value.as_table().expect("registry must be a table");
    let mut errors = Vec::new();
    for key in top.keys() {
        if !["version", "contract"].contains(&key.as_str()) {
            errors.push(format!("unknown top-level key {key}"));
        }
    }
    if top.get("version").and_then(Value::as_integer) != Some(1) {
        errors.push("version must be 1".into());
    }
    let contracts = top.get("contract").and_then(Value::as_array);
    if contracts.is_none_or(Vec::is_empty) {
        errors.push("contract must be a non-empty array".into());
    }
    let mut ids = HashSet::new();
    let mut oracles = HashSet::new();
    for (index, value) in contracts.into_iter().flatten().enumerate() {
        let label = format!("contract #{}", index + 1);
        let Some(table) = value.as_table() else {
            errors.push(format!("{label}: must be a table"));
            continue;
        };
        for key in table.keys() {
            if !KEYS.contains(&key.as_str()) {
                errors.push(format!("{label}: unknown key {key}"));
            }
        }
        let id = string(table, "id", &label, &mut errors);
        let domain = string(table, "domain", &label, &mut errors);
        let tag = domain.and_then(|d| {
            DOMAINS
                .iter()
                .find(|(name, _)| *name == d)
                .map(|(_, tag)| *tag)
        });
        if tag.is_none() {
            errors.push(format!("{label}: invalid domain"));
        }
        if let Some(id) = id {
            if !ids.insert(id) {
                errors.push(format!("{label}: duplicate id {id}"));
            }
            let valid = tag
                .and_then(|t| id.strip_prefix(&format!("SEC-{t}-")))
                .is_some_and(|n| n.len() == 2 && n.bytes().all(|b| b.is_ascii_digit()));
            if !valid {
                errors.push(format!("{label}: id {id} does not match domain"));
            }
        }
        string(table, "claim", &label, &mut errors);
        if let Some(oracle) = string(table, "oracle", &label, &mut errors) {
            if !oracles.insert(oracle) {
                errors.push(format!("{label}: duplicate oracle {oracle}"));
            }
        }
        let attackers = strings(table, "attacker", true, &label, &mut errors);
        let mut seen = HashSet::new();
        for a in attackers {
            if !ATTACKERS.contains(&a) || !seen.insert(a) {
                errors.push(format!("{label}: invalid or duplicate attacker {a}"));
            }
        }
        let docs = strings(table, "docs", true, &label, &mut errors);
        check_duplicates(&docs, "docs", &label, &mut errors);
        for doc in docs {
            if !repo_file(&root, doc.split('#').next().unwrap_or("")) {
                errors.push(format!("{label}: missing doc {doc}"));
            }
        }
        let enforcers = strings(table, "enforcers", true, &label, &mut errors);
        check_duplicates(&enforcers, "enforcers", &label, &mut errors);
        for file in enforcers {
            if !repo_file(&root, file) {
                errors.push(format!("{label}: missing enforcer {file}"));
            }
        }
        let tests = strings(table, "tests", false, &label, &mut errors);
        check_duplicates(&tests, "tests", &label, &mut errors);
        if !table.contains_key("tests") {
            errors.push(format!("{label}: missing tests"));
        }
        for test in &tests {
            if !test_target(&root, test) {
                errors.push(format!("{label}: invalid test target {test}"));
            }
        }
        strings(table, "exceptions", false, &label, &mut errors);
        let findings = strings(table, "open_findings", false, &label, &mut errors);
        match string(table, "status", &label, &mut errors) {
            Some(status) if STATUSES.contains(&status) => {
                if matches!(status, "enforced" | "manual_proof")
                    && !has_required_evidence(status, &tests)
                {
                    let msg = if status == "enforced" {
                        format!("{label}: enforced requires at least one non-script test")
                    } else {
                        format!("{label}: {status} requires tests")
                    };
                    errors.push(msg);
                }
                if status == "gap_open" && findings.is_empty() {
                    errors.push(format!("{label}: gap_open requires findings"));
                }
                if status != "gap_open" && !findings.is_empty() {
                    errors.push(format!("{label}: findings require gap_open"));
                }
            }
            Some(status) => errors.push(format!("{label}: invalid status {status}")),
            None => (),
        }
    }
    if !errors.is_empty() {
        for error in &errors {
            eprintln!("{error}");
        }
        panic!("{} security registry errors", errors.len());
    }
}
