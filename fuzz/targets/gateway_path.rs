//! A call's path, its query and a route's template (crates/cap-gateway, path.rs, route.rs,
//! scope.rs), against the URL standard's reader (the `url` crate).
//!
//! - A path taken is one no reader changes: nothing decoded, no segment walked out of.
//! - A query taken has the listed keys and no other, however it is decoded.
//! - A path a template matches is the template with its values put in.
#![no_main]

use hostside_gateway::path::{canonical, parse_call, plain_name, prefix_allows, query_allowed, query_refused, QueryFault};
use hostside_gateway::route::Template;
use hostside_gateway::scope::{repo_name, valid_segment, RepoPat, RepoSet};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let mut parts = text.split('\n');
    let (path, query, template) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));

    if canonical(path) {
        let url = url::Url::parse(&format!("http://h.example{path}")).expect("a URL");
        assert_eq!(url.path(), path, "another reader changes it");
        assert!(url.query().is_none() && url.fragment().is_none());
        for segment in path[1..].split('/') {
            let bare = segment.split(';').next().unwrap();
            assert!(!segment.is_empty() && bare != "." && bare != "..");
        }
    }
    match parse_call(path) {
        Ok(call) => {
            assert!(canonical(path));
            assert_eq!(format!("/call/{}{}", call.cap, call.rest), path);
            assert!(!call.cap.is_empty() && !call.cap.contains('/') && (call.rest.is_empty() || canonical(call.rest)));
            let menu = ["/read".to_string(), "/a/b".to_string()];
            let mut kept = call.rest.split('/').skip(1);
            let first = kept.next();
            let due = first == Some("read") || (first == Some("a") && kept.next() == Some("b"));
            assert_eq!(prefix_allows(&menu, call.rest), due, "{}", call.rest);
        }
        Err(_) => assert!(!canonical(path) || !path.starts_with("/call/")),
    }

    let keys = ["state".to_string(), "per_page".to_string()];
    if query_allowed(Some(query), false, &keys) {
        for (key, _) in url::form_urlencoded::parse(query.as_bytes()) {
            assert!(keys.iter().any(|k| *k == key), "a key not listed: {key:?} in {query:?}");
        }
        assert!(!query.contains(';'));
    } else if let Some(QueryFault::Key(key)) = query_refused(Some(query), false, &keys) {
        assert!(!keys.iter().any(|k| k == key) && query.contains(key));
        assert!(!plain_name(key) || key.bytes().all(|b| b.is_ascii_graphic()));
    }

    if let Ok(template) = Template::parse(template) {
        let written = parts.next().unwrap_or(path);
        if canonical(written) {
            if let Some(bound) = template.matches(written) {
                assert!(bound.iter().all(|(_, v)| valid_segment(v)));
                assert_eq!(bound.iter().map(|(k, _)| k.to_string()).collect::<Vec<_>>(), template.placeholders());
                let mut filled = text.split('\n').nth(2).unwrap().to_string();
                for (k, v) in &bound {
                    filled = filled.replacen(&format!("/{{{k}}}"), &format!("/{v}"), 1);
                }
                assert_eq!(filled, written, "not the template's path");
            }
        }
    }

    if let Some(name) = repo_name(path) {
        assert!(valid_segment(&name) && name == name.to_ascii_lowercase());
        let set = RepoSet::parse(&["own/kept"]).unwrap();
        assert_eq!(set.allows("own", &name), name == "kept");
    }
    if let Some(pat) = RepoPat::parse(path) {
        let own = RepoSet(vec![pat.clone()]);
        assert!(own.within(&RepoSet(vec![RepoPat { owner: pat.owner.clone(), repo: None }])));
        if let Some(repo) = &pat.repo {
            assert!(own.allows(&pat.owner, repo));
            assert!(!RepoSet(vec![RepoPat { owner: pat.owner.clone(), repo: None }]).within(&own));
        }
    }
});
