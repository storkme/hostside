//! An `http_route` capability's path template (proposal 0005, `R-18a`).
//!
//! A template is `/seg` once or more, each segment a literal or a
//! placeholder `{name}`. A call's path matches it segment for segment and
//! in no other way: a literal by equality, a placeholder by one segment of
//! `[A-Za-z0-9._-]` (`H-17`). So one capability is one operation of an
//! upstream API, and what varies is named.

use crate::scope::valid_segment;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Literal(String),
    Placeholder(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template(Vec<Part>);

fn placeholder_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=32).contains(&b.len()) && (b[0].is_ascii_lowercase() || b[0] == b'_') && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

impl Template {
    pub fn parse(text: &str) -> Result<Template, String> {
        let rest = text.strip_prefix('/').ok_or("a template starts with /")?;
        if text.len() > 512 {
            return Err("a template is at most 512 bytes".into());
        }
        let mut parts = Vec::new();
        for seg in rest.split('/') {
            if let Some(name) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                if !placeholder_name(name) {
                    return Err(format!("{{{name}}}: a placeholder's name is ^[a-z_][a-z0-9_]{{0,31}}$"));
                }
                if name == "repos" {
                    return Err("{repos}: that name is the scope's own key".into());
                }
                if parts.iter().any(|p| matches!(p, Part::Placeholder(n) if n == name)) {
                    return Err(format!("{{{name}}}: named twice"));
                }
                parts.push(Part::Placeholder(name.to_string()));
            } else if valid_segment(seg) {
                parts.push(Part::Literal(seg.to_string()));
            } else {
                return Err(format!("{seg:?}: a segment is [A-Za-z0-9._-]{{1,128}} or a {{placeholder}}"));
            }
        }
        Ok(Template(parts))
    }

    pub fn placeholders(&self) -> Vec<String> {
        self.0.iter().filter_map(|p| if let Part::Placeholder(n) = p { Some(n.clone()) } else { None }).collect()
    }

    /// Whether the template begins `/repos/{owner}/{repo}/pulls/{number}` or
    /// `/repos/{owner}/{repo}/issues/{number}`, by these placeholders' names:
    /// the two places in GitHub's API where a number is a pull request's
    /// (an issue's number is its pull request's, where it is one). Anywhere
    /// else a number is something else's: a comment's id, a milestone's.
    pub fn names_pull(&self, owner: &str, repo: &str, number: &str) -> bool {
        let is = |part: Option<&Part>, name: &str| matches!(part, Some(Part::Placeholder(n)) if n == name);
        matches!(self.0.first(), Some(Part::Literal(l)) if l == "repos")
            && is(self.0.get(1), owner)
            && is(self.0.get(2), repo)
            && matches!(self.0.get(3), Some(Part::Literal(l)) if l == "pulls" || l == "issues")
            && is(self.0.get(4), number)
    }

    /// `rest` is a call's path after `/call/<cap>`, already in the plain
    /// form (`crate::path`). The placeholders' values, in the template's
    /// order, or `None` if the path is not this template's.
    pub fn matches<'a>(&'a self, rest: &'a str) -> Option<Vec<(&'a str, &'a str)>> {
        let rest = rest.strip_prefix('/')?;
        let mut segs = rest.split('/');
        let mut bound = Vec::new();
        for part in &self.0 {
            let seg = segs.next()?;
            match part {
                Part::Literal(l) if l == seg => {}
                Part::Literal(_) => return None,
                Part::Placeholder(name) if valid_segment(seg) => bound.push((name.as_str(), seg)),
                Part::Placeholder(_) => return None,
            }
        }
        segs.next().is_none().then_some(bound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_template_matches_segment_for_segment() {
        let t = Template::parse("/repos/{owner}/{repo}/issues/{number}/comments").unwrap();
        assert_eq!(t.placeholders(), vec!["owner", "repo", "number"]);
        assert_eq!(t.matches("/repos/example-org/one/issues/7/comments"), Some(vec![("owner", "example-org"), ("repo", "one"), ("number", "7")]));
        for no in [
            "/repos/example-org/one/issues/7",
            "/repos/example-org/one/issues/7/comments/extra",
            "/repos/example-org/one/pulls/7/comments",
            "/Repos/example-org/one/issues/7/comments",
            "/repos/example-org/one/issues/7:x/comments",
            "/repos/example-org/one/issues/a+b/comments",
            "",
            "/",
        ] {
            assert_eq!(t.matches(no), None, "{no:?}");
        }
    }

    #[test]
    fn a_template_says_where_a_number_is_a_pull_requests() {
        let names = |t: &str| Template::parse(t).unwrap().names_pull("owner", "repo", "number");
        for yes in [
            "/repos/{owner}/{repo}/pulls/{number}",
            "/repos/{owner}/{repo}/pulls/{number}/reviews",
            "/repos/{owner}/{repo}/pulls/{number}/comments",
            "/repos/{owner}/{repo}/issues/{number}/comments",
            "/repos/{owner}/{repo}/issues/{number}",
        ] {
            assert!(names(yes), "{yes}");
        }
        for no in [
            // A comment's id, not a pull request's number.
            "/repos/{owner}/{repo}/issues/comments/{number}",
            "/repos/{owner}/{repo}/pulls/comments/{number}",
            "/repos/{owner}/{repo}/pulls/{id}/comments/{number}",
            "/repos/{owner}/{repo}/milestones/{number}",
            "/repos/{owner}/{repo}/pulls",
            "/repos/{repo}/{owner}/pulls/{number}",
            "/repos/{owner}/one/pulls/{number}",
            "/repos/example-org/{repo}/pulls/{number}",
            "/repos/{owner}/{repo}/pulls/7",
            "/api/repos/{owner}/{repo}/pulls/{number}",
            "/{owner}/{repo}/pulls/{number}",
        ] {
            assert!(!names(no), "{no}");
        }
        assert!(!Template::parse("/repos/{owner}/{repo}/pulls/{number}").unwrap().names_pull("owner", "repo", "repo"));
    }

    #[test]
    fn a_template_is_plain() {
        for bad in ["repos/{owner}", "/repos//x", "/repos/{Owner}", "/repos/{owner}/{owner}", "/repos/{repos}", "/a/{b}c", "/a/..", "/a/b%20c", "/", ""] {
            assert!(Template::parse(bad).is_err(), "{bad:?}");
        }
        assert!(Template::parse("/user").is_ok());
        assert_eq!(Template::parse("/user").unwrap().matches("/user"), Some(vec![]));
    }
}
