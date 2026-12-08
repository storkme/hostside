//! The gateway's words for a refused grant (`GrantError::word`) are copied
//! twice: the runner's registration client keeps a refused grant apart by them
//! (`hostside_runner::cap::GRANT_WORDS`), and the broker glosses them for a
//! client (`hostsided::error::grant_word::ALL`, which adds one word of its
//! own, `unavailable`, for a runner with no capability setup). Neither links
//! the gateway (H-8), so nothing but this test holds the three in step.

use hostside_gateway::config::GrantError;

/// Every variant of `GrantError`, with its word, from one list. The match has
/// no wildcard arm: a variant added to the enum does not compile until it is
/// listed here, and the list is what the test walks.
macro_rules! every_grant_error {
    ($($variant:ident => $word:literal),* $(,)?) => {
        /// The word written here for a variant.
        fn written(v: GrantError) -> &'static str {
            match v {
                $(GrantError::$variant => $word),*
            }
        }

        /// Every variant, in the enum's order.
        fn every() -> Vec<GrantError> {
            vec![$(GrantError::$variant),*]
        }
    };
}

every_grant_error! {
    UnknownCapability => "unknown_capability",
    BadGrant => "bad_grant",
    BadScope => "bad_scope",
    ScopeTooLarge => "scope_too_large",
    BadLimits => "bad_limits",
    OverCeiling => "over_ceiling",
}

/// The one word the broker adds: no gateway gives it (`map_create_err`).
const UNAVAILABLE: &str = "unavailable";

#[test]
fn the_gateway_s_grant_words_are_the_runner_s_and_the_broker_s() {
    let gateway: Vec<&str> = every()
        .into_iter()
        .map(|v| {
            assert_eq!(written(v), v.word(), "{v:?}: the word here and the enum's differ");
            v.word()
        })
        .collect();
    assert!(!gateway.is_empty());
    // Each word once: two variants sharing one would let a copy look complete.
    let mut distinct = gateway.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), gateway.len(), "{gateway:?}");

    // The runner's registration client: the same words, in the same order.
    assert_eq!(hostside_runner::cap::GRANT_WORDS, gateway.as_slice());

    // The broker's glosses: the same words in the same order, and `unavailable` alone besides.
    let broker: Vec<&str> = hostsided::error::grant_word::ALL.iter().map(|(w, _)| *w).collect();
    let minus: Vec<&str> = broker.iter().copied().filter(|w| *w != UNAVAILABLE).collect();
    assert_eq!(minus, gateway, "the broker's list without {UNAVAILABLE:?}");
    assert_eq!(broker.last(), Some(&UNAVAILABLE), "the broker's own word is the last: {broker:?}");
    for w in &gateway {
        assert!(hostsided::error::grant_word::closed(w).is_some_and(|(word, gloss)| word == *w && !gloss.is_empty()), "{w}: the broker glosses every word the gateway has");
    }
    assert!(!gateway.contains(&UNAVAILABLE), "no gateway says {UNAVAILABLE:?}");
}
