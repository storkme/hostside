//! A request body that nests JSON inside itself by serde_json's private `RawValue` key is
//! refused like any other bad body, and the broker goes on answering (serde_json 1.0.157).

mod common;
use common::*;

/// `layers` objects, each holding the one inside it as a string of 120 arrays.
fn nested(layers: usize) -> Vec<u8> {
    let mut nested = "1".to_string();
    for _ in 0..layers {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120)).replace('\\', "\\u005c").replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    nested.into_bytes()
}

#[tokio::test]
async fn a_body_nested_through_raw_value_is_refused() {
    let h = start().await;
    let mut req = Req::new("POST", "/v1/sandboxes");
    req.body = nested(60);
    assert_eq!(h.send("assistant", &req).await.status, 400);
    assert_eq!(h.call("assistant", "GET", "/v1/sandboxes", None).await.status, 200);
}
