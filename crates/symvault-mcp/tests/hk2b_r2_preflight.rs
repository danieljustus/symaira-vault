//! Decision A: every MCP request passes the injected preflight before the
//! protocol dispatcher touches a runtime. Notifications and responses do not.

use std::sync::{Arc, Mutex};

use symvault_mcp::{NoRequestPreflight, ProtocolHandler, RequestPreflight, handle_line};

#[derive(Default)]
struct Recorder {
    calls: Mutex<Vec<String>>,
    refuse: bool,
}

impl RequestPreflight for Recorder {
    fn check(&self, operation: &str) -> Result<(), String> {
        self.calls.lock().unwrap().push(operation.to_owned());
        if self.refuse {
            Err("hardening_migration_required".to_owned())
        } else {
            Ok(())
        }
    }
}

fn request(line: &str) -> Option<String> {
    let mut handler = ProtocolHandler::new("fixture", "1");
    handle_line(line, &mut handler).unwrap()
}

#[test]
fn every_request_method_is_preflighted() {
    let recorder = Arc::new(Recorder::default());
    let mut handler = ProtocolHandler::new("fixture", "1");
    handler.set_request_preflight(recorder.clone());
    for line in [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
    ] {
        assert!(handle_line(line, &mut handler).unwrap().is_some());
    }
    assert_eq!(
        recorder.calls.lock().unwrap().as_slice(),
        ["initialize", "ping", "tools/list"]
    );
}

#[test]
fn a_refusal_is_a_value_free_json_rpc_error_without_dispatch() {
    let recorder = Arc::new(Recorder {
        refuse: true,
        ..Default::default()
    });
    let mut handler = ProtocolHandler::new("fixture", "1");
    handler.set_request_preflight(recorder.clone());
    let reply = handle_line(r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#, &mut handler)
        .unwrap()
        .unwrap();
    assert!(reply.contains("hardening_migration_required"), "{reply}");
    assert!(!reply.contains("result"), "{reply}");
}

#[test]
fn notifications_and_the_default_seam_do_not_change_the_wire() {
    let recorder = Arc::new(Recorder::default());
    let mut handler = ProtocolHandler::new("fixture", "1");
    handler.set_request_preflight(recorder.clone());
    assert!(
        handle_line(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            &mut handler
        )
        .unwrap()
        .is_none()
    );
    assert!(recorder.calls.lock().unwrap().is_empty());
    assert!(request(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).is_some());
    let mut plain = ProtocolHandler::new("fixture", "1");
    plain.set_request_preflight(Arc::new(NoRequestPreflight));
    assert!(
        handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#, &mut plain)
            .unwrap()
            .is_some()
    );
}
