//! The server over the real protocol, through an in-memory pipe. The API URL points at a closed
//! port, so these cover everything that happens before, or instead of, contacting the server.

use super::*;
use quantum_share_core::types::MAX_PLAINTEXT_BYTES;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qshare-mcp-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// Sends `requests` after the handshake and returns the response to each, in order.
fn exchange(name: &str, requests: Vec<Value>) -> Vec<Value> {
    let dir = temp_dir(name);
    let state = Arc::new(State {
        api: Api::new("http://127.0.0.1:9"),
        store: KeyStore::open(dir.join("requests")).unwrap(),
        received: dir.join("received"),
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let server = QuantumShare::new(state.clone());
    let responses = runtime.block_on(async move {
        let (client, transport) = tokio::io::duplex(32 * 1024 * 1024);
        let running = tokio::spawn(async move {
            let service = server.serve(transport).await.unwrap();
            let _ = service.waiting().await;
        });
        let (read, mut write) = tokio::io::split(client);
        let mut lines = BufReader::new(read).lines();
        let mut send = async |msg: Value| {
            let mut line = serde_json::to_vec(&msg).unwrap();
            line.push(b'\n');
            write.write_all(&line).await.unwrap();
        };
        send(json!({
            "jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "0" }
            }
        }))
        .await;
        let init: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "quantum-share");
        send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })).await;

        let mut out = Vec::new();
        for (i, mut req) in requests.into_iter().enumerate() {
            req["jsonrpc"] = json!("2.0");
            req["id"] = json!(i + 1);
            send(req).await;
            let line = lines.next_line().await.unwrap().unwrap();
            out.push(serde_json::from_str(&line).unwrap());
        }
        drop(send);
        drop(write);
        drop(lines);
        let _ = running.await;
        out
    });
    drop(runtime);
    drop(state);
    std::fs::remove_dir_all(dir).unwrap();
    responses
}

fn call(tool: &str, arguments: Value) -> Value {
    json!({ "method": "tools/call", "params": { "name": tool, "arguments": arguments } })
}

fn error_text(response: &Value) -> String {
    assert_eq!(
        response["result"]["isError"], true,
        "expected a tool error: {response}"
    );
    response["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn lists_six_tools_with_safety_annotations() {
    let [list] = exchange("list", vec![json!({ "method": "tools/list" })])
        .try_into()
        .unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    let tool = |name: &str| {
        tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("no tool {name}"))
    };
    let mut names: Vec<_> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    names.sort();
    assert_eq!(
        names,
        [
            "collect_reply",
            "create_request",
            "list_requests",
            "open_secret",
            "reply_to_request",
            "share_secret"
        ]
    );

    for name in ["open_secret", "collect_reply"] {
        let t = tool(name);
        assert_eq!(t["annotations"]["destructiveHint"], true, "{name}");
        assert_eq!(t["annotations"]["readOnlyHint"], false, "{name}");
        assert_eq!(t["annotations"]["idempotentHint"], false, "{name}");
        let description = t["description"].as_str().unwrap();
        assert!(description.contains("ONE TIME"), "{name}");
        assert!(description.contains("enters the model's context"), "{name}");
    }
    for name in ["share_secret", "reply_to_request"] {
        assert!(tool(name)["description"]
            .as_str()
            .unwrap()
            .contains("already in the model's context"));
        assert_eq!(tool(name)["annotations"]["destructiveHint"], false);
    }
    assert_eq!(tool("list_requests")["annotations"]["readOnlyHint"], true);
    for t in tools {
        assert_eq!(t["annotations"]["openWorldHint"], true);
        assert!(
            t["outputSchema"].is_object(),
            "{} has an output schema",
            t["name"]
        );
    }

    let required = |name: &str| tool(name)["inputSchema"]["required"].clone();
    assert_eq!(required("share_secret"), json!(["text"]));
    assert_eq!(required("open_secret"), json!(["link"]));
    assert_eq!(required("collect_reply"), json!(["request"]));
    let mut reply = required("reply_to_request").as_array().unwrap().clone();
    reply.sort_by_key(|v| v.to_string());
    assert_eq!(reply, [json!("link"), json!("text")]);
    let expiry = &tool("share_secret")["inputSchema"]["properties"]["expiry"];
    assert!(expiry.to_string().contains("1w"), "{expiry}");
}

#[test]
fn refuses_bad_input_before_contacting_the_server() {
    let too_big = "x".repeat(MAX_PLAINTEXT_BYTES + 1);
    let responses = exchange(
        "input",
        vec![
            call("share_secret", json!({ "text": too_big })),
            call("share_secret", json!({ "text": "" })),
            call(
                "open_secret",
                json!({ "link": "https://x.test/s/AAAAAAAAAAAAAAAAAAAAAA" }),
            ),
            call(
                "collect_reply",
                json!({ "request": "AAAAAAAAAAAAAAAAAAAAAA" }),
            ),
            call("collect_reply", json!({ "request": "../../etc/passwd" })),
            call(
                "reply_to_request",
                json!({ "link": "https://x.test/r/abc", "text": "s" }),
            ),
            call("share_secret", json!({ "text": "s", "expiry": "2d" })),
            call("share_secret", json!({ "text": "s", "expires": "1d" })),
            call("list_requests", json!({})),
        ],
    );
    assert!(error_text(&responses[0]).contains("the limit is 10485760 bytes"));
    assert!(error_text(&responses[1]).contains("nothing to encrypt"));
    assert!(error_text(&responses[2]).contains("no key after '#'"));
    assert!(error_text(&responses[3]).contains("no saved key"));
    assert!(error_text(&responses[4]).contains("not a request id"));
    assert!(error_text(&responses[5]).contains("no fingerprint"));
    assert!(error_text(&responses[6]).contains("expected one of `1h`, `1d`, `1w`"));
    assert!(error_text(&responses[7]).contains("unknown field `expires`"));
    assert_eq!(
        responses[8]["result"]["structuredContent"],
        json!({ "requests": [] })
    );
}

#[test]
fn network_errors_name_the_server_not_the_secret() {
    let [shared] = exchange(
        "network",
        vec![call(
            "share_secret",
            json!({ "text": "hunter2-do-not-echo" }),
        )],
    )
    .try_into()
    .unwrap();
    let text = error_text(&shared);
    assert!(text.contains("cannot reach http://127.0.0.1:9"), "{text}");
    assert!(!text.contains("hunter2"), "{text}");
}

#[test]
fn received_files_get_safe_unique_names() {
    let dir = temp_dir("received");
    let first = save_received(&dir, "../../notes.txt", b"one").unwrap();
    let second = save_received(&dir, "notes.txt", b"two").unwrap();
    let bare = save_received(&dir, "..", b"three").unwrap();
    assert_eq!(first.name, "notes.txt");
    assert_eq!(second.name, "notes (1).txt");
    assert_eq!(bare.name, "secret.bin");
    assert_eq!(std::fs::read(dir.join("notes (1).txt")).unwrap(), b"two");
    assert!(Path::new(&first.path).starts_with(&dir));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&first.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    std::fs::remove_dir_all(dir).unwrap();
}
