#![cfg(feature = "mcp")]

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

fn send_jsonrpc(stdin: &mut impl Write, msg: &Value) {
    let line = serde_json::to_string(msg).unwrap();
    writeln!(stdin, "{line}").unwrap();
    stdin.flush().unwrap();
}

fn read_jsonrpc(reader: &mut BufReader<impl std::io::Read>) -> Value {
    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0, "unexpected EOF from MCP server stdout");
    serde_json::from_str(&line)
        .unwrap_or_else(|e| panic!("invalid JSON-RPC on stdout: {e}\nraw line: {line:?}"))
}

#[test]
fn mcp_stdio_initialize_list_and_guardrails() {
    let bin = env!("CARGO_BIN_EXE_opreker");
    let mut child = Command::new(bin)
        .args(["mcp", "--read-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn opreker mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    // 1. Initialize handshake
    send_jsonrpc(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "opreker-test", "version": "0.1.0" }
            }
        }),
    );
    let init_resp = read_jsonrpc(&mut stdout);
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "opreker");

    // 2. Initialized notification
    send_jsonrpc(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    );

    // 3. List tools — verify full-feature surface is exposed
    send_jsonrpc(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    );
    let list_resp = read_jsonrpc(&mut stdout);
    assert_eq!(list_resp["id"], 2);
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert!(
        tools.len() >= 35,
        "expected full-feature MCP toolset (>=35 tools), got {}",
        tools.len()
    );
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    for required in [
        "inspect_image",
        "unpack_image",
        "repack_image",
        "dump_firmware",
        "convert_fs",
        "magisk_patch",
        "ksu_patch",
        "lk_patch",
        "port_rom",
        "adb_devices",
        "fastboot_devices",
        "fastboot_flash",
    ] {
        assert!(
            names.contains(&required),
            "missing expected MCP tool: {required}"
        );
    }

    // 4. Verify --read-only guardrail blocks mutating tools with structured error
    send_jsonrpc(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "unpack_image",
                "arguments": { "image": "/nonexistent.img" }
            }
        }),
    );
    let call_resp = read_jsonrpc(&mut stdout);
    assert_eq!(call_resp["id"], 3);
    assert_eq!(call_resp["result"]["isError"], true);
    assert_eq!(
        call_resp["result"]["structuredContent"]["code"],
        "READ_ONLY_MODE"
    );

    drop(stdin);
    let _ = child.wait();
}
