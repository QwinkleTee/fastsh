//! End-to-end CLI stdin forwarding (issue #181): `fastsh run` must forward
//! piped stdin to the command it runs, like `bash -c`.
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn cli_run_forwards_piped_stdin() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fastsh"))
        .args(["run", "-q", "wc -c"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn fastsh");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"hello\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "6");
}
