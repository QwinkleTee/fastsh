#![cfg(target_os = "macos")]

use std::process::Command;

#[test]
fn native_paths_null_device_variable_case_and_external_pipeline() {
    let result = Command::new(env!("CARGO_BIN_EXE_fastsh"))
        .env("FASTSH_NO_METRICS", "1")
        .args(["run", "-q", "--cwd", "/tmp",
            "word=lower; WORD=upper; printf '%s %s' \"$word\" \"$WORD\" | /usr/bin/tr a-z A-Z; cat /dev/null"])
        .output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    assert_eq!(result.stdout, b"LOWER UPPER");
}
