#![cfg(unix)]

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

#[test]
fn recursive_listing_uses_real_modes_and_preserves_distinct_case() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("fastsh-unix-ls-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::create_dir(dir.join("Data")).unwrap();
    let case_sensitive = !dir.join("data").exists();
    if case_sensitive {
        fs::create_dir(dir.join("data")).unwrap();
        fs::write(dir.join("data/second"), b"other").unwrap();
    }
    let file = dir.join("Data/first");
    fs::write(&file, b"data").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_fastsh"))
        .env("FASTSH_NO_METRICS", "1")
        .current_dir(&dir)
        .args(["run", "-q", "ls -lR ."])
        .output()
        .unwrap();
    fs::remove_dir_all(&dir).unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    let out = String::from_utf8(result.stdout).unwrap();
    assert!(out.lines().any(|s| s.starts_with("-rw-r----- ") && s.ends_with("first")), "{out}");
    assert!(!case_sensitive || out.contains("second"), "{out}");
}
