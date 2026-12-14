use std::process::Command;

// Isolate the environment snapshot in a fresh CLI process, not the test runner.
fn expand(home: Option<&str>, profile: &str, script: &str) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fastsh"));
    cmd.env("FASTSH_NO_METRICS", "1")
        .env_remove("FASTSH_NO_BUILTIN")
        .env_remove("HOME")
        .env("USERPROFILE", profile);
    if let Some(value) = home {
        cmd.env(if cfg!(windows) { "hOmE" } else { "HOME" }, value);
    }
    let result = cmd.args(["run", "-q", script]).output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout)
        .unwrap()
        .replace("\r\n", "\n")
}

#[test]
fn profile_default_is_windows_only_shell_local_and_can_be_unset() {
    let script = concat!(
        r#"echo $HOME; echo "$HOME|${HOME}|${HOME-missing}"; "#,
        r#"printenv HOME || echo local; unset HOME; echo "${HOME-missing}""#,
    );
    let want = if cfg!(windows) {
        "Mock Profile\nMock Profile|Mock Profile|Mock Profile\nlocal\nmissing\n"
    } else {
        "\n||missing\nlocal\nmissing\n"
    };
    assert_eq!(expand(None, "Mock Profile", script), want);
}

#[test]
fn profile_default_respects_explicit_home_including_empty() {
    let script = r#"echo "${HOME-missing}|${HOME:-empty}""#;
    assert_eq!(expand(None, "", script), "missing|empty\n");
    assert_eq!(expand(Some(""), "profile", script), "|empty\n");
    assert_eq!(expand(Some("custom"), "profile", script), "custom|custom\n");
}
