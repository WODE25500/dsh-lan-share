use std::time::{Duration, SystemTime};

use dsh_lan_share_core::{
    CoreError, Expiry, is_hidden_path, normalize_relative_path, parse_expiry,
};

fn error_text(result: Result<impl std::fmt::Debug, CoreError>) -> String {
    match result {
        Ok(value) => panic!("expected an error, got {value:?}"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn expiry_accepts_bounded_durations_and_explicit_permanent_values() {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);

    assert_eq!(
        parse_expiry("8h", now).unwrap(),
        Expiry::After(now + Duration::from_secs(8 * 60 * 60))
    );
    assert_eq!(
        parse_expiry("3d", now).unwrap(),
        Expiry::After(now + Duration::from_secs(3 * 24 * 60 * 60))
    );
    assert_eq!(
        parse_expiry("2mo", now).unwrap(),
        Expiry::After(now + Duration::from_secs(60 * 24 * 60 * 60))
    );
    assert_eq!(parse_expiry("long", now).unwrap(), Expiry::Permanent);
    assert_eq!(parse_expiry(" PERMANENT ", now).unwrap(), Expiry::Permanent);
}

#[test]
fn expiry_rejects_missing_invalid_zero_and_overflowing_values() {
    let now = SystemTime::UNIX_EPOCH;

    for value in [
        "",
        "   ",
        "8w",
        "3years",
        "later",
        "0h",
        "-1d",
        "1.5h",
        "999999999999999999999d",
    ] {
        let message = error_text(parse_expiry(value, now));
        assert!(message.contains("expiry"), "{value:?}: {message}");
    }
}

#[test]
fn relative_paths_reject_traversal_absolute_and_cross_drive_inputs() {
    assert!(normalize_relative_path("sub/data.json").is_ok());
    assert!(normalize_relative_path("..foo").is_ok());
    assert_eq!(
        normalize_relative_path(".").unwrap().as_path(),
        std::path::Path::new("")
    );

    for value in [
        "../outside.txt",
        "sub/../../outside.txt",
        "..\\outside.txt",
        "/etc/passwd",
        "C:\\outside.txt",
        "D:outside.txt",
        "\\\\server\\share\\file.txt",
        "bad\0name",
    ] {
        assert!(
            normalize_relative_path(value).is_err(),
            "traversal path was accepted: {value:?}"
        );
    }
}

#[test]
fn hidden_policy_covers_sensitive_files_and_database_sidecars() {
    for value in [
        ".env",
        ".ENV",
        "secret.key",
        ".dsh-mem.db",
        ".dsh-mem.db-wal",
        ".dsh-mem.db-shm",
        ".dsh-mem.db-journal",
        ".dsh-upload-active.tmp",
        ".git/config",
        ".GIT/config",
        "sub/node_modules/pkg/index.js",
    ] {
        let path = normalize_relative_path(value).unwrap();
        assert!(is_hidden_path(&path, true), "{value:?}");
    }

    let env = normalize_relative_path(".env").unwrap();
    assert!(!is_hidden_path(&env, false));
    let temporary = normalize_relative_path(".dsh-upload-active.tmp").unwrap();
    assert!(is_hidden_path(&temporary, false));
}
