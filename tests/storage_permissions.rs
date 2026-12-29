#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    process::{Child, Command},
    time::{Duration, Instant},
};

struct TestServer {
    child: Child,
    directory: PathBuf,
}

impl TestServer {
    fn mode(&self, file: &str) -> u32 {
        fs::metadata(self.directory.join(file))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn start_server(existing_database: bool) -> (TestServer, String) {
    let directory = std::env::temp_dir().join(format!("hanko-{}", uuid::Uuid::new_v4()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    // Keep dotenv from loading a real environment file from a parent directory.
    let env = directory.join(".env");
    fs::write(&env, "BOOTSTRAP_TOKEN=private-test-value\n").unwrap();
    if existing_database {
        let db = directory.join("hanko.sqlite");
        fs::write(&db, "").unwrap();
        for path in [&env, &db] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o640)).unwrap();
        }
    } else {
        fs::set_permissions(&env, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Set a permissive mask in the child only. The test runner can be multithreaded.
    let log = directory.join("startup.log");
    let child = Command::new("sh")
        .args(["-c", r#"umask 000; exec "$0""#, env!("CARGO_BIN_EXE_hanko")])
        .current_dir(&directory)
        .stdout(fs::File::create(&log).unwrap())
        .env_clear()
        .env("PUBLIC_ORIGIN", "http://localhost:3000")
        .env("BIND_ADDRESS", "127.0.0.1:0")
        .env(
            "IDENTITY_MASTER_KEY",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        .spawn()
        .unwrap();
    let mut server = TestServer { child, directory };
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let output = fs::read_to_string(&log).unwrap();
        if output.contains("identity provider listening") {
            return (server, output);
        }
        assert!(
            server.child.try_wait().unwrap().is_none(),
            "server exited during startup"
        );
        assert!(Instant::now() < deadline, "server startup timed out");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn server_creates_private_sqlite_files_even_with_a_permissive_parent() {
    let (server, output) = start_server(false);
    for file in ["hanko.sqlite", "hanko.sqlite-wal", "hanko.sqlite-shm"] {
        assert_eq!(server.mode(file), 0o600, "{file}");
    }
    assert!(!output.contains("Review access"));
}

#[test]
fn shared_files_produce_warnings_without_overwriting_operator_permissions() {
    let (server, output) = start_server(true);
    assert_eq!(server.mode(".env"), 0o640);
    assert_eq!(server.mode("hanko.sqlite"), 0o640);
    for (file, label) in [
        (".env", "environment file"),
        ("hanko.sqlite", "SQLite database"),
        ("hanko.sqlite-wal", "SQLite write-ahead log"),
        ("hanko.sqlite-shm", "SQLite shared memory"),
    ] {
        assert_eq!(
            output.contains(label),
            server.mode(file) & 0o066 != 0,
            "{file}"
        );
    }
    assert!(!output.contains("private-test-value"));
    assert!(!output.contains("hanko.sqlite"));
}
