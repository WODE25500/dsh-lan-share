use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use dsh_lan_share_core::{BoundServer, CredentialConfig, Role, ShareConfig, run_bound_server};
use tempfile::TempDir;

struct RunningServer {
    address: SocketAddr,
    token: String,
    commands: mpsc::Sender<dsh_lan_share_core::ControlCommand>,
    worker: Option<thread::JoinHandle<()>>,
}

impl RunningServer {
    fn start(
        root: &TempDir,
        read_only: bool,
        max_upload_bytes: usize,
        credentials: Vec<CredentialConfig>,
    ) -> Self {
        let bound = BoundServer::bind(ShareConfig {
            host: "127.0.0.1".to_owned(),
            port: 0,
            root: root.path().to_string_lossy().into_owned(),
            read_only,
            token: Some("integration-token".to_owned()),
            rate_limit_per_min: 1000,
            hide_sensitive: true,
            allow_open_access: false,
            credentials,
            max_upload_bytes,
        })
        .unwrap();
        let info = bound.startup_info().clone();
        let address = SocketAddr::from(([127, 0, 0, 1], info.port));
        let (commands, receiver) = mpsc::channel();
        let worker = thread::spawn(move || run_bound_server(bound, receiver, |_| {}));
        Self {
            address,
            token: info.token,
            commands,
            worker: Some(worker),
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        let _ = self
            .commands
            .send(dsh_lan_share_core::ControlCommand::Shutdown {
                id: "test-shutdown".to_owned(),
            });
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

fn request(
    server: &RunningServer,
    method: &str,
    target: &str,
    body: Option<&[u8]>,
) -> HttpResponse {
    let mut stream = TcpStream::connect(server.address).unwrap();
    let mut raw = format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    if let Some(body) = body {
        raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw.push_str("\r\n");
    stream.write_all(raw.as_bytes()).unwrap();
    if let Some(body) = body {
        stream.write_all(body).unwrap();
    }
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    parse_response(&response)
}

fn parse_response(response: &[u8]) -> HttpResponse {
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response has a header terminator");
    let headers = std::str::from_utf8(&response[..split]).unwrap();
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_ascii_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .expect("response has a status code");
    HttpResponse {
        status,
        body: response[split + 4..].to_vec(),
    }
}

fn wait_for(predicate: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !predicate() {
        assert!(
            Instant::now() < deadline,
            "condition was not met before timeout"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn read_role(password: &str) -> CredentialConfig {
    CredentialConfig {
        password: password.to_owned(),
        role: Role::Read,
        expires_in: "long".to_owned(),
    }
}

#[test]
fn invalid_expiry_fails_startup() {
    let root = TempDir::new().unwrap();
    let result = BoundServer::bind(ShareConfig {
        host: "127.0.0.1".to_owned(),
        port: 0,
        root: root.path().to_string_lossy().into_owned(),
        read_only: false,
        token: Some("token".to_owned()),
        rate_limit_per_min: 120,
        hide_sensitive: true,
        allow_open_access: false,
        credentials: vec![CredentialConfig {
            password: "bad".to_owned(),
            role: Role::Read,
            expires_in: "8w".to_owned(),
        }],
        max_upload_bytes: 1024,
    });
    assert!(result.is_err());
}

#[test]
fn credential_roles_expiry_and_permanent_access_work_over_http() {
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("hello.txt"), b"hello").unwrap();
    let server = RunningServer::start(
        &root,
        false,
        1024,
        vec![
            read_role("reader"),
            CredentialConfig {
                password: "writer".to_owned(),
                role: Role::Write,
                expires_in: "long".to_owned(),
            },
        ],
    );

    let listed = request(&server, "GET", "/api/list?password=reader", None);
    assert_eq!(listed.status, 200);
    let downloaded = request(
        &server,
        "GET",
        "/api/download?path=hello.txt&password=reader",
        None,
    );
    assert_eq!(downloaded.status, 200);
    assert_eq!(downloaded.body, b"hello");

    let read_only_write = request(
        &server,
        "POST",
        "/api/upload?path=denied.txt&password=reader",
        Some(b"denied"),
    );
    assert_eq!(read_only_write.status, 400);

    let permanent_write = request(
        &server,
        "POST",
        "/api/upload?path=permanent.txt&password=writer",
        Some(b"allowed"),
    );
    assert_eq!(permanent_write.status, 200);
    assert_eq!(
        fs::read(root.path().join("permanent.txt")).unwrap(),
        b"allowed"
    );
}

#[test]
fn traversal_cross_drive_and_symlink_escape_are_rejected() {
    let root = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    fs::write(outside.path().join("secret.txt"), b"outside").unwrap();
    fs::write(root.path().join("visible.txt"), b"inside").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.path(), root.path().join("escape")).unwrap();
    #[cfg(windows)]
    junction::create(outside.path(), root.path().join("escape")).unwrap();

    let server = RunningServer::start(&root, false, 1024, Vec::new());
    for target in [
        "/api/download?path=..%2Foutside.txt",
        "/api/download?path=%2Fetc%2Fpasswd",
        "/api/download?path=D%3A%5Coutside.txt",
        "/api/download?path=escape%2Fsecret.txt",
    ] {
        let response = request(
            &server,
            "GET",
            &format!("{target}&token={}", server.token),
            None,
        );
        assert_eq!(response.status, 400, "{target}");
    }

    let list_link = request(
        &server,
        "GET",
        &format!("/api/list?path=escape&token={}", server.token),
        None,
    );
    assert_eq!(list_link.status, 400);

    let delete_link = request(
        &server,
        "DELETE",
        &format!(
            "/api/delete?path=escape%2Fsecret.txt&token={}",
            server.token
        ),
        None,
    );
    assert_eq!(delete_link.status, 400);

    let move_through_link = request(
        &server,
        "POST",
        &format!(
            "/api/move?from=visible.txt&to=escape%2Fmoved.txt&token={}",
            server.token
        ),
        None,
    );
    assert_eq!(move_through_link.status, 400);
    assert!(outside.path().join("secret.txt").exists());
    assert!(!outside.path().join("moved.txt").exists());
}

#[test]
fn read_only_server_blocks_all_mutations() {
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("hello.txt"), b"hello").unwrap();
    let server = RunningServer::start(&root, true, 1024, Vec::new());

    let upload = request(
        &server,
        "POST",
        &format!("/api/upload?path=new.txt&token={}", server.token),
        Some(b"new"),
    );
    assert_eq!(upload.status, 400);

    let delete = request(
        &server,
        "DELETE",
        &format!("/api/delete?path=hello.txt&token={}", server.token),
        None,
    );
    assert_eq!(delete.status, 400);

    let moved = request(
        &server,
        "POST",
        &format!(
            "/api/move?from=hello.txt&to=renamed.txt&token={}",
            server.token
        ),
        None,
    );
    assert_eq!(moved.status, 400);
    assert!(root.path().join("hello.txt").exists());
}

#[test]
fn sensitive_memory_database_and_sidecars_are_hidden_and_unreachable() {
    let root = TempDir::new().unwrap();
    for name in [
        ".dsh-mem.db",
        ".dsh-mem.db-wal",
        ".dsh-mem.db-shm",
        ".dsh-mem.db-journal",
    ] {
        fs::write(root.path().join(name), b"secret").unwrap();
    }
    fs::write(root.path().join("visible.txt"), b"visible").unwrap();
    let server = RunningServer::start(&root, false, 1024, Vec::new());

    let listed = request(
        &server,
        "GET",
        &format!("/api/list?token={}", server.token),
        None,
    );
    let body = String::from_utf8(listed.body).unwrap();
    assert!(body.contains("visible.txt"));
    assert!(!body.contains(".dsh-mem.db"));

    for name in [
        ".dsh-mem.db",
        ".dsh-mem.db-wal",
        ".dsh-mem.db-shm",
        ".dsh-mem.db-journal",
    ] {
        let download = request(
            &server,
            "GET",
            &format!("/api/download?path={name}&token={}", server.token),
            None,
        );
        assert_eq!(download.status, 400);
        let upload = request(
            &server,
            "POST",
            &format!("/api/upload?path={name}&token={}", server.token),
            Some(b"overwrite"),
        );
        assert_eq!(upload.status, 400);
    }
}

#[test]
fn oversized_declared_and_streamed_uploads_return_413_and_preserve_destination() {
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("existing.txt"), b"original").unwrap();
    let server = RunningServer::start(&root, false, 8, Vec::new());

    let declared = request(
        &server,
        "POST",
        &format!("/api/upload?path=existing.txt&token={}", server.token),
        Some(b"larger-than-limit"),
    );
    assert_eq!(declared.status, 413);

    let mut stream = TcpStream::connect(server.address).unwrap();
    stream
        .write_all(
            format!(
                "POST /api/upload?path=existing.txt&token={} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n123456789\r\n0\r\n\r\n",
                server.token
            )
            .as_bytes(),
        )
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    assert_eq!(parse_response(&response).status, 413);
    assert_eq!(
        fs::read(root.path().join("existing.txt")).unwrap(),
        b"original"
    );
    assert_eq!(
        fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>(),
        vec![std::ffi::OsString::from("existing.txt")]
    );
}

#[test]
fn interrupted_upload_cleans_temporary_file_and_preserves_destination() {
    let root = TempDir::new().unwrap();
    let destination = root.path().join("existing.txt");
    fs::write(&destination, b"original").unwrap();
    let server = RunningServer::start(&root, false, 8192, Vec::new());

    let mut client = TcpStream::connect(server.address).unwrap();
    client
        .write_all(
            format!(
                "POST /api/upload?path=existing.txt&token={} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4096\r\n\r\n",
                server.token
            )
            .as_bytes(),
        )
        .unwrap();
    client.write_all(&vec![b'x'; 1500]).unwrap();

    wait_for(|| {
        fs::read_dir(root.path()).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".dsh-upload-")
        })
    });
    drop(client);
    wait_for(|| fs::read_dir(root.path()).unwrap().count() == 1);
    assert_eq!(fs::read(&destination).unwrap(), b"original");
}

#[test]
fn complete_upload_atomically_replaces_the_destination() {
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("existing.txt"), b"original").unwrap();
    let server = RunningServer::start(&root, false, 1024, Vec::new());

    let uploaded = request(
        &server,
        "POST",
        &format!("/api/upload?path=existing.txt&token={}", server.token),
        Some(b"replacement"),
    );
    assert_eq!(uploaded.status, 200);
    assert_eq!(
        fs::read(root.path().join("existing.txt")).unwrap(),
        b"replacement"
    );
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
}
