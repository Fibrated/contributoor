//! Shared test harness: RAII temp directories, git repo setup, and loopback HTTP stub server.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(prefix: &str) -> Self {
        let id = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("contributoor-test-{prefix}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn bin_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_contributoor"))
}

pub fn git(cwd: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed in {}:\nstdout: {}\nstderr: {}",
        args,
        cwd.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

pub fn init_git_repo(dir: &Path, default_branch: &str) {
    git(dir, &["init", "-b", default_branch]);
    git(dir, &["config", "user.name", "Test Author"]);
    git(dir, &["config", "user.email", "author@test.org"]);
    fs::write(dir.join("README.md"), "# demo\n").expect("write README");
    git(dir, &["add", "README.md"]);
    git(dir, &["commit", "-m", "initial commit"]);
}

pub fn run_cli(cwd: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = bin_cmd();
    cmd.current_dir(cwd).args(args);
    // Isolate from any host env vars unless explicitly overridden.
    cmd.env_remove("CONTRIBUTOOR_TRANSPORT");
    cmd.env_remove("CONTRIBUTOOR_GITHUB_API_URL");
    cmd.env_remove("CONTRIBUTOOR_CACHE_DIR");
    cmd.env_remove("CONTRIBUTOOR_CONFIG_DIR");
    cmd.env_remove("CONTRIBUTOOR_STATE_DIR");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("run contributoor binary")
}

#[derive(Debug, Clone)]
pub struct StubRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct StubResponse {
    pub status: u16,
    pub reason: &'static str,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl StubResponse {
    pub fn ok_json(body: String) -> Self {
        Self {
            status: 200,
            reason: "OK",
            headers: vec![("Content-Type".into(), "application/json".into())],
            body,
        }
    }

    pub fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }

    pub fn not_modified() -> Self {
        Self {
            status: 304,
            reason: "Not Modified",
            headers: Vec::new(),
            body: String::new(),
        }
    }

    pub fn not_found() -> Self {
        Self {
            status: 404,
            reason: "Not Found",
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: r#"{"message":"Not Found"}"#.into(),
        }
    }
}

/// Tiny deterministic loopback HTTP server for zero-network E2E CLI tests.
pub struct LoopbackServer {
    addr: String,
    shutdown: Arc<AtomicBool>,
    requests_count: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackServer {
    pub fn start<F>(handler: F) -> Self
    where
        F: Fn(&StubRequest) -> StubResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        listener
            .set_nonblocking(true)
            .expect("set nonblocking listener");

        let shutdown = Arc::new(AtomicBool::new(false));
        let requests_count = Arc::new(AtomicUsize::new(0));
        let shutdown_clone = Arc::clone(&shutdown);
        let count_clone = Arc::clone(&requests_count);
        let handler = Arc::new(handler);

        let handle = std::thread::spawn(move || {
            while !shutdown_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let h = Arc::clone(&handler);
                        let c = Arc::clone(&count_clone);
                        std::thread::spawn(move || {
                            handle_connection(stream, &*h, &c);
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::yield_now();
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr: format!("http://127.0.0.1:{port}"),
            shutdown,
            requests_count,
            handle: Some(handle),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.addr
    }

    pub fn request_count(&self) -> usize {
        self.requests_count.load(Ordering::SeqCst)
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_connection<F>(mut stream: TcpStream, handler: &F, count: &AtomicUsize)
where
    F: Fn(&StubRequest) -> StubResponse,
{
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    let mut headers = BTreeMap::new();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if kl == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.insert(kl, val);
        }
    }

    let mut body_buf = vec![0u8; content_len];
    if content_len > 0 {
        let _ = reader.read_exact(&mut body_buf);
    }
    let body = String::from_utf8_lossy(&body_buf).into_owned();

    count.fetch_add(1, Ordering::SeqCst);
    let req = StubRequest {
        method,
        path,
        headers,
        body,
    };
    let resp = handler(&req);

    let mut wire = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        resp.reason,
        resp.body.len()
    );
    for (k, v) in &resp.headers {
        wire.push_str(&format!("{k}: {v}\r\n"));
    }
    wire.push_str("\r\n");
    let _ = stream.write_all(wire.as_bytes());
    let _ = stream.write_all(resp.body.as_bytes());
    let _ = stream.flush();
}
