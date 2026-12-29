use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use percent_encoding::percent_decode_str;
use serde::Serialize;
use tiny_http::{Header, Method, Request, Response, ResponseBox, Server, StatusCode};

use crate::auth::{AuthTable, Role};
use crate::paths::normalize_relative_path;
use crate::{CoreError, ShareConfig, ShareCore, ShareStatus};

const REQUEST_QUEUE_TIMEOUT: Duration = Duration::from_millis(25);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
const MAX_ACTIVE_CONNECTIONS: usize = 64;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupInfo {
    pub port: u16,
    pub host: String,
    pub root: String,
    pub read_only: bool,
    pub token: String,
    pub open: bool,
}

pub enum ControlCommand {
    Status { id: String },
    Shutdown { id: String },
}

pub enum ControlEvent {
    Status { id: String, status: ShareStatus },
    Shutdown { id: String },
}

pub struct BoundServer {
    server: Server,
    state: Arc<RuntimeState>,
    startup: StartupInfo,
}

impl BoundServer {
    pub fn bind(config: ShareConfig) -> Result<Self, CoreError> {
        let prepared = config.validate()?;
        let core = ShareCore::new(
            prepared.root.clone(),
            prepared.read_only,
            prepared.hide_sensitive,
            prepared.max_upload_bytes,
        )?;
        let server = Server::http((prepared.host.as_str(), prepared.port))
            .map_err(|error| CoreError::Config(format!("failed to bind HTTP server: {error}")))?;
        let bound_port = server
            .server_addr()
            .to_ip()
            .ok_or_else(|| CoreError::Config("HTTP server did not bind an IP address".to_owned()))?
            .port();
        let state = Arc::new(RuntimeState {
            core: Arc::new(core),
            auth: prepared.auth,
            rate_limiter: RateLimiter::new(prepared.rate_limit_per_min),
            open: prepared.open,
        });
        let startup = StartupInfo {
            port: bound_port,
            host: prepared.host,
            root: prepared.root.to_string_lossy().into_owned(),
            read_only: prepared.read_only,
            token: prepared.token,
            open: prepared.open,
        };
        Ok(Self {
            server,
            state,
            startup,
        })
    }

    #[must_use]
    pub fn startup_info(&self) -> &StartupInfo {
        &self.startup
    }

    pub fn run(
        self,
        commands: mpsc::Receiver<ControlCommand>,
        mut on_event: impl FnMut(ControlEvent),
    ) {
        let Self {
            server,
            state,
            startup: _,
        } = self;
        let mut workers = Vec::new();
        let mut exiting = false;
        let mut shutdown_id = None;

        while !exiting {
            loop {
                match commands.try_recv() {
                    Ok(command) => match command {
                        ControlCommand::Status { id } => on_event(ControlEvent::Status {
                            id,
                            status: state.core.count_files(),
                        }),
                        ControlCommand::Shutdown { id } => {
                            shutdown_id = Some(id);
                            exiting = true;
                        }
                    },
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        exiting = true;
                        break;
                    }
                }
            }
            if exiting {
                break;
            }

            match server.recv_timeout(REQUEST_QUEUE_TIMEOUT) {
                Ok(Some(request)) => {
                    workers.retain(|worker: &thread::JoinHandle<()>| !worker.is_finished());
                    if workers.len() >= MAX_ACTIVE_CONNECTIONS {
                        let _ = request.respond(with_common_headers(
                            Response::from_string("busy")
                                .with_status_code(StatusCode(503))
                                .with_header(content_type("text/plain")),
                        ));
                        continue;
                    }
                    let state = Arc::clone(&state);
                    workers.push(thread::spawn(move || handle_request(request, state)));
                }
                Ok(None) => {}
                Err(error) if error.kind() == io::ErrorKind::Other => break,
                Err(error) => {
                    eprintln!("dsh-lan-share-core: server receive error: {error}");
                    break;
                }
            }
        }

        drop(server);
        let deadline = Instant::now() + SHUTDOWN_GRACE;
        for worker in workers {
            while !worker.is_finished() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            if worker.is_finished() {
                let _ = worker.join();
            }
        }

        if let Some(id) = shutdown_id {
            on_event(ControlEvent::Shutdown { id });
        }
    }
}

struct RuntimeState {
    core: Arc<ShareCore>,
    auth: AuthTable,
    rate_limiter: RateLimiter,
    open: bool,
}

struct RateLimiter {
    limit: usize,
    windows: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl RateLimiter {
    fn new(limit: u32) -> Self {
        Self {
            limit: usize::try_from(limit).unwrap_or(usize::MAX),
            windows: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut windows = self
            .windows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !windows.contains_key(&ip) && windows.len() >= 4096 {
            windows.retain(|_, window| {
                while window
                    .front()
                    .is_some_and(|at| now.duration_since(*at) >= Duration::from_secs(60))
                {
                    window.pop_front();
                }
                !window.is_empty()
            });
            if windows.len() >= 4096 {
                return false;
            }
        }
        let window = windows.entry(ip).or_default();
        while window
            .front()
            .is_some_and(|at| now.duration_since(*at) >= Duration::from_secs(60))
        {
            window.pop_front();
        }
        if window.len() >= self.limit {
            return false;
        }
        window.push_back(now);
        true
    }
}

fn handle_request(mut request: Request, state: Arc<RuntimeState>) {
    if request.method() == &Method::Options {
        let _ = request.respond(with_common_headers(
            Response::empty(StatusCode(204)).with_header(content_type("text/plain")),
        ));
        return;
    }

    let remote_ip = request
        .remote_addr()
        .map(|address| address.ip())
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    if !state.rate_limiter.allow(remote_ip) {
        let _ = request.respond(with_common_headers(
            Response::from_string("rate limited")
                .with_status_code(StatusCode(429))
                .with_header(header("Retry-After", "60"))
                .with_header(content_type("text/plain")),
        ));
        return;
    }

    let url = request.url().to_owned();
    let (path, query) = split_url(&url);
    let credential = query_value(query, "password")
        .or_else(|| query_value(query, "token"))
        .or_else(|| header_value(&request, "X-Password"))
        .or_else(|| header_value(&request, "X-Token"));
    let Some(role) = state
        .auth
        .authorize(credential.as_deref(), std::time::SystemTime::now())
    else {
        if path == "/" && request.method() == &Method::Get {
            let _ = request.respond(with_common_headers(
                Response::from_string(AUTH_PAGE)
                    .with_status_code(StatusCode(401))
                    .with_header(content_type("text/html; charset=utf-8")),
            ));
        } else {
            let _ = request.respond(with_common_headers(
                Response::from_string("unauthorized")
                    .with_status_code(StatusCode(401))
                    .with_header(content_type("text/plain")),
            ));
        }
        return;
    };

    let response = dispatch(&mut request, path, query, role, &state);
    let _ = request.respond(response);
}

fn dispatch(
    request: &mut Request,
    path: &str,
    query: &str,
    role: Role,
    state: &RuntimeState,
) -> ResponseBox {
    let result = match (request.method(), path) {
        (&Method::Get, "/") => {
            let can_write = role == Role::Write && !state.core.read_only();
            return with_common_headers(
                Response::from_string(index_html(can_write, state.open))
                    .with_status_code(StatusCode(200))
                    .with_header(content_type("text/html; charset=utf-8")),
            );
        }
        (&Method::Get, "/api/list") => list_response(query, state),
        (&Method::Get, "/api/download") => download_response(query, state),
        (&Method::Post, "/api/upload") => upload_response(request, query, role, state),
        (&Method::Delete, "/api/delete") => delete_response(query, role, state),
        (&Method::Post, "/api/move") => move_response(query, role, state),
        _ => Err(CoreError::NotFound),
    };

    match result {
        Ok(response) => response,
        Err(error) => {
            let status = error.http_status();
            with_common_headers(
                Response::from_string(error.public_message())
                    .with_status_code(StatusCode(status))
                    .with_header(content_type("text/plain")),
            )
        }
    }
}

fn list_response(query: &str, state: &RuntimeState) -> Result<ResponseBox, CoreError> {
    let value = query_value(query, "path").unwrap_or_else(|| ".".to_owned());
    let path = normalize_relative_path(&value)?;
    let entries = state.core.list(&path)?;
    let body = serde_json::json!({ "path": path.display(), "entries": entries }).to_string();
    Ok(json_response(body, 200))
}

fn download_response(query: &str, state: &RuntimeState) -> Result<ResponseBox, CoreError> {
    let value = query_value(query, "path").ok_or(CoreError::InvalidPath)?;
    if value.is_empty() {
        return Err(CoreError::InvalidPath);
    }
    let path = normalize_relative_path(&value)?;
    let (file, length) = state.core.open_download(&path)?;
    let length =
        usize::try_from(length).map_err(|_| CoreError::Io(io::ErrorKind::InvalidData.into()))?;
    let name = path.file_name()?.to_string_lossy();
    let disposition = format!("attachment; filename=\"{}\"", encode_filename(&name));
    let mut response = Response::new(
        StatusCode(200),
        vec![
            content_type("application/octet-stream"),
            header("Content-Disposition", &disposition),
        ],
        file,
        Some(length),
        None,
    );
    response.add_header(header("Cache-Control", "no-store"));
    Ok(with_common_headers(response))
}

fn upload_response(
    request: &mut Request,
    query: &str,
    role: Role,
    state: &RuntimeState,
) -> Result<ResponseBox, CoreError> {
    state.core.ensure_writable(role)?;
    let value = query_value(query, "path").ok_or(CoreError::InvalidPath)?;
    if value.is_empty() {
        return Err(CoreError::InvalidPath);
    }
    let path = normalize_relative_path(&value)?;
    let declared_length = request.body_length();
    let total = state
        .core
        .upload(&path, request.as_reader(), declared_length)?;
    let body = serde_json::json!({ "ok": true, "path": path.display(), "size": total }).to_string();
    Ok(json_response(body, 200))
}

fn delete_response(
    query: &str,
    role: Role,
    state: &RuntimeState,
) -> Result<ResponseBox, CoreError> {
    state.core.ensure_writable(role)?;
    let value = query_value(query, "path").ok_or(CoreError::InvalidPath)?;
    let path = normalize_relative_path(&value)?;
    state.core.remove(&path)?;
    Ok(json_response(r#"{"ok":true}"#.to_owned(), 200))
}

fn move_response(query: &str, role: Role, state: &RuntimeState) -> Result<ResponseBox, CoreError> {
    state.core.ensure_writable(role)?;
    let from = query_value(query, "from").ok_or(CoreError::InvalidPath)?;
    let to = query_value(query, "to").ok_or(CoreError::InvalidPath)?;
    state.core.move_entry(
        &normalize_relative_path(&from)?,
        &normalize_relative_path(&to)?,
    )?;
    Ok(json_response(r#"{"ok":true}"#.to_owned(), 200))
}

fn json_response(body: String, status: u16) -> ResponseBox {
    with_common_headers(
        Response::from_string(body)
            .with_status_code(StatusCode(status))
            .with_header(content_type("application/json")),
    )
}

fn with_common_headers<R: io::Read + Send + 'static>(mut response: Response<R>) -> ResponseBox {
    response.add_header(header("Access-Control-Allow-Origin", "*"));
    response.add_header(header(
        "Access-Control-Allow-Methods",
        "GET, POST, DELETE, OPTIONS",
    ));
    response.add_header(header(
        "Access-Control-Allow-Headers",
        "Content-Type, X-Token, X-Password",
    ));
    response.add_header(header("X-Content-Type-Options", "nosniff"));
    response.boxed()
}

fn content_type(value: &str) -> Header {
    header("Content-Type", value)
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).unwrap_or_else(|_| {
        Header::from_bytes(&b"X-Invalid-Header"[..], &b"1"[..]).expect("static header")
    })
}

fn split_url(url: &str) -> (&str, &str) {
    match url.split_once('?') {
        Some((path, query)) => (path, query),
        None => (url, ""),
    }
}

fn query_value(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let (encoded_key, encoded_value) = pair.split_once('=').unwrap_or((pair, ""));
        if !matches!(decode_component(encoded_key), Ok(decoded) if decoded == key) {
            continue;
        }
        return decode_component(encoded_value).ok();
    }
    None
}

fn decode_component(value: &str) -> Result<String, CoreError> {
    let plus_decoded = value.replace('+', " ");
    percent_decode_str(&plus_decoded)
        .decode_utf8()
        .map(|value| value.into_owned())
        .map_err(|_| CoreError::InvalidPath)
}

fn header_value(request: &Request, name: &'static str) -> Option<String> {
    request
        .headers()
        .iter()
        .find(|header| header.field.equiv(name))
        .map(|header| header.value.as_str().to_owned())
}

fn encode_filename(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

const AUTH_PAGE: &str = r##"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>dsh-lan-share · 需要访问令牌</title>
<style>body{font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:80vh;background:#0f172a;color:#e2e8f0}form{background:#1e293b;padding:2rem;border-radius:12px;box-shadow:0 8px 30px rgba(0,0,0,.4)}input{display:block;width:100%;padding:.6rem;margin:.6rem 0 1rem;border-radius:6px;border:1px solid #475569;background:#0f172a;color:#e2e8f0}button{padding:.6rem 1.2rem;border:none;border-radius:6px;background:#3b82f6;color:#fff;cursor:pointer;font-size:1rem}</style>
</head><body><form method="get" action="/">
<h2>🔒 dsh-lan-share</h2>
<p style="color:#94a3b8">输入访问令牌（在 DSH 中运行 lan_share_status 查看）</p>
<input type="password" name="password" placeholder="访问口令/令牌" autofocus>
<button type="submit">进入</button>
</form></body></html>"##;

fn index_html(can_write: bool, open: bool) -> String {
    let mode_badge = if open {
        "🔓 免口令全开"
    } else if can_write {
        "✏️ 读写模式"
    } else {
        "🛡️ 只读模式"
    };
    INDEX_PAGE
        .replace("__MODE_BADGE__", mode_badge)
        .replace("__CAN_WRITE__", if can_write { "true" } else { "false" })
        .replace("__READ_ONLY__", if can_write { "false" } else { "true" })
}

const INDEX_PAGE: &str = r##"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>dsh-lan-share · 工作区文件</title>
<style>
:root{color-scheme:dark}*{box-sizing:border-box}body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:0 auto;padding:1rem;max-width:960px}header{display:flex;align-items:center;gap:.75rem;flex-wrap:wrap;margin-bottom:1rem}h1{font-size:1.25rem;margin:0}.badge{font-size:.75rem;background:#1e293b;border:1px solid #334155;padding:.2rem .5rem;border-radius:999px;color:#94a3b8}.crumbs{margin-bottom:.75rem;font-size:.9rem;display:flex;gap:.25rem;flex-wrap:wrap;align-items:center}.crumbs a{color:#60a5fa;text-decoration:none}table{width:100%;border-collapse:collapse;background:#1e293b;border-radius:8px;overflow:hidden}th,td{padding:.6rem .75rem;text-align:left;border-bottom:1px solid #334155;font-size:.9rem}th{background:#111827;color:#94a3b8;font-weight:600}tr:hover td{background:#24344d}a{color:#e2e8f0;text-decoration:none}a.file{color:#93c5fd}.size{color:#94a3b8;text-align:right}.up{color:#34d399;cursor:pointer}.del{color:#f87171;cursor:pointer;margin-left:.5rem}.upload-zone{margin:1rem 0;border:2px dashed #475569;border-radius:8px;padding:1.25rem;text-align:center;color:#94a3b8;cursor:pointer}.upload-zone.drag{background:#1e3a5f;border-color:#3b82f6}input[type=file]{display:none}.empty{color:#64748b;text-align:center;padding:2rem}@media(max-width:600px){th:nth-child(3),td:nth-child(3){display:none}}
</style></head><body>
<header><h1>📁 工作区文件</h1><span class="badge">__MODE_BADGE__</span></header>
<div class="crumbs" id="crumbs"></div>
<div id="write"></div>
<table><thead><tr><th>名称</th><th>大小</th><th>操作</th></tr></thead><tbody id="tbody"></tbody></table>
<div class="empty" id="empty" style="display:none">（空目录）</div>
<script>
const READONLY=__READ_ONLY__;
if(__CAN_WRITE__){document.getElementById('write').innerHTML='<div class="upload-zone" id="zone">点击或拖拽文件到此处上传到当前目录</div><input type="file" id="file" multiple>'}
const tok=new URLSearchParams(location.search).get('password')||new URLSearchParams(location.search).get('token')||'';
let cur='.';
function q(p){return '?path='+encodeURIComponent(p)+(tok?'&password='+encodeURIComponent(tok):'')}
async function load(dir){const r=await fetch('/api/list'+q(dir));if(r.status===401){location.href='/';return}const data=await r.json();cur=data.path;renderCrumbs(data.path);const tb=document.getElementById('tbody');tb.innerHTML='';document.getElementById('empty').style.display=data.entries.length?'none':'block';for(const e of data.entries){const tr=document.createElement('tr'),nc=document.createElement('td');if(e.type==='dir'){const a=document.createElement('a');a.textContent='📂 '+e.name;a.href='javascript:void(0)';a.onclick=()=>load(join(cur,e.name));nc.appendChild(a)}else{const a=document.createElement('a');a.className='file';a.textContent='📄 '+e.name;a.href='/api/download'+q(join(cur,e.name));nc.appendChild(a)}tr.appendChild(nc);const sc=document.createElement('td');sc.className='size';sc.textContent=e.type==='dir'?'—':fmt(e.size);tr.appendChild(sc);const oc=document.createElement('td');if(e.type==='file'&&!READONLY){const del=document.createElement('span');del.className='del';del.textContent='删除';del.onclick=async()=>{if(confirm('删除 '+e.name+'？')){await fetch('/api/delete'+q(join(cur,e.name)),{method:'DELETE'});load(cur)}};oc.appendChild(del)}tr.appendChild(oc);tb.appendChild(tr)}}
function join(a,b){return (a==='.'?'':a)+'/'+b}function renderCrumbs(p){const el=document.getElementById('crumbs');el.innerHTML='';const parts=(p==='.'?'':p).split('/').filter(Boolean),a=document.createElement('a');a.textContent='🏠 根目录';a.href='javascript:void(0)';a.onclick=()=>load('.');el.appendChild(a);let acc='';for(const pt of parts){acc=acc?acc+'/'+pt:pt;el.appendChild(document.createTextNode(' / '));const c=document.createElement('a');c.textContent=pt;c.href='javascript:void(0)';c.onclick=()=>load(acc);el.appendChild(c)}}function fmt(n){if(n<1024)return n+' B';if(n<1048576)return (n/1024).toFixed(1)+' KB';return (n/1048576).toFixed(1)+' MB'}
if(!READONLY){const zone=document.getElementById('zone'),file=document.getElementById('file');zone.onclick=()=>file.click();zone.ondragover=e=>{e.preventDefault();zone.classList.add('drag')};zone.ondragleave=()=>zone.classList.remove('drag');zone.ondrop=e=>{e.preventDefault();zone.classList.remove('drag');upload(e.dataTransfer.files)};file.onchange=()=>upload(file.files)}
async function upload(files){for(const f of files){const path=join(cur,f.name),r=await fetch('/api/upload?path='+encodeURIComponent(path)+(tok?'&password='+encodeURIComponent(tok):''),{method:'POST',body:f});if(!r.ok)alert('上传失败: '+path)}load(cur)}load('.');
</script></body></html>"##;

pub fn run_bound_server(
    server: BoundServer,
    commands: mpsc::Receiver<ControlCommand>,
    on_event: impl FnMut(ControlEvent),
) {
    server.run(commands, on_event);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_decoding_accepts_percent_and_plus_encoded_values() {
        assert_eq!(
            query_value("path=sub%2Ffile+name.txt&token=x", "path").as_deref(),
            Some("sub/file name.txt")
        );
    }

    #[test]
    fn filename_encoding_cannot_inject_response_headers() {
        assert_eq!(encode_filename("a\r\nb.txt"), "a%0D%0Ab.txt");
    }
}
