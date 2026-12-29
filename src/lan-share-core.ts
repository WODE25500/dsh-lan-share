/**
 * dsh-lan-share 核心：工作区文件局域网 HTTP 共享服务器。
 *
 * 零依赖（node:http + node:fs）。让同一局域网内的手机/平板/其他电脑
 * 通过浏览器浏览、下载、上传本机工作区文件——不需要登录 DSH。
 *
 * 安全模型：
 * - token 门禁：启动时生成随机 token；访问需带 ?token= 或 X-Token 头；
 * - 路径边界：所有路径解析后必须位于共享根（工作区）内，../ 与绝对路径越界拒绝；
 * - 只读/读写：readOnly=true 时禁用上传/删除/移动等变更操作；
 * - 请求限流：每 IP 每分钟上限（默认 120），超限 429；
 * - 敏感文件：隐藏 .git、node_modules、.env、凭据类文件。
 */

import { createServer, type Server } from 'node:http'
import { readdirSync, statSync, createReadStream, createWriteStream, mkdirSync, rmSync, renameSync, existsSync, realpathSync } from 'node:fs'
import { join, resolve, relative, extname, basename, dirname, isAbsolute, sep } from 'node:path'
import { randomBytes } from 'node:crypto'
import { networkInterfaces } from 'node:os'
import { Transform } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import type { IncomingMessage, ServerResponse } from 'node:http'

export interface LanShareOptions {
  /** 监听端口（默认 3980）。 */
  port?: number
  /** 监听地址（默认 0.0.0.0 全局域网；收紧用 127.0.0.1）。 */
  host?: string
  /** 共享根目录（默认当前工作区）。 */
  root?: string
  /** 只读模式（默认 false；true 时禁止上传/删除/移动）。 */
  readOnly?: boolean
  /** 自定义 token（默认随机生成）。 */
  token?: string
  /** 每 IP 每分钟请求上限（默认 120）。 */
  rateLimitPerMin?: number
  /** 单次上传字节上限（默认 100 MiB）。 */
  maxUploadBytes?: number
  /** 是否隐藏 .env / 凭据类敏感文件（默认 true）。 */
  hideSensitive?: boolean
  /** 明确授权：豁免口令门禁（局域网内免口令访问）。默认 false。 */
  allowOpenAccess?: boolean
  /** 额外口令（含各自权限与到期时间）。 */
  credentials?: LanCredential[]
}

/** 访问权限档位。 */
export type LanRole = 'read' | 'write'

/** 单个口令。expiresAt 缺省=长期。 */
export interface LanCredential {
  password: string
  role: LanRole
  expiresAt?: number
}

export interface LanShareState {
  running: boolean
  port: number
  host: string
  root: string
  readOnly: boolean
  urls: string[]
  token: string
  lastError: string
  open: boolean
}

export const DEFAULT_PORT = 3980
export const DEFAULT_RATE_LIMIT = 120
export const DEFAULT_MAX_UPLOAD_BYTES = 100 * 1024 * 1024

const SENSITIVE_NAMES = new Set([
  '.env',
  '.credentials.yaml',
  'credentials.yaml',
  '.netrc',
  'id_rsa',
  'id_ed25519',
  '.dsh-mem.db',
  '.dsh-mem.db-wal',
  '.dsh-mem.db-shm',
  '.dsh-mem.db-journal',
])
const SENSITIVE_EXTS = new Set(['.pem', '.key', '.pfx', '.p12'])
const HIDDEN_DIRS = new Set(['node_modules', '.git', '.dsh', '__pycache__', '.venv', 'venv'])

/** 列出本机局域网 IPv4 地址。 */
export function lanIps(): string[] {
  const out: string[] = []
  const ifs = networkInterfaces()
  for (const name of Object.keys(ifs)) {
    for (const info of ifs[name] || []) {
      if (info.family === 'IPv4' && !info.internal) out.push(info.address)
    }
  }
  return out
}

/** 生成随机 token。 */
export function randomToken(bytes = 16): string {
  return randomBytes(bytes).toString('hex')
}

/** 解析「8h / 3d / 2mo / long」为绝对到期时间戳(ms)；长期返回 undefined，非空无效值抛错。 */
export function expiresAtFrom(expiresIn?: string): number | undefined {
  const raw = expiresIn ?? ''
  const s = raw.trim().toLowerCase()
  if (!s) {
    if (raw.length === 0) return undefined
    throw new Error(`无效的到期时间: ${expiresIn}`)
  }
  if (s === 'long' || s === 'permanent' || s === 'forever') return undefined
  const m = /^(\d+)\s*(h|hours?|d|days?|mo|months?)$/.exec(s)
  if (!m) throw new Error(`无效的到期时间: ${expiresIn}`)
  const n = Number(m[1])
  if (!Number.isSafeInteger(n) || n <= 0) throw new Error(`无效的到期时间: ${expiresIn}`)
  const u = m[2]!
  const mult = /^h/.test(u) ? 3_600_000 : /^d/.test(u) ? 86_400_000 : /^m/.test(u) ? 30 * 86_400_000 : undefined
  if (mult == null) throw new Error(`无效的到期时间: ${expiresIn}`)
  const expiresAt = Date.now() + n * mult
  if (!Number.isSafeInteger(expiresAt)) throw new Error(`无效的到期时间: ${expiresIn}`)
  return expiresAt
}

/** 校验路径位于根内；越界抛错。 */
export function resolveSafe(root: string, p: string): string {
  const abs = resolve(root, p || '.')
  const rootResolved = resolve(root)
  const rel = relative(rootResolved, abs)
  // 字符串守卫：.. 穿越 / 跨盘绝对路径(Win 下 relative 会返回绝对路径)
  if (rel === '..' || rel.startsWith('..' + sep) || isAbsolute(rel)) {
    throw new Error(`路径越界: ${p}`)
  }
  // 软链/别名指向根外：对最深的已存在祖先做 realpath，须仍落在根内
  let probe = abs
  while (!existsSync(probe) && probe !== dirname(probe)) probe = dirname(probe)
  try {
    const realProbe = realpathSync(probe)
    const rrel = relative(realpathSync(rootResolved), realProbe)
    if (rrel === '..' || rrel.startsWith('..' + sep) || isAbsolute(rrel)) {
      throw new Error(`路径越界(解析后): ${p}`)
    }
  } catch (e) {
    if (e instanceof Error && e.message.startsWith('路径越界')) throw e
    throw new Error(`路径不可访问: ${p}`)
  }
  return abs
}

function isSensitive(name: string, hide: boolean): boolean {
  if (!hide) return false
  return SENSITIVE_NAMES.has(name) || SENSITIVE_EXTS.has(extname(name).toLowerCase())
}

/** 列出目录（隐藏敏感/隐藏目录）。 */
export function listDir(root: string, relPath: string, hideSensitive: boolean): { name: string; type: 'dir' | 'file'; size: number }[] {
  const abs = resolveSafe(root, relPath)
  if (!statSync(abs).isDirectory()) throw new Error(`不是目录: ${relPath}`)
  const entries = readdirSync(abs, { withFileTypes: true })
  const out: { name: string; type: 'dir' | 'file'; size: number }[] = []
  for (const e of entries) {
    if (e.isDirectory() && HIDDEN_DIRS.has(e.name)) continue
    if (e.isFile() && isSensitive(e.name, hideSensitive)) continue
    let size = 0
    try {
      if (e.isFile()) size = statSync(join(abs, e.name)).size
    } catch {
      /* ignore */
    }
    out.push({ name: e.name, type: e.isDirectory() ? 'dir' : 'file', size })
  }
  out.sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === 'dir' ? -1 : 1))
  return out
}

/** 目录统计（用于状态展示）。 */
export function countFiles(root: string, hideSensitive: boolean): { files: number; dirs: number } {
  let files = 0
  let dirs = 0
  const walk = (d: string, depth: number) => {
    if (depth > 4) return
    let entries
    try {
      entries = readdirSync(d, { withFileTypes: true })
    } catch {
      return
    }
    for (const e of entries) {
      if (e.isDirectory()) {
        if (HIDDEN_DIRS.has(e.name)) continue
        dirs++
        walk(join(d, e.name), depth + 1)
      } else if (e.isFile() && !isSensitive(e.name, hideSensitive)) {
        files++
      }
    }
  }
  walk(root, 0)
  return { files, dirs }
}

/** 删除文件或空目录。 */
export function removeEntry(root: string, relPath: string): void {
  const abs = resolveSafe(root, relPath)
  rmSync(abs, { recursive: true, force: false })
}

/** 移动/重命名。 */
export function moveEntry(root: string, from: string, to: string): void {
  const absFrom = resolveSafe(root, from)
  const absTo = resolveSafe(root, to)
  if (absFrom === absTo) return
  renameSync(absFrom, absTo)
}

/**
 * 创建共享服务器。返回 { server, urls, token }。
 * 用 `state` 回调报告运行状态变化（可选）。
 */
export function createShareServer(
  opts: LanShareOptions,
  state?: (s: Partial<LanShareState>) => void,
): { server: Server; urls: string[]; token: string; port: number; host: string; open: boolean } {
  const port = opts.port ?? DEFAULT_PORT
  const host = opts.host ?? '0.0.0.0'
  const root = resolve(opts.root ?? process.cwd())
  const readOnly = opts.readOnly ?? false
  const token = opts.token ?? randomToken()
  const rateLimit = opts.rateLimitPerMin ?? DEFAULT_RATE_LIMIT
  const maxUploadBytes = opts.maxUploadBytes ?? DEFAULT_MAX_UPLOAD_BYTES
  if (!Number.isSafeInteger(maxUploadBytes) || maxUploadBytes <= 0) {
    throw new Error('maxUploadBytes 必须为正整数')
  }
  const hideSensitive = opts.hideSensitive ?? true
  const open = opts.allowOpenAccess ?? false

  // 口令表：现有 token 作为「长期 + write」的兼容全权口令
  const credMap = new Map<string, LanCredential>()
  if (token) credMap.set(token, { password: token, role: 'write' })
  for (const c of opts.credentials ?? []) {
    if (c && c.password) {
      const role: LanRole = c.role === 'write' ? 'write' : 'read'
      if (!credMap.has(c.password)) credMap.set(c.password, { password: c.password, role, expiresAt: c.expiresAt })
    }
  }

  const rateMap = new Map<string, number[]>()
  const urls = lanIps().map((ip) => (open ? `http://${ip}:${port}/` : `http://${ip}:${port}/?token=${token}`))

  const server = createServer((req, res) => {
    // CORS（同源浏览器不需要，但允许命令行/脚本访问）
    res.setHeader('Access-Control-Allow-Origin', '*')
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS')
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Token')
    if (req.method === 'OPTIONS') {
      res.writeHead(204)
      res.end()
      return
    }

    // 限流
    const ip = (req.socket.remoteAddress || '').replace(/^::ffff:/, '')
    const now = Date.now()
    const window = (rateMap.get(ip) || []).filter((t) => now - t < 60_000)
    if (window.length >= rateLimit) {
      res.writeHead(429, { 'Content-Type': 'text/plain', 'Retry-After': '60' })
      res.end('rate limited')
      return
    }
    window.push(now)
    rateMap.set(ip, window)

    // 口令/令牌校验：open 免口令全开；否则按口令表匹配，命中且未过期才放行
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`)
    let access: LanRole | null = null
    if (open) {
      access = 'write'
    } else {
      const qPass = url.searchParams.get('password') ?? url.searchParams.get('token')
      const rawH = req.headers['x-password'] ?? req.headers['x-token']
      const hPass = Array.isArray(rawH) ? rawH[0] : rawH
      const cred = (qPass ?? hPass) ? credMap.get((qPass ?? hPass) as string) : undefined
      if (cred && (cred.expiresAt == null || cred.expiresAt > Date.now())) {
        access = cred.role
      }
    }
    if (access === null) {
      // 首页给输入框，其余 API 直接 401
      if (url.pathname === '/' && req.method === 'GET') {
        res.writeHead(401, { 'Content-Type': 'text/html' })
        res.end(authPage())
        return
      }
      res.writeHead(401, { 'Content-Type': 'text/plain' })
      res.end('unauthorized')
      return
    }

    try {
      handle(req, res, url, root, readOnly, maxUploadBytes, hideSensitive, access, open)
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      res.writeHead(400, { 'Content-Type': 'text/plain' })
      res.end(`error: ${msg}`)
    }
  })

  server.on('error', (err: Error) => {
    state?.({ running: false, lastError: err.message })
  })

  return { server, urls, token, port, host, open }
}

function handle(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  root: string,
  readOnly: boolean,
  maxUploadBytes: number,
  hideSensitive: boolean,
  access: LanRole,
  open: boolean,
): void {
  const p = url.pathname

  // 首页（浏览器界面）
  if (p === '/' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' })
    res.end(indexHtml(access === 'write' && !readOnly, open))
    return
  }

  // 列出目录
  if (p === '/api/list' && req.method === 'GET') {
    const rel = url.searchParams.get('path') || '.'
    const entries = listDir(root, rel, hideSensitive)
    res.writeHead(200, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify({ path: rel, entries }))
    return
  }

  // 下载文件
  if (p === '/api/download' && req.method === 'GET') {
    const rel = url.searchParams.get('path') || ''
    if (!rel) throw new Error('缺少 path 参数')
    if (hideSensitive && (isSensitive(basename(rel), true) || rel.split(/[\\/]+/).some((s) => HIDDEN_DIRS.has(s)))) {
      throw new Error('隐藏文件：禁止下载')
    }
    const abs = resolveSafe(root, rel)
    if (!statSync(abs).isFile()) throw new Error('不是文件')
    const name = basename(abs)
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': `attachment; filename="${encodeURIComponent(name)}"`,
    })
    createReadStream(abs).pipe(res)
    return
  }

  // 上传（读写模式）
  if (p === '/api/upload' && req.method === 'POST') {
    if (access !== 'write') throw new Error('无写权限')
    if (readOnly) throw new Error('只读模式：禁止上传')
    const rel = url.searchParams.get('path') || ''
    if (!rel) throw new Error('缺少 path 参数')
    const abs = resolveSafe(root, rel)
    if (existsSync(abs) && statSync(abs).isDirectory()) throw new Error('目标已存在且为目录')
    mkdirSync(dirname(abs), { recursive: true })
    void uploadFile(req, res, abs, rel, maxUploadBytes)
    return
  }

  // 删除（读写模式）
  if (p === '/api/delete' && req.method === 'DELETE') {
    if (access !== 'write') throw new Error('无写权限')
    if (readOnly) throw new Error('只读模式：禁止删除')
    const rel = url.searchParams.get('path') || ''
    removeEntry(root, rel)
    res.writeHead(200, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify({ ok: true }))
    return
  }

  // 移动（读写模式）
  if (p === '/api/move' && req.method === 'POST') {
    if (access !== 'write') throw new Error('无写权限')
    if (readOnly) throw new Error('只读模式：禁止移动')
    const from = url.searchParams.get('from') || ''
    const to = url.searchParams.get('to') || ''
    moveEntry(root, from, to)
    res.writeHead(200, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify({ ok: true }))
    return
  }

  res.writeHead(404, { 'Content-Type': 'text/plain' })
  res.end('not found')
}

class UploadSizeLimitError extends Error {
  constructor(limit: number) {
    super(`上传内容超过 ${limit} 字节上限`)
    this.name = 'UploadSizeLimitError'
  }
}

async function uploadFile(
  req: IncomingMessage,
  res: ServerResponse,
  destination: string,
  rel: string,
  maxUploadBytes: number,
): Promise<void> {
  const declaredLength = Number(req.headers['content-length'])
  if (Number.isFinite(declaredLength) && declaredLength > maxUploadBytes) {
    req.resume()
    if (!res.destroyed) {
      res.writeHead(413, { 'Content-Type': 'text/plain' })
      res.end('upload too large')
    }
    return
  }

  const tempPath = join(dirname(destination), `.dsh-upload-${process.pid}-${randomToken()}.tmp`)
  let committed = false
  const cleanup = () => {
    if (committed) return
    try {
      rmSync(tempPath, { force: true })
    } catch {
      /* best-effort cleanup after a failed upload */
    }
  }

  try {
    await receiveUpload(req, res, tempPath, maxUploadBytes)
    renameSync(tempPath, destination)
    committed = true
    if (!res.destroyed) {
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ ok: true, path: rel }))
    }
  } catch (err) {
    cleanup()
    if (res.destroyed || res.writableEnded || res.headersSent) return
    if (err instanceof UploadSizeLimitError) {
      res.writeHead(413, { 'Content-Type': 'text/plain' })
      res.end('upload too large')
    } else if (req.aborted || req.destroyed) {
      res.writeHead(400, { 'Content-Type': 'text/plain' })
      res.end('upload aborted')
    } else {
      res.writeHead(500, { 'Content-Type': 'text/plain' })
      res.end('upload error')
    }
  } finally {
    cleanup()
  }
}

async function receiveUpload(
  req: IncomingMessage,
  res: ServerResponse,
  tempPath: string,
  maxUploadBytes: number,
): Promise<void> {
  const ws = createWriteStream(tempPath, { flags: 'wx' })
  let received = 0
  const limiter = new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      received += chunk.length
      if (received > maxUploadBytes) {
        callback(new UploadSizeLimitError(maxUploadBytes))
        return
      }
      callback(null, chunk)
    },
  })

  const onAborted = () => limiter.destroy(new Error('upload aborted'))
  const onRequestError = (err: Error) => limiter.destroy(err)
  const onResponseClose = () => {
    if (!res.writableEnded) limiter.destroy(new Error('client disconnected'))
  }

  req.once('aborted', onAborted)
  req.once('error', onRequestError)
  res.once('close', onResponseClose)
  const completion = pipeline(limiter, ws)
  req.pipe(limiter)

  try {
    await completion
    if (!req.complete) throw new Error('upload incomplete')
  } finally {
    req.off('aborted', onAborted)
    req.off('error', onRequestError)
    res.off('close', onResponseClose)
    req.unpipe(limiter)
    if (!req.readableEnded) req.resume()
  }
}

function authPage(): string {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>dsh-lan-share · 需要访问令牌</title>
<style>body{font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:80vh;background:#0f172a;color:#e2e8f0}form{background:#1e293b;padding:2rem;border-radius:12px;box-shadow:0 8px 30px rgba(0,0,0,.4)}input{display:block;width:100%;padding:.6rem;margin:.6rem 0 1rem;border-radius:6px;border:1px solid #475569;background:#0f172a;color:#e2e8f0}button{padding:.6rem 1.2rem;border:none;border-radius:6px;background:#3b82f6;color:#fff;cursor:pointer;font-size:1rem}</style>
</head><body><form method="get" action="/">
<h2>🔒 dsh-lan-share</h2>
<p style="color:#94a3b8">输入访问令牌（在 DSH 中运行 lan_share_status 查看）</p>
<input type="password" name="password" placeholder="访问口令/令牌" autofocus>
<button type="submit">进入</button>
</form></body></html>`
}

function indexHtml(canWrite: boolean, open: boolean): string {
  const modeBadge = open ? '🔓 免口令全开' : canWrite ? '✏️ 读写模式' : '🛡️ 只读模式'
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>dsh-lan-share · 工作区文件</title>
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:1rem;max-width:960px;margin:0 auto}
header{display:flex;align-items:center;gap:.75rem;flex-wrap:wrap;margin-bottom:1rem}
h1{font-size:1.25rem;margin:0}
.badge{font-size:.75rem;background:#1e293b;border:1px solid #334155;padding:.2rem .5rem;border-radius:999px;color:#94a3b8}
.crumbs{margin-bottom:.75rem;font-size:.9rem;display:flex;gap:.25rem;flex-wrap:wrap;align-items:center}
.crumbs a{color:#60a5fa;text-decoration:none}
.crumbs a:hover{text-decoration:underline}
table{width:100%;border-collapse:collapse;background:#1e293b;border-radius:8px;overflow:hidden}
th,td{padding:.6rem .75rem;text-align:left;border-bottom:1px solid #334155;font-size:.9rem}
th{background:#111827;color:#94a3b8;font-weight:600}
tr:hover td{background:#24344d}
a{color:#e2e8f0;text-decoration:none}
a.file{color:#93c5fd}
.size{color:#94a3b8;text-align:right;font-variant-numeric:tabular-nums}
.up{color:#34d399;cursor:pointer}
.del{color:#f87171;cursor:pointer;margin-left:.5rem}
.upload-zone{margin:1rem 0;border:2px dashed #475569;border-radius:8px;padding:1.25rem;text-align:center;color:#94a3b8;cursor:pointer}
.upload-zone.drag{background:#1e3a5f;border-color:#3b82f6}
input[type=file]{display:none}
.btn{padding:.45rem .9rem;border:none;border-radius:6px;background:#3b82f6;color:#fff;cursor:pointer;font-size:.85rem}
.empty{color:#64748b;text-align:center;padding:2rem}
@media(max-width:600px){th:nth-child(3),td:nth-child(3){display:none}}
</style></head><body>
<header><h1>📁 工作区文件</h1><span class="badge">${modeBadge}</span></header>
<div class="crumbs" id="crumbs"></div>
${canWrite ? `<div class="upload-zone" id="zone">点击或拖拽文件到此处上传到当前目录</div><input type="file" id="file" multiple>` : ''}
<table><thead><tr><th>名称</th><th>大小</th><th>操作</th></tr></thead><tbody id="tbody"></tbody></table>
<div class="empty" id="empty" style="display:none">（空目录）</div>
<script>
const tok = new URLSearchParams(location.search).get('password') || new URLSearchParams(location.search).get('token') || '';
const READONLY = ${!canWrite};
let cur = '.';
function q(p){return '?path='+encodeURIComponent(p)+(tok?'&password='+encodeURIComponent(tok):'')}
async function load(dir){
  const r = await fetch('/api/list'+q(dir));
  if(r.status===401){location.href='/';return}
  const data = await r.json();
  cur = data.path;
  renderCrumbs(data.path);
  const tb = document.getElementById('tbody'); tb.innerHTML='';
  document.getElementById('empty').style.display = data.entries.length?'none':'block';
  for(const e of data.entries){
    const tr=document.createElement('tr');
    const nameCell=document.createElement('td');
    if(e.type==='dir'){const a=document.createElement('a');a.textContent='📂 '+e.name;a.href='javascript:void(0)';a.onclick=()=>load(join(cur,e.name));nameCell.appendChild(a)}
    else{const a=document.createElement('a');a.className='file';a.textContent='📄 '+e.name;a.href='/api/download'+q(join(cur,e.name));nameCell.appendChild(a)}
    tr.appendChild(nameCell);
    const sizeCell=document.createElement('td');sizeCell.className='size';sizeCell.textContent=e.type==='dir'?'—':fmt(e.size);tr.appendChild(sizeCell);
    const opCell=document.createElement('td');
    if(e.type==='file'&&!READONLY){
      const del=document.createElement('span');del.className='del';del.textContent='删除';del.onclick=async()=>{if(confirm('删除 '+e.name+'？')){await fetch('/api/delete'+q(join(cur,e.name)),{method:'DELETE'});load(cur)}};opCell.appendChild(del)
    }
    tr.appendChild(opCell);
    tb.appendChild(tr);
  }
}
function join(a,b){return (a==='.'?'':a)+'/'+b}
function renderCrumbs(p){
  const el=document.getElementById('crumbs');el.innerHTML='';
  const parts=(p==='.'?'':p).split('/').filter(Boolean);
  const a=document.createElement('a');a.textContent='🏠 根目录';a.href='javascript:void(0)';a.onclick=()=>load('.');el.appendChild(a);
  let acc='';
  for(const pt of parts){acc=acc?acc+'/'+pt:pt;el.appendChild(document.createTextNode(' / '));const c=document.createElement('a');c.textContent=pt;c.href='javascript:void(0)';c.onclick=()=>load(acc);el.appendChild(c)}
}
function fmt(n){if(n<1024)return n+' B';if(n<1048576)return (n/1024).toFixed(1)+' KB';return (n/1048576).toFixed(1)+' MB'}
if(!READONLY){
  const zone=document.getElementById('zone'),file=document.getElementById('file');
  zone.onclick=()=>file.click();
  zone.ondragover=e=>{e.preventDefault();zone.classList.add('drag')};
  zone.ondragleave=()=>zone.classList.remove('drag');
  zone.ondrop=e=>{e.preventDefault();zone.classList.remove('drag');upload(e.dataTransfer.files)};
  file.onchange=()=>upload(file.files);
}
async function upload(files){
  for(const f of files){
    const path=join(cur,f.name);
    const fd=new FormData();fd.append('file',f);
    // 用 fetch + URL path 传递目录（FormData 只传内容）
    const r=await fetch('/api/upload?path='+encodeURIComponent(path)+(tok?'&password='+encodeURIComponent(tok):''),{method:'POST',body:f});
    if(!r.ok)alert('上传失败: '+path);
  }
  load(cur);
}
load('.');
</script></body></html>`
}
