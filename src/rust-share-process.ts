import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, statSync } from 'node:fs'
import { isAbsolute, join } from 'node:path'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'

export type RustRole = 'read' | 'write'

export interface RustCredential {
  password: string
  role: RustRole
  /**
   * Rust requires an explicit value at its trust boundary. The DSH adapter
   * maps an omitted legacy value to `long`.
   */
  expiresIn: string
}

export interface RustCoreStartOptions {
  host: string
  port: number
  root: string
  readOnly: boolean
  token?: string
  rateLimitPerMin: number
  hideSensitive: boolean
  allowOpenAccess: boolean
  credentials: RustCredential[]
  maxUploadBytes: number
}

export interface RustShareStatus {
  fileCount: number
  dirCount: number
}

export interface RunningRustShare {
  readonly pid: number | undefined
  readonly port: number
  readonly host: string
  readonly root: string
  readonly readOnly: boolean
  readonly token: string
  readonly open: boolean
  status(): Promise<RustShareStatus>
  stop(): Promise<void>
}

/**
 * The complete DSH-to-native control surface. HTTP data never passes through
 * this interface.
 */
export interface RustShareProcess {
  start(
    options: RustCoreStartOptions,
    onUnexpectedExit?: (error: Error) => void,
  ): Promise<RunningRustShare>
}

type WireEvent = Record<string, unknown> & { event: string }

interface PendingCommand {
  resolve: (event: WireEvent) => void
}

const START_TIMEOUT_MS = 10_000
const STATUS_TIMEOUT_MS = 3_000
const STOP_TIMEOUT_MS = 4_000
const STDERR_LIMIT = 8_192

/**
 * Resolve the standalone Rust binary without involving a shell.
 *
 * `DSH_LAN_SHARE_RUST_BIN` is the supported packaging/operator override. The
 * package-local candidates match the commands documented in README.md.
 */
export function resolveRustCoreBinary(): string {
  const executable = process.platform === 'win32' ? 'dsh-lan-share-core.exe' : 'dsh-lan-share-core'
  const packageRoot = fileURLToPath(new URL('../', import.meta.url))
  const override = process.env.DSH_LAN_SHARE_RUST_BIN
  if (override && !isAbsolute(override)) {
    throw new Error('DSH_LAN_SHARE_RUST_BIN 必须是可执行文件的绝对路径')
  }
  const candidates = [
    override,
    join(packageRoot, 'rust-core', 'target', 'release', executable),
    join(packageRoot, 'rust-core', 'target', 'debug', executable),
  ].filter((candidate): candidate is string => Boolean(candidate))

  for (const candidate of candidates) {
    try {
      if (existsSync(candidate) && statSync(candidate).isFile()) return candidate
    } catch {
      // Try the remaining deterministic binary locations if this candidate races with removal.
    }
  }

  throw new Error(
    '未找到 Rust core 二进制。请先在仓库中运行 `npm run build:rust`，或通过 ' +
      '`DSH_LAN_SHARE_RUST_BIN` 指定 `dsh-lan-share-core` 可执行文件的绝对路径。',
  )
}

async function startRustShareProcess(
  options: RustCoreStartOptions,
  onUnexpectedExit?: (error: Error) => void,
): Promise<RunningRustShare> {
  const binary = resolveRustCoreBinary()
  const child = spawn(binary, [], {
    shell: false,
    windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  const output = createInterface({ input: child.stdout, crlfDelay: Infinity })
  const pending = new Map<string, PendingCommand>()

  let startedEvent: WireEvent | null = null
  let exitInfo: { code: number | null; signal: NodeJS.Signals | null } | null = null
  let stderr = ''
  let expectedExit = false
  let startupSettled = false
  let resolveStartup!: (event: WireEvent) => void
  let rejectStartup!: (error: Error) => void
  const startup = new Promise<WireEvent>((resolve, reject) => {
    resolveStartup = resolve
    rejectStartup = reject
  })
  const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => {
    child.once('close', (code, signal) => {
      exitInfo = { code, signal }
      resolve(exitInfo)
    })
  })

  const describeExit = (): string => {
    if (exitInfo) {
      return `Rust core 已退出（code=${exitInfo.code ?? 'null'}, signal=${exitInfo.signal ?? 'null'}）`
    }
    return 'Rust core 已退出'
  }
  const failPending = (error: Error): void => {
    for (const command of pending.values()) command.resolve({ event: 'internal-error', error })
    pending.clear()
  }
  const settleError = (error: Error): void => {
    if (!startupSettled) {
      startupSettled = true
      rejectStartup(error)
    }
  }
  const writeCommand = (payload: Record<string, unknown>): void => {
    if (exitInfo || child.stdin.destroyed || !child.stdin.writable) {
      throw new Error(describeExit())
    }
    child.stdin.write(`${JSON.stringify(payload)}\n`)
  }
  const request = async (
    command: 'status' | 'shutdown',
    timeoutMs: number,
  ): Promise<WireEvent> => {
    const id = randomUUID()
    const response = new Promise<WireEvent>((resolve) => pending.set(id, { resolve }))
    writeCommand({ command, id })
    const event = await withTimeout(
      response,
      timeoutMs,
      `Rust core 未在 ${timeoutMs}ms 内响应 ${command}`,
    )
    if (event.event === 'internal-error') throw event.error
    return event
  }

  child.stderr.setEncoding('utf8')
  child.stderr.on('data', (chunk: string) => {
    stderr = (stderr + chunk).slice(-STDERR_LIMIT)
  })
  child.stdin.on('error', (error) => {
    failPending(new Error(`Rust core 控制管道失败: ${error.message}`))
  })
  child.once('error', (error) => {
    const failure = new Error(`无法启动 Rust core（${binary}）: ${error.message}`)
    settleError(failure)
    failPending(failure)
  })
  child.once('close', (code, signal) => {
    const failure = new Error(
      `${describeExit()}${stderr.trim() ? `: ${stderr.trim()}` : ''}`,
    )
    settleError(failure)
    failPending(failure)
    if (startupSettled && startedEvent && !expectedExit) onUnexpectedExit?.(failure)
  })

  output.on('line', (line) => {
    let event: WireEvent
    try {
      const parsed: unknown = JSON.parse(line)
      if (!isRecord(parsed) || typeof parsed.event !== 'string') return
      event = parsed as WireEvent
    } catch {
      return
    }

    if (event.event === 'started' && !startupSettled) {
      startupSettled = true
      startedEvent = event
      resolveStartup(event)
      return
    }
    if (event.event === 'error' && !startupSettled) {
      const code = typeof event.code === 'string' ? event.code : 'START_FAILED'
      const message = typeof event.message === 'string' ? event.message : 'unknown startup error'
      settleError(new Error(`Rust core 启动失败（${code}）: ${message}`))
      return
    }
    if (
      (event.event === 'status' || event.event === 'shutdown') &&
      typeof event.id === 'string'
    ) {
      const command = pending.get(event.id)
      if (command) {
        pending.delete(event.id)
        command.resolve(event)
      }
    }
  })

  writeCommand({ command: 'start', ...options })
  let started: WireEvent
  try {
    started = await withTimeout(startup, START_TIMEOUT_MS, 'Rust core 启动超时')
  } catch (error) {
    expectedExit = true
    child.kill()
    throw error
  }

  const port = positiveInteger(started.port, 'port', 1, 65_535)
  const root = requiredString(started.root, 'root')
  const host = requiredString(started.host, 'host')
  const token = typeof started.token === 'string' ? started.token : ''
  const readOnly = started.readOnly === true
  const open = started.open === true
  let stopping: Promise<void> | null = null

  return {
    pid: child.pid,
    port,
    host,
    root,
    readOnly,
    token,
    open,
    async status(): Promise<RustShareStatus> {
      const event = await request('status', STATUS_TIMEOUT_MS)
      return {
        fileCount: nonNegativeInteger(event.fileCount, 'fileCount'),
        dirCount: nonNegativeInteger(event.dirCount, 'dirCount'),
      }
    },
    stop(): Promise<void> {
      stopping ??= stopProcess()
      return stopping
    },
  }

  async function stopProcess(): Promise<void> {
    expectedExit = true
    if (exitInfo) return
    try {
      await request('shutdown', STOP_TIMEOUT_MS)
      await waitForExit(child, exited, 1_000)
    } catch {
      if (!exitInfo) {
        child.kill()
        await waitForExit(child, exited, 1_000)
      }
    }
  }
}

function waitForExit(
  child: ChildProcessWithoutNullStreams,
  exited: Promise<{ code: number | null; signal: NodeJS.Signals | null }>,
  timeoutMs: number,
): Promise<void> {
  let timer: NodeJS.Timeout | undefined
  const timeout = new Promise<'timeout'>((resolve) => {
    timer = setTimeout(() => resolve('timeout'), timeoutMs)
    timer.unref()
  })
  return Promise.race([exited.then(() => 'exited' as const), timeout]).then(async (outcome) => {
    if (timer) clearTimeout(timer)
    if (outcome === 'timeout') {
      const killed = child.kill('SIGKILL')
      if (!killed) throw new Error('Rust core 未响应退出控制')
      let forcedTimer: NodeJS.Timeout | undefined
      const forcedTimeout = new Promise<false>((resolve) => {
        forcedTimer = setTimeout(() => resolve(false), 1_000)
        forcedTimer.unref()
      })
      const forcedExit = await Promise.race([exited.then(() => true as const), forcedTimeout])
      if (forcedTimer) clearTimeout(forcedTimer)
      if (!forcedExit) throw new Error('Rust core 被终止后仍未退出')
    }
  })
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, message: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error(message)), timeoutMs)
    timer.unref()
  })
  return Promise.race([promise, timeout]).finally(() => {
    if (timer) clearTimeout(timer)
  })
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function requiredString(value: unknown, field: string): string {
  if (typeof value !== 'string' || !value) throw new Error(`Rust core 返回了无效的 ${field}`)
  return value
}

function positiveInteger(value: unknown, field: string, min: number, max: number): number {
  if (!Number.isSafeInteger(value) || (value as number) < min || (value as number) > max) {
    throw new Error(`Rust core 返回了无效的 ${field}`)
  }
  return value as number
}

function nonNegativeInteger(value: unknown, field: string): number {
  if (!Number.isSafeInteger(value) || (value as number) < 0) {
    throw new Error(`Rust core 返回了无效的 ${field}`)
  }
  return value as number
}

export const rustShareProcess: RustShareProcess = {
  start: startRustShareProcess,
}
