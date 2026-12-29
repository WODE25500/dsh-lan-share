/**
 * dsh-lan-share 插件入口。
 *
 * 工作区文件局域网 HTTP 共享：手机/平板/同网电脑用浏览器直接浏览、下载、
 * 上传本机工作区文件——不需要登录 DSH。零依赖（node:http）。
 *
 * 工具：
 *   - lan_share_status  查看共享状态（端口/地址/token/只读/统计）
 *   - lan_share_start   启动共享（可指定端口/token/只读模式）
 *   - lan_share_stop    停止共享
 *
 * settings 命名空间 `lan-share`（可选）：
 *   port / host / readOnly / rateLimitPerMin / hideSensitive
 *
 * 安全：token 门禁；路径边界（工作区内）；只读模式禁变更；每 IP 限流；
 * 隐藏 .env / 密钥 / node_modules / .git。
 *
 * 接入方式：cordis.yml 追加
 *   - id: tool-lan-share
 *     name: 'dsh-lan-share'
 */

import type { Context } from '@deepseek-ai/cordis'
import { defineTool } from '@deepseek-ai/dsh-tools'
import { settingsNamespace } from '@deepseek-ai/dsh-settings'
import Schema from '@deepseek-ai/schemastery'
import {
  createShareServer,
  lanIps,
  countFiles,
  resolveSafe,
  expiresAtFrom,
  DEFAULT_PORT,
  DEFAULT_RATE_LIMIT,
  type LanShareState,
  type LanShareOptions,
} from './lan-share-core.js'
import {
  rustShareProcess,
  type RunningRustShare,
  type RustCredential,
} from './rust-share-process.js'

export const name = 'dsh-lan-share'
export const inject = ['tools']

const NS = settingsNamespace('lan-share')
const DEFAULT_MAX_UPLOAD_BYTES = 100 * 1024 * 1024
const MAX_CONFIGURED_UPLOAD_BYTES = 10 * 1024 * 1024 * 1024

type LanShareBackend = 'typescript' | 'rust'

interface LanShareSettings {
  backend: LanShareBackend
  port: number
  host: string
  readOnly: boolean
  rateLimitPerMin: number
  maxUploadBytes: number
  hideSensitive: boolean
  allowOpenAccess: boolean
  passwords: { password: string; role: 'read' | 'write'; expiresIn?: string }[]
}

const DEFAULT_SETTINGS: LanShareSettings = {
  backend: 'typescript',
  port: DEFAULT_PORT,
  host: '0.0.0.0',
  readOnly: false,
  rateLimitPerMin: DEFAULT_RATE_LIMIT,
  maxUploadBytes: DEFAULT_MAX_UPLOAD_BYTES,
  hideSensitive: true,
  allowOpenAccess: false,
  passwords: [],
}

const LanShareSettingsSchema = Schema.object({
  backend: Schema.string()
    .default('typescript')
    .description('后端：typescript（默认回退）| rust（显式 opt-in）'),
  port: Schema.number().min(1024).max(65535).default(DEFAULT_PORT).description('监听端口'),
  host: Schema.string().default('0.0.0.0').description('监听地址（0.0.0.0=全局域网；127.0.0.1=仅本机）'),
  readOnly: Schema.boolean().default(false).description('只读模式（禁止上传/删除/移动）'),
  rateLimitPerMin: Schema.number().min(1).max(10000).default(DEFAULT_RATE_LIMIT).description('每 IP 每分钟请求上限'),
  maxUploadBytes: Schema.number()
    .min(1)
    .max(MAX_CONFIGURED_UPLOAD_BYTES)
    .default(DEFAULT_MAX_UPLOAD_BYTES)
    .description('Rust backend 的单次上传上限（字节）'),
  hideSensitive: Schema.boolean().default(true).description('隐藏 .env/密钥/凭据类文件'),
  allowOpenAccess: Schema.boolean().default(false).description('明确授权：豁免口令门禁（局域网内免口令访问）'),
  passwords: Schema.array(
    Schema.object({
      password: Schema.string().required().description('口令（允许弱口令）'),
      role: Schema.string().default('read').description('角色：read | write'),
      expiresIn: Schema.string().description('到期：8h / 3d / 2mo / long'),
    }),
  )
    .default([])
    .description('预设口令列表'),
})

export function apply(ctx: Context): void {
  // settings（可选）
  const getSettings = (): LanShareSettings => {
    try {
      const scope = ctx.settings?.get(NS)
      if (scope && typeof scope === 'object') {
        return { ...DEFAULT_SETTINGS, ...(scope as Partial<LanShareSettings>) }
      }
    } catch {
      /* 回退默认 */
    }
    return DEFAULT_SETTINGS
  }
  try {
    ctx.inject(['settings'], (settingsCtx) => {
      settingsCtx.settings.register(NS, LanShareSettingsSchema, { applies: 'live' })
    })
  } catch {
    /* settings 不可用 */
  }

  // 共享服务器状态
  let server: ReturnType<typeof createShareServer> | null = null
  let rustCore: RunningRustShare | null = null
  let currentRoot = process.cwd()
  let currentReadOnly = DEFAULT_SETTINGS.readOnly
  let currentPort = DEFAULT_SETTINGS.port
  let currentHost = DEFAULT_SETTINGS.host
  let currentToken = ''
  let currentOpen = false
  let lastError = ''

  const workspaceOf = (exec: { agent?: { session?: { header?: { cwd?: string } } } }): string =>
    exec.agent?.session?.header?.cwd || process.cwd()

  const stop = async (): Promise<boolean> => {
    let wasRunning = false
    if (server) {
      wasRunning = true
      try {
        server.server.close()
      } catch {
        /* ignore */
      }
      server = null
    }
    if (rustCore) {
      wasRunning = true
      const running = rustCore
      rustCore = null
      await running.stop()
    }
    return wasRunning
  }
  ctx.effect(() => () => {
    void stop().catch((error: unknown) => {
      lastError = error instanceof Error ? error.message : String(error)
    })
  })

  const stateOf = (): LanShareState => {
    const running = server !== null || rustCore !== null
    const activePort = running ? currentPort : DEFAULT_SETTINGS.port
    const activeHost = running ? currentHost : DEFAULT_SETTINGS.host
    const activeToken = running ? currentToken : ''
    const activeOpen = running && currentOpen
    const tokenQuery =
      !activeOpen && activeToken ? `?token=${encodeURIComponent(activeToken)}` : ''
    const urls = server
      ? server.urls
      : lanIps().map((ip) => `http://${ip}:${activePort}/${tokenQuery}`)
    return {
      running,
      port: activePort,
      host: activeHost,
      root: currentRoot,
      readOnly: currentReadOnly,
      urls,
      token: activeToken,
      lastError,
      open: activeOpen,
    }
  }

  ctx.tools.register(
    defineTool({
      name: 'lan_share_status',
      description:
        'Show the LAN file-share status: running or not, root directory, read-only mode, access URLs ' +
        '(with token), and file/dir counts. Use to get the address to open on a phone or other computer.',
      parameters: {},
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: value }],
      },
      execute: async () => {
        const s = stateOf()
        let files: number
        let dirs: number
        if (rustCore) {
          const status = await rustCore.status()
          files = status.fileCount
          dirs = status.dirCount
        } else {
          const counted = countFiles(currentRoot, getSettings().hideSensitive)
          files = counted.files
          dirs = counted.dirs
        }
        return JSON.stringify({ ...s, fileCount: files, dirCount: dirs }, null, 1)
      },
      timeoutMs: 3000,
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'lan_share_start',
      description:
        'Start the LAN file share server so devices on the same network can browse/download/upload ' +
        'the workspace via a browser (http://<LAN-IP>:port/?token=...). All paths stay inside the ' +
        'workspace; readOnly=true disables upload/delete/move. Returns the access URLs and token.',
      parameters: {
        port: {
          type: 'integer',
          description: `Listen port (default ${DEFAULT_PORT}).`,
        },
        backend: {
          type: 'string',
          description: 'Runtime backend for this share: typescript (default fallback) or rust (explicit opt-in).',
        },
        maxUploadBytes: {
          type: 'integer',
          description: `Rust-backend maximum upload size in bytes (default ${DEFAULT_MAX_UPLOAD_BYTES}).`,
        },
        readOnly: {
          type: 'boolean',
          description: 'Read-only mode: browse/download only, no upload/delete/move (default from settings).',
        },
        token: {
          type: 'string',
          description: 'Custom access token (default: random).',
        },
        dir: {
          type: 'string',
          description: 'Subdirectory of the workspace to share (default: workspace root).',
        },
        open: {
          type: 'boolean',
          description: 'Explicit authorization: no-token / full LAN access (default from settings).',
        },
        passwords: {
          type: 'array',
          items: {
            type: 'object',
            additionalProperties: false,
            properties: {
              password: { type: 'string' },
              role: { type: 'string' },
              expiresIn: { type: 'string' },
            },
          },
          description: 'Additional passwords, each with a role and optional expiry (8h/3d/2mo/long).',
        },
      },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: value }],
      },
      execute: async (args, exec) => {
        const settings = getSettings()
        const ws = workspaceOf(exec)
        const backend = parseBackend(args.backend, settings.backend)
        const port = parseIntegerInRange(
          typeof args.port === 'number' ? args.port : settings.port,
          'port',
          1,
          65_535,
        )
        const maxUploadBytes = parseIntegerInRange(
          typeof args.maxUploadBytes === 'number'
            ? args.maxUploadBytes
            : settings.maxUploadBytes,
          'maxUploadBytes',
          1,
          MAX_CONFIGURED_UPLOAD_BYTES,
        )
        const token = typeof args.token === 'string' && args.token ? args.token : undefined
        if (token && Buffer.byteLength(token, 'utf8') > 4096) {
          throw new Error('lan_share_start 失败: token 过长')
        }
        // dir 是工作区子目录
        const pwInput = Array.isArray(args.passwords) && args.passwords.length
          ? args.passwords
          : settings.passwords
        const credentials = parseCredentials(pwInput)
        const opts: LanShareOptions = {
          port,
          host: settings.host,
          root: typeof args.dir === 'string' && args.dir ? joinSafe(ws, args.dir) : ws,
          readOnly: typeof args.readOnly === 'boolean' ? args.readOnly : settings.readOnly,
          token,
          allowOpenAccess: typeof args.open === 'boolean' ? args.open : settings.allowOpenAccess,
          credentials: credentials.map((credential) => ({
            password: credential.password,
            role: credential.role,
            expiresAt: expiresAtFrom(credential.expiresIn),
          })),
          rateLimitPerMin: settings.rateLimitPerMin,
          hideSensitive: settings.hideSensitive,
        }
        try {
          await stop()
        } catch (err) {
          lastError = err instanceof Error ? err.message : String(err)
          throw new Error(`lan_share_start 失败: 无法停止现有共享: ${lastError}`)
        }
        currentReadOnly = opts.readOnly!
        currentRoot = opts.root!
        currentPort = port
        currentHost = settings.host
        currentOpen = opts.allowOpenAccess!
        currentToken = ''
        try {
          if (backend === 'rust') {
            const running = await rustShareProcess.start(
              {
                host: settings.host,
                port,
                root: opts.root!,
                readOnly: opts.readOnly!,
                token: opts.token,
                rateLimitPerMin: settings.rateLimitPerMin,
                hideSensitive: settings.hideSensitive,
                allowOpenAccess: opts.allowOpenAccess!,
                credentials: credentials.map(
                  (credential): RustCredential => ({
                    password: credential.password,
                    role: credential.role,
                    expiresIn: credential.expiresIn,
                  }),
                ),
                maxUploadBytes,
              },
              (error) => {
                if (rustCore === running) {
                  rustCore = null
                  lastError = error.message
                }
              },
            )
            rustCore = running
            currentRoot = running.root
            currentReadOnly = running.readOnly
            currentPort = running.port
            currentHost = running.host
            currentToken = running.token
            currentOpen = running.open
            return JSON.stringify({ ok: true, ...stateOf() }, null, 1)
          }

          server = createShareServer(opts, (s) => {
            if (s.lastError !== undefined) lastError = s.lastError
          })
          currentToken = server.token
          currentOpen = server.open
          await new Promise<void>((resolvePromise, reject) => {
            server!.server.once('error', reject)
            server!.server.listen(opts.port, opts.host, () => {
              server!.server.removeListener('error', reject)
              resolvePromise()
            })
          })
          return JSON.stringify({ ok: true, ...stateOf() }, null, 1)
        } catch (err) {
          server = null
          rustCore = null
          currentToken = ''
          lastError = err instanceof Error ? err.message : String(err)
          throw new Error(`lan_share_start 失败: ${lastError}`)
        }
      },
      timeoutMs: 5000,
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'lan_share_stop',
      description: 'Stop the LAN file share server (if running).',
      parameters: {},
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: value }],
      },
      execute: async () => {
        const wasRunning = server !== null || rustCore !== null
        await stop()
        return JSON.stringify({ ok: true, wasRunning })
      },
      timeoutMs: 3000,
    }),
  )
}

/** 子目录安全拼接（工作区内，复用 resolveSafe 的越界+软链校验）。 */
function joinSafe(root: string, sub: string): string {
  return resolveSafe(root, sub)
}

function parseBackend(value: unknown, fallback: LanShareBackend): LanShareBackend {
  const candidate = value === undefined ? fallback : value
  if (candidate !== 'typescript' && candidate !== 'rust') {
    throw new Error('lan_share_start 失败: backend 必须是 typescript 或 rust')
  }
  return candidate
}

function parseIntegerInRange(
  value: unknown,
  field: string,
  minimum: number,
  maximum: number,
): number {
  if (!Number.isSafeInteger(value) || (value as number) < minimum || (value as number) > maximum) {
    throw new Error(`lan_share_start 失败: ${field} 必须是 ${minimum}..${maximum} 的整数`)
  }
  return value as number
}

function parseCredentials(
  input: unknown,
): { password: string; role: 'read' | 'write'; expiresIn: string }[] {
  if (!Array.isArray(input)) {
    throw new Error('lan_share_start 失败: passwords 必须是数组')
  }
  return input.map((entry, index) => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error(`lan_share_start 失败: passwords[${index}] 必须是对象`)
    }
    const candidate = entry as { password?: unknown; role?: unknown; expiresIn?: unknown }
    if (typeof candidate.password !== 'string' || candidate.password.length === 0) {
      throw new Error(`lan_share_start 失败: passwords[${index}].password 不能为空`)
    }
    if (Buffer.byteLength(candidate.password, 'utf8') > 4096) {
      throw new Error(`lan_share_start 失败: passwords[${index}].password 过长`)
    }
    const role = candidate.role === undefined ? 'read' : candidate.role
    if (role !== 'read' && role !== 'write') {
      throw new Error(`lan_share_start 失败: passwords[${index}].role 必须是 read 或 write`)
    }
    if (
      candidate.expiresIn !== undefined &&
      candidate.expiresIn !== '' &&
      typeof candidate.expiresIn !== 'string'
    ) {
      throw new Error(`lan_share_start 失败: passwords[${index}].expiresIn 必须是字符串`)
    }
    const expiresIn = normalizeExpiresIn(candidate.expiresIn, index)
    return {
      password: candidate.password,
      role,
      expiresIn,
    }
  })
}

function normalizeExpiresIn(value: unknown, index: number): string {
  if (value === undefined || value === '') return 'long'
  if (typeof value !== 'string') {
    throw new Error(`lan_share_start 失败: passwords[${index}].expiresIn 必须是字符串`)
  }
  const normalized = value.trim().toLowerCase()
  if (!normalized) {
    throw new Error(`lan_share_start 失败: passwords[${index}].expiresIn 无效`)
  }
  if (normalized === 'long' || normalized === 'permanent' || normalized === 'forever') {
    return normalized
  }
  const match = /^(\d+)\s*(h|hours?|d|days?|mo|months?)$/.exec(normalized)
  const amount = match ? Number(match[1]) : Number.NaN
  if (!match || !Number.isSafeInteger(amount) || amount <= 0) {
    throw new Error(`lan_share_start 失败: passwords[${index}].expiresIn 无效`)
  }
  const multiplier = /^h/.test(match[2]!)
    ? 3_600_000
    : /^d/.test(match[2]!)
      ? 86_400_000
      : 30 * 86_400_000
  if (!Number.isSafeInteger(Date.now() + amount * multiplier)) {
    throw new Error(`lan_share_start 失败: passwords[${index}].expiresIn 无效`)
  }
  return normalized
}
