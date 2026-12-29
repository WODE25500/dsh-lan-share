import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { apply } from '../src/index.js'

interface RegisteredTool {
  name: string
  execute(args: Record<string, unknown>, exec: unknown): Promise<string>
}

let root = ''
const tools = new Map<string, RegisteredTool>()

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), 'dsh-lan-share-adapter-'))
  const probe = createServer()
  await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', resolve))
  const port = (probe.address() as { port: number }).port
  await new Promise<void>((resolve) => probe.close(() => resolve()))
  const settings = {
    backend: 'typescript',
    port,
    host: '127.0.0.1',
    readOnly: false,
    rateLimitPerMin: 120,
    maxUploadBytes: 1024,
    hideSensitive: true,
    allowOpenAccess: false,
    passwords: [],
  }
  const ctx = {
    settings: { get: () => settings, register: () => undefined },
    inject: () => undefined,
    effect: () => undefined,
    tools: {
      register: (tool: RegisteredTool) => tools.set(tool.name, tool),
    },
  }
  apply(ctx as never)
})

afterAll(() => {
  rmSync(root, { recursive: true, force: true })
})

function exec(): unknown {
  return { agent: { session: { header: { cwd: root } } } }
}

async function execute(name: string, args: Record<string, unknown> = {}): Promise<unknown> {
  const tool = tools.get(name)
  if (!tool) throw new Error(`missing tool ${name}`)
  return JSON.parse(await tool.execute(args, exec()))
}

describe('DSH backend selection', () => {
  it('keeps TypeScript as the default and rejects invalid opt-in arguments without stopping it', async () => {
    const started = (await execute('lan_share_start')) as { ok: boolean; running: boolean }
    expect(started).toMatchObject({ ok: true, running: true })

    await expect(execute('lan_share_start', { backend: 'invalid' })).rejects.toThrow(/backend/)
    await expect(
      execute('lan_share_start', {
        backend: 'rust',
        passwords: [{ password: 'bad', role: 'read', expiresIn: '8w' }],
      }),
    ).rejects.toThrow(/expiresIn/)

    await expect(execute('lan_share_status')).resolves.toMatchObject({ running: true })
    await expect(execute('lan_share_stop')).resolves.toMatchObject({ ok: true, wasRunning: true })
    await expect(execute('lan_share_status')).resolves.toMatchObject({
      running: false,
      port: 3980,
      token: '',
      open: false,
    })
  })
})
