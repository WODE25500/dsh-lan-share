import { request as httpRequest } from 'node:http'
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import {
  rustShareProcess,
  type RunningRustShare,
} from '../src/rust-share-process.js'

const executable = process.platform === 'win32' ? 'dsh-lan-share-core.exe' : 'dsh-lan-share-core'
const binary = resolve('rust-core', 'target', 'release', executable)
const token = 'e2e-token'

let root = ''
let outside = ''
let share: RunningRustShare | null = null
let base = ''

beforeAll(async () => {
  process.env.DSH_LAN_SHARE_RUST_BIN = binary
  root = mkdtempSync(join(tmpdir(), 'dsh-lan-share-e2e-'))
  outside = mkdtempSync(join(tmpdir(), 'dsh-lan-share-e2e-outside-'))
  mkdirSync(join(root, 'sub'))
  writeFileSync(join(root, 'hello.txt'), 'hello from rust')
  writeFileSync(join(root, 'existing.txt'), 'original')
  writeFileSync(join(root, '.env'), 'SECRET=1')
  writeFileSync(join(root, 'secret.key'), 'key-material')
  for (const name of [
    '.dsh-mem.db',
    '.dsh-mem.db-wal',
    '.dsh-mem.db-shm',
    '.dsh-mem.db-journal',
  ]) {
    writeFileSync(join(root, name), 'sensitive')
  }
  writeFileSync(join(outside, 'outside.txt'), 'outside-secret')
  symlinkSync(outside, join(root, 'escape'), 'junction')

  share = await rustShareProcess.start({
    host: '127.0.0.1',
    port: 0,
    root,
    readOnly: false,
    token,
    rateLimitPerMin: 1_000,
    hideSensitive: true,
    allowOpenAccess: false,
    credentials: [
      { password: 'reader', role: 'read', expiresIn: '8h' },
      { password: 'writer', role: 'write', expiresIn: 'long' },
    ],
    maxUploadBytes: 8_192,
  })
  base = `http://127.0.0.1:${share.port}`
})

afterAll(async () => {
  await share?.stop()
  try {
    rmSync(join(root, 'escape'), { recursive: true, force: true })
  } catch {
    // The temporary root is removed below even if Windows releases a junction late.
  }
  rmSync(root, { recursive: true, force: true })
  rmSync(outside, { recursive: true, force: true })
})

describe('JavaScript process adapter to Rust core', () => {
  it('reports state and counts through the control pipe', async () => {
    expect(share?.port).toBeGreaterThan(0)
    expect(share?.token).toBe(token)
    await expect(share!.status()).resolves.toEqual({ fileCount: 2, dirCount: 1 })
  })

  it('enforces credentials, read roles, and permanent write access', async () => {
    expect((await fetch(`${base}/api/list?password=reader`)).status).toBe(200)
    expect((await fetch(`${base}/api/list?password=wrong`)).status).toBe(401)

    const readUpload = await fetch(`${base}/api/upload?path=denied.txt&password=reader`, {
      method: 'POST',
      body: 'x',
    })
    expect(readUpload.status).toBe(400)

    const permanentUpload = await fetch(`${base}/api/upload?path=permanent.txt&password=writer`, {
      method: 'POST',
      body: 'ok',
    })
    expect(permanentUpload.status).toBe(200)
    expect(readFileSync(join(root, 'permanent.txt'), 'utf8')).toBe('ok')
  })

  it('lists safely and hides memory database sidecars', async () => {
    const response = await fetch(`${base}/api/list?token=${token}`)
    expect(response.status).toBe(200)
    const payload = (await response.json()) as { entries: { name: string }[] }
    const names = payload.entries.map((entry) => entry.name)
    expect(names).toContain('hello.txt')
    expect(names).not.toContain('.env')
    expect(names).not.toContain('secret.key')
    expect(names).not.toContain('.dsh-mem.db')
    expect(names).not.toContain('.dsh-mem.db-wal')

    for (const name of [
      '.dsh-mem.db',
      '.dsh-mem.db-wal',
      '.dsh-mem.db-shm',
      '.dsh-mem.db-journal',
    ]) {
      expect((await fetch(`${base}/api/download?path=${name}&token=${token}`)).status).toBe(400)
    }
  })

  it('rejects traversal, cross-drive input, and a junction escape', async () => {
    for (const value of ['../outside.txt', 'D:\\outside.txt', 'escape/outside.txt']) {
      const response = await fetch(
        `${base}/api/download?path=${encodeURIComponent(value)}&token=${token}`,
      )
      expect(response.status, value).toBe(400)
    }
  })

  it('returns 413, cleans interrupted writes, and preserves the destination', async () => {
    const oversized = await fetch(`${base}/api/upload?path=existing.txt&token=${token}`, {
      method: 'POST',
      body: 'x'.repeat(9_000),
    })
    expect(oversized.status).toBe(413)
    expect(readFileSync(join(root, 'existing.txt'), 'utf8')).toBe('original')

    const client = httpRequest({
      hostname: '127.0.0.1',
      port: share!.port,
      path: `/api/upload?path=existing.txt&token=${token}`,
      method: 'POST',
      headers: { 'Content-Length': '4096' },
    })
    client.on('error', () => {
      // Expected when this test disconnects the request.
    })
    client.write('partial')
    await waitFor(() => readdirSync(root).some((name) => name.startsWith('.dsh-upload-')))
    client.destroy()
    await waitFor(() => !readdirSync(root).some((name) => name.startsWith('.dsh-upload-')))
    expect(readFileSync(join(root, 'existing.txt'), 'utf8')).toBe('original')
  })

  it('atomically replaces an existing destination and shuts down cleanly', async () => {
    const response = await fetch(`${base}/api/upload?path=existing.txt&token=${token}`, {
      method: 'POST',
      body: 'new-data',
    })
    expect(response.status).toBe(200)
    expect(readFileSync(join(root, 'existing.txt'), 'utf8')).toBe('new-data')

    await share!.stop()
    await expect(fetch(`${base}/api/list?token=${token}`)).rejects.toThrow()
    share = null
  })

  it('fails closed on an invalid expiry before serving', async () => {
    await expect(
      rustShareProcess.start({
        host: '127.0.0.1',
        port: 0,
        root,
        readOnly: false,
        rateLimitPerMin: 120,
        hideSensitive: true,
        allowOpenAccess: false,
        credentials: [{ password: 'bad', role: 'read', expiresIn: '8w' }],
        maxUploadBytes: 1024,
      }),
    ).rejects.toThrow(/invalid expiry/)
  })
})

async function waitFor(predicate: () => boolean): Promise<void> {
  const deadline = Date.now() + 3_000
  while (!predicate()) {
    if (Date.now() >= deadline) throw new Error('condition was not met before timeout')
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 10))
  }
}
