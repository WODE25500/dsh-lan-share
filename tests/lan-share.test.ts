import { describe, expect, it, beforeAll, afterAll } from 'vitest'
import { mkdtempSync, rmSync, writeFileSync, readFileSync, mkdirSync, symlinkSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { request as httpRequest } from 'node:http'
import { createShareServer, resolveSafe, listDir, countFiles, randomToken, expiresAtFrom } from '../src/lan-share-core.js'

let dir: string
let server: ReturnType<typeof createShareServer>
let port: number
let token: string
let base: string

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'dsh-lan-share-test-'))
  writeFileSync(join(dir, 'hello.txt'), 'hello world')
  mkdirSync(join(dir, 'sub'))
  writeFileSync(join(dir, 'sub', 'data.json'), '{"a":1}')
  writeFileSync(join(dir, '.env'), 'SECRET=1')
  writeFileSync(join(dir, 'secret.key'), 'key-material')
  writeFileSync(join(dir, '.dsh-mem.db'), 'database')
  writeFileSync(join(dir, '.dsh-mem.db-wal'), 'wal')
  writeFileSync(join(dir, '.dsh-mem.db-shm'), 'shm')
  writeFileSync(join(dir, '.dsh-mem.db-journal'), 'journal')

  token = randomToken()
  server = createShareServer({ root: dir, port: 0, token })
  await new Promise<void>((r) => server.server.listen(0, '127.0.0.1', r))
  port = (server.server.address() as { port: number }).port
  base = `http://127.0.0.1:${port}`
})

afterAll(async () => {
  await new Promise<void>((r) => server.server.close(() => r()))
  rmSync(dir, { recursive: true, force: true })
})

function req(path: string, init?: RequestInit) {
  return fetch(base + path, init)
}

describe('resolveSafe', () => {
  it('allows paths inside root', () => {
    expect(resolveSafe(dir, 'sub/data.json')).toBe(join(dir, 'sub', 'data.json'))
  })
  it('rejects escaping paths', () => {
    expect(() => resolveSafe(dir, '../evil.txt')).toThrow()
    expect(() => resolveSafe(dir, 'C:\\evil.txt')).toThrow()
    expect(() => resolveSafe(dir, '/abs/other.txt')).toThrow()
  })
  it('allows a filename that merely starts with dots (no traversal)', () => {
    expect(() => resolveSafe(dir, '..foo')).not.toThrow()
  })
})

describe('token gate', () => {
  it('rejects API calls without token', async () => {
    const r = await req('/api/list')
    expect(r.status).toBe(401)
  })
  it('rejects wrong token', async () => {
    const r = await req('/api/list?token=wrong')
    expect(r.status).toBe(401)
  })
  it('accepts correct token via query', async () => {
    const r = await req(`/api/list?token=${token}`)
    expect(r.status).toBe(200)
  })
  it('accepts correct token via header', async () => {
    const r = await req('/api/list', { headers: { 'X-Token': token } })
    expect(r.status).toBe(200)
  })
  it('serves auth page on root without token', async () => {
    const r = await req('/')
    expect(r.status).toBe(401)
    expect(await r.text()).toContain('访问令牌')
  })
})

describe('list & download', () => {
  it('lists files hiding sensitive ones', async () => {
    const r = await req(`/api/list?token=${token}`)
    const data = (await r.json()) as { entries: { name: string; type: string }[] }
    const names = data.entries.map((e) => e.name)
    expect(names).toContain('hello.txt')
    expect(names).toContain('sub')
    expect(names).not.toContain('.env')
    expect(names).not.toContain('secret.key')
  })

  it('lists subdirectories', async () => {
    const r = await req(`/api/list?path=sub&token=${token}`)
    const data = (await r.json()) as { entries: { name: string }[] }
    expect(data.entries.map((e) => e.name)).toContain('data.json')
  })

  it('downloads file content', async () => {
    const r = await req(`/api/download?path=hello.txt&token=${token}`)
    expect(r.status).toBe(200)
    expect(await r.text()).toBe('hello world')
  })

  it('rejects download escaping root', async () => {
    const r = await req(`/api/download?path=../outside.txt&token=${token}`)
    expect(r.status).toBe(400)
  })
  it('rejects downloading a hidden sensitive file even by direct path', async () => {
    const r = await req(`/api/download?path=.env&token=${token}`)
    expect(r.status).toBe(400)
    const r2 = await req(`/api/download?path=secret.key&token=${token}`)
    expect(r2.status).toBe(400)
  })

  it('hides and rejects downloads of the default memory database files', async () => {
    const hiddenNames = ['.dsh-mem.db', '.dsh-mem.db-wal', '.dsh-mem.db-shm', '.dsh-mem.db-journal']
    const list = await req(`/api/list?token=${token}`)
    const data = (await list.json()) as { entries: { name: string }[] }
    const names = data.entries.map((e) => e.name)
    for (const name of hiddenNames) {
      expect(names).not.toContain(name)
      const download = await req(`/api/download?path=${name}&token=${token}`)
      expect(download.status).toBe(400)
    }
  })
})

describe('read-write mode', () => {
  it('uploads a file', async () => {
    const r = await req(`/api/upload?path=uploaded.txt&token=${token}`, {
      method: 'POST',
      body: 'uploaded-content',
    })
    expect(r.status).toBe(200)
    expect(readFileSync(join(dir, 'uploaded.txt'), 'utf8')).toBe('uploaded-content')
  })

  it('uploads into subdirectory', async () => {
    const r = await req(`/api/upload?path=sub/new.txt&token=${token}`, {
      method: 'POST',
      body: 'nested',
    })
    expect(r.status).toBe(200)
    expect(readFileSync(join(dir, 'sub', 'new.txt'), 'utf8')).toBe('nested')
  })

  it('rejects upload escaping root', async () => {
    const r = await req(`/api/upload?path=../../evil.txt&token=${token}`, {
      method: 'POST',
      body: 'x',
    })
    expect(r.status).toBe(400)
  })

  it('deletes a file', async () => {
    const r = await req(`/api/delete?path=uploaded.txt&token=${token}`, { method: 'DELETE' })
    expect(r.status).toBe(200)
    const r2 = await req(`/api/list?token=${token}`)
    const data = (await r2.json()) as { entries: { name: string }[] }
    expect(data.entries.map((e) => e.name)).not.toContain('uploaded.txt')
  })

  it('moves a file', async () => {
    const r = await req(`/api/move?from=sub/new.txt&to=sub/moved.txt&token=${token}`, { method: 'POST' })
    expect(r.status).toBe(200)
    expect(readFileSync(join(dir, 'sub', 'moved.txt'), 'utf8')).toBe('nested')
  })
})

describe('upload safety', () => {
  async function start(root: string, maxUploadBytes?: number) {
    const s = createShareServer({ root, port: 0, token, maxUploadBytes })
    await new Promise<void>((r) => s.server.listen(0, '127.0.0.1', r))
    const p = (s.server.address() as { port: number }).port
    return { s, p }
  }

  async function close(s: ReturnType<typeof createShareServer>) {
    await new Promise<void>((r) => s.server.close(() => r()))
  }

  async function waitFor(predicate: () => boolean, message: string): Promise<void> {
    const deadline = Date.now() + 2_000
    while (!predicate()) {
      if (Date.now() >= deadline) throw new Error(message)
      await new Promise((r) => setTimeout(r, 10))
    }
  }

  it('replaces an existing destination after a complete upload', async () => {
    const uploadDir = mkdtempSync(join(tmpdir(), 'dsh-lan-share-atomic-'))
    writeFileSync(join(uploadDir, 'existing.txt'), 'original')
    const { s, p } = await start(uploadDir)
    try {
      const r = await fetch(`http://127.0.0.1:${p}/api/upload?path=existing.txt&token=${token}`, {
        method: 'POST',
        body: 'replacement',
      })
      expect(r.status).toBe(200)
      expect(readFileSync(join(uploadDir, 'existing.txt'), 'utf8')).toBe('replacement')
      expect(readdirSync(uploadDir)).toEqual(['existing.txt'])
    } finally {
      await close(s)
      rmSync(uploadDir, { recursive: true, force: true })
    }
  })

  it('rejects an oversized upload and preserves an existing destination', async () => {
    const uploadDir = mkdtempSync(join(tmpdir(), 'dsh-lan-share-limit-'))
    writeFileSync(join(uploadDir, 'existing.txt'), 'original')
    const { s, p } = await start(uploadDir, 8)
    try {
      const status = await new Promise<number>((resolve, reject) => {
        const request = httpRequest(
          {
            hostname: '127.0.0.1',
            port: p,
            path: `/api/upload?path=existing.txt&token=${token}`,
            method: 'POST',
          },
          (response) => {
            response.resume()
            response.once('end', () => resolve(response.statusCode ?? 0))
          },
        )
        request.once('error', reject)
        request.write('larger-')
        request.end('than-limit')
      })
      expect(status).toBe(413)
      expect(readFileSync(join(uploadDir, 'existing.txt'), 'utf8')).toBe('original')
      expect(readdirSync(uploadDir)).toEqual(['existing.txt'])
    } finally {
      await close(s)
      rmSync(uploadDir, { recursive: true, force: true })
    }
  })

  it('cleans up and preserves an existing destination when the request disconnects', async () => {
    const uploadDir = mkdtempSync(join(tmpdir(), 'dsh-lan-share-abort-'))
    const destination = join(uploadDir, 'existing.txt')
    writeFileSync(destination, 'original')
    const { s, p } = await start(uploadDir, 1024)
    try {
      const client = httpRequest({
        hostname: '127.0.0.1',
        port: p,
        path: `/api/upload?path=existing.txt&token=${token}`,
        method: 'POST',
        headers: { 'Content-Length': '100' },
      })
      client.on('error', () => {
        /* expected when the client aborts */
      })
      client.write('partial')

      await waitFor(
        () => readdirSync(uploadDir).length > 1 || readFileSync(destination, 'utf8') !== 'original',
        'upload request was not processed',
      )
      client.destroy()

      await waitFor(() => readdirSync(uploadDir).length === 1, 'temporary upload file was not removed')
      expect(readFileSync(destination, 'utf8')).toBe('original')
    } finally {
      await close(s)
      rmSync(uploadDir, { recursive: true, force: true })
    }
  })
})

describe('read-only mode', () => {
  it('rejects upload in read-only server', async () => {
    const ro = createShareServer({ root: dir, port: 0, token, readOnly: true })
    await new Promise<void>((r) => ro.server.listen(0, '127.0.0.1', r))
    const roPort = (ro.server.address() as { port: number }).port
    try {
      const r = await fetch(`http://127.0.0.1:${roPort}/api/upload?path=x.txt&token=${token}`, {
        method: 'POST',
        body: 'x',
      })
      expect(r.status).toBe(400)
      expect(await r.text()).toContain('只读')
    } finally {
      await new Promise<void>((r) => ro.server.close(() => r()))
    }
  })

  it('rejects delete in read-only server', async () => {
    const ro = createShareServer({ root: dir, port: 0, token, readOnly: true })
    await new Promise<void>((r) => ro.server.listen(0, '127.0.0.1', r))
    const roPort = (ro.server.address() as { port: number }).port
    try {
      const r = await fetch(`http://127.0.0.1:${roPort}/api/delete?path=hello.txt&token=${token}`, {
        method: 'DELETE',
      })
      expect(r.status).toBe(400)
    } finally {
      await new Promise<void>((r) => ro.server.close(() => r()))
    }
  })
})

describe('symlink containment', () => {
  it('rejects a path that resolves through a symlink outside root', () => {
    const outside = join(tmpdir(), `dsh-lan-share-outside-${Math.random().toString(36).slice(2)}`)
    mkdirSync(outside)
    writeFileSync(join(outside, 'secret.txt'), 'outside-secret')
    try {
      symlinkSync(outside, join(dir, 'link'), 'junction')
      expect(() => resolveSafe(dir, 'link/secret.txt')).toThrow()
    } finally {
      rmSync(outside, { recursive: true, force: true })
      try {
        rmSync(join(dir, 'link'), { recursive: true, force: true })
      } catch {
        /* ignore */
      }
    }
  })
})

describe('open & credential access', () => {
  async function serve(opts: Parameters<typeof createShareServer>[0]) {
    const s = createShareServer({ root: dir, port: 0, ...opts })
    await new Promise<void>((r) => s.server.listen(0, '127.0.0.1', r))
    const p = (s.server.address() as { port: number }).port
    return { s, p }
  }
  async function close(s: ReturnType<typeof createShareServer>) {
    await new Promise<void>((r) => s.server.close(() => r()))
  }

  it('open mode allows access without any token', async () => {
    const { s, p } = await serve({ allowOpenAccess: true })
    try {
      const r = await fetch(`http://127.0.0.1:${p}/api/list`)
      expect(r.status).toBe(200)
    } finally {
      await close(s)
    }
  })

  it('a read-role password can list/download but not upload', async () => {
    const { s, p } = await serve({ credentials: [{ password: 'ro', role: 'read' }] })
    try {
      const list = await fetch(`http://127.0.0.1:${p}/api/list?password=ro`)
      expect(list.status).toBe(200)
      const down = await fetch(`http://127.0.0.1:${p}/api/download?path=hello.txt&password=ro`)
      expect(down.status).toBe(200)
      const up = await fetch(`http://127.0.0.1:${p}/api/upload?path=bad.txt&password=ro`, { method: 'POST', body: 'x' })
      expect(up.status).toBe(400)
    } finally {
      await close(s)
    }
  })

  it('an expired password is rejected', async () => {
    const { s, p } = await serve({ credentials: [{ password: 'gone', role: 'read', expiresAt: Date.now() - 1000 }] })
    try {
      const r = await fetch(`http://127.0.0.1:${p}/api/list?password=gone`)
      expect(r.status).toBe(401)
    } finally {
      await close(s)
    }
  })

  it('password can be passed via X-Password header', async () => {
    const { s, p } = await serve({ credentials: [{ password: 'hdr', role: 'read' }] })
    try {
      const r = await fetch(`http://127.0.0.1:${p}/api/list`, { headers: { 'X-Password': 'hdr' } })
      expect(r.status).toBe(200)
    } finally {
      await close(s)
    }
  })

  it('open mode ignores readOnly-independent write control', async () => {
    const { s, p } = await serve({ allowOpenAccess: true, readOnly: true })
    try {
      const list = await fetch(`http://127.0.0.1:${p}/api/list`)
      expect(list.status).toBe(200)
      const up = await fetch(`http://127.0.0.1:${p}/api/upload?path=x.txt`, { method: 'POST', body: 'x' })
      expect(up.status).toBe(400)
    } finally {
      await close(s)
    }
  })
})

describe('expiresAtFrom', () => {
  it('parses hours/days/months/long', () => {
    expect(expiresAtFrom('8h')!).toBeGreaterThan(Date.now() + 7 * 3600_000)
    expect(expiresAtFrom('3d')!).toBeGreaterThan(Date.now() + 2 * 86400_000)
    expect(expiresAtFrom('2mo')!).toBeGreaterThan(Date.now() + 59 * 86400_000)
    expect(expiresAtFrom('long')).toBeUndefined()
    expect(expiresAtFrom(undefined)).toBeUndefined()
  })

  it('rejects invalid non-empty expiry units', () => {
    expect(() => expiresAtFrom('8w')).toThrow()
    expect(() => expiresAtFrom('3years')).toThrow()
    expect(() => expiresAtFrom('later')).toThrow()
    expect(() => expiresAtFrom('   ')).toThrow()
  })

  it('rejects invalid non-empty expiry values', () => {
    expect(() => expiresAtFrom('0h')).toThrow()
    expect(() => expiresAtFrom('-1d')).toThrow()
    expect(() => expiresAtFrom('1.5h')).toThrow()
    expect(() => expiresAtFrom('999999999999999999999d')).toThrow()
  })
})

describe('helpers', () => {
  it('listDir returns dirs first sorted', () => {
    const entries = listDir(dir, '.', true)
    expect(entries[0]!.type).toBe('dir')
  })
  it('countFiles counts within depth', () => {
    const c = countFiles(dir, true)
    expect(c.files).toBeGreaterThanOrEqual(2)
    expect(c.dirs).toBeGreaterThanOrEqual(1)
  })
})
