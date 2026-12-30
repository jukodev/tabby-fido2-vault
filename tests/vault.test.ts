import { test } from 'node:test'
import * as assert from 'node:assert/strict'
import { randomBytes, createHmac } from 'node:crypto'
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { dump, load } from 'js-yaml'
import { Provider } from '../src/provider'
import { Lifecycle } from '../src/lifecycle'
import { Storage, Vault, Stored, Data } from '../src/storage'
import { WindowsProvider } from '../src/windows'
import { random, initial, seal, open, validate } from '../src/envelope'
import * as ts from 'typescript'
import * as rx from 'rxjs'

const noop = () => {}
class Mock implements Provider {
  keys = new Map<string, Buffer>()
  selected = ''
  calls = 0
  fail = 0
  missing = false
  async register() {
    const id = random()
    this.keys.set(id, randomBytes(32))
    return id
  }
  async evaluate(ids: string[], input: Buffer) {
    if (++this.calls === this.fail) throw Error('cancel')
    const id = this.selected || ids[0]
    const secret = this.missing
      ? Buffer.alloc(0)
      : createHmac('sha256', this.keys.get(id)!).update(input).digest()
    return { id, secret }
  }
  cancel() {}
}

function vaultFixture(): Vault {
  if (process.env.TABBY_VAULT_SOURCE) {
    // Use the tagged service verbatim with only UI and scheduling dependencies stubbed.
    const js = ts.transpileModule(readFileSync(process.env.TABBY_VAULT_SOURCE, 'utf8'), {
      compilerOptions: {
        module: ts.ModuleKind.CommonJS,
        target: ts.ScriptTarget.ES2022,
        experimentalDecorators: true,
      },
    }).outputText
    const services = { VaultService: class {} }
    const deps: Record<string, unknown> = {
      crypto: requireCrypto,
      util: requireUtil,
      rxjs: rx,
      '@angular/core': { Injectable: () => noop },
      '../api/fileProvider': { FileProvider: class {} },
      '../utils': { serializeFunction: (fn: unknown) => fn, wrapPromise: (_: unknown, p: unknown) => p },
    }
    new Function('exports', 'require', js)(services, (id: string) => deps[id] ?? {})
    return Reflect.construct(services.VaultService, [{}, { error: noop }, {}])
  }
  const records = new Map<string, { data: Data; pass?: string }>()
  return {
    store: null,
    async getPassphrase() {
      return 'native'
    },
    isOpen: () => false,
    forgetPassphrase: noop,
    async setEnabled() {},
    async encrypt(data, pass) {
      const contents = random()
      records.set(contents, { data, pass: pass ?? (await this.getPassphrase()) })
      return { contents, version: 1, keySalt: random(), iv: random() }
    },
    async decrypt(store, pass) {
      const rec = records.get(store.contents)
      assert.ok(rec && rec.pass === pass)
      return rec.data
    },
  }
}
import * as requireCrypto from 'node:crypto'
import * as requireUtil from 'node:util'

const data = { secrets: [{ type: 'test', key: {}, value: 'preserve me' }] }
async function setup(t: import('node:test').TestContext, existing = false) {
  const folder = mkdtempSync(join(tmpdir(), 'tfv-'))
  const v = vaultFixture(),
    mock = new Mock()
  const old = existing ? await v.encrypt(data, 'old') : null
  v.store = old
  const disk = { content: dump({ vault: old }), fail: '', saves: 0 }
  const config = {
    store: { vault: old as Stored | null, encrypted: false },
    async save() {
      disk.saves++
      if (disk.fail === 'before') throw Error()
      disk.content = dump(this.store)
      if (disk.fail === 'after') throw Error()
    },
  }
  const store = new Storage(v, config, {
    getConfigPath: () => join(folder, 'config.yaml'),
    loadConfig: async () => disk.content,
  })
  const original = v.getPassphrase
  const app = new Lifecycle(store, mock, () => 1)
  t.after(() => {
    app.dispose()
    rmSync(folder, { recursive: true, force: true })
  })
  return { folder, old, v, app, disk, config, mock, original }
}
const s = initial(),
  key = randomBytes(32),
  password = random(),
  box = seal(s, random(), 'Key', key, password)
test('authenticated round trip and incorrect key', () => {
  assert.equal(open(s, box, key), password)
  assert.throws(() => open(s, box, randomBytes(32)))
  assert.throws(() => open(initial(), box, key))
})
for (const field of ['tag', 'ciphertext', 'id', 'nonce', 'name', 'created', 'salt'] as const) {
  test('reject altered ' + field, () => {
    const value = box[field]
    assert.throws(() => open(s, { ...box, [field]: (value[0] === 'x' ? 'y' : 'x') + value.slice(1) }, key))
  })
}
test('unsupported metadata and duplicate credentials', () => {
  assert.throws(() => validate({ ...s, version: 2 as 1, keys: [box] }))
  assert.throws(() => validate({ ...s, keys: [box, box] }))
})
test('new vault, lock, single flight, timeout and ordinary encryption', async (t) => {
  const { app, v, mock } = await setup(t)
  await app.enable('', ['A'], noop)
  const n = mock.calls
  const [a, b] = await Promise.all([v.getPassphrase(), v.getPassphrase()])
  assert.equal(a, b)
  assert.equal(mock.calls, n + 1)
  assert.ok(v.isOpen())
  const ordinary = await v.encrypt(data)
  assert.deepEqual(ordinary.fido2, app.state)
  assert.deepEqual((await v.decrypt(ordinary, a)).secrets, data.secrets)
  await assert.rejects(v.encrypt(data, 'override'))
  await assert.rejects(v.setEnabled(false))
  t.mock.method(Date, 'now', () => Number.MAX_SAFE_INTEGER)
  assert.ok(!v.isOpen())
  const pending = v.getPassphrase()
  v.forgetPassphrase()
  await assert.rejects(pending)
  assert.ok(!v.isOpen())
})
test('migration and independent keys preserve contents, backup and rotate', async (t) => {
  const { v, app, folder, mock, original } = await setup(t, true)
  await assert.rejects(app.enable('wrong', ['A'], noop))
  assert.equal(mock.calls, 0)
  await app.enable('old', ['A', 'B'], noop)
  const backup = JSON.parse(readFileSync(join(folder, readdirSync(folder)[0]), 'utf8'))
  assert.deepEqual((await v.decrypt(backup, 'old')).secrets, data.secrets)
  await assert.rejects(v.decrypt(v.store!, 'old'))
  const pass = await v.getPassphrase()
  for (const k of app.state!.keys) {
    v.forgetPassphrase()
    mock.selected = k.id
    assert.equal(await v.getPassphrase(), pass)
  }
  await app.disable('new-password-123')
  assert.equal(app.active, false)
  assert.deepEqual((await v.decrypt(v.store!, 'new-password-123')).secrets, data.secrets)
  mock.selected = ''
  await app.enable('new-password-123', ['C'], noop)
  assert.notEqual(await v.getPassphrase(), pass)
  app.dispose()
  assert.equal(v.getPassphrase, original)
})
test('recovery requires opt-in and permits replacement, rename and removal', async (t) => {
  const { app, mock } = await setup(t)
  await app.enable('', ['A'], noop)
  const id = app.state!.keys[0].id
  await assert.rejects(app.remove(id))
  await assert.rejects(app.add('B', noop, random()))
  let code = ''
  await app.recovery(true, (k) => {
    code = k
    return true
  })
  assert.ok(!JSON.stringify(app.state).includes(code))
  await assert.rejects(app.add('B', noop, random()))
  mock.keys.delete(id)
  await app.add('B', noop, code)
  await app.remove(id)
  const b = app.state!.keys[0].id
  await app.rename(b, 'Renamed')
  assert.equal(app.state!.keys[0].name, 'Renamed')
  await app.test(b)
  await app.recovery(false, () => true)
  assert.ok(!app.state!.recovery)
  await app.add('C', noop)
  assert.equal(app.state!.keys.length, 2)
})
test('cancel, missing PRF and interrupted enrollment never save', async (t) => {
  const { app, v, disk, mock, old } = await setup(t, true)
  mock.fail = 2
  await assert.rejects(app.enable('old', ['A'], noop))
  mock.missing = true
  await assert.rejects(app.enable('old', ['A'], noop))
  assert.equal(disk.saves, 0)
  assert.equal(v.store, old)
})
test('failure before replacement rolls back, failure after is recoverable on reload', async (t) => {
  const { app, v, disk, old, config } = await setup(t, true)
  disk.fail = 'before'
  await assert.rejects(app.enable('old', ['A'], noop))
  assert.equal(v.store, old)
  assert.equal(config.store.vault, old)
  disk.fail = 'after'
  await app.enable('old', ['A'], noop)
  v.store = (load(disk.content) as { vault: Stored }).vault
  assert.deepEqual((await v.decrypt(v.store, await v.getPassphrase())).secrets, data.secrets)
})
test('unlock cancellation, substitution, corrupted store and encrypted config', async (t) => {
  const { app, v, mock, config } = await setup(t)
  config.store.encrypted = true
  await assert.rejects(app.enable('', ['A'], noop))
  config.store.encrypted = false
  await app.enable('', ['A'], noop)
  mock.fail = mock.calls + 1
  await assert.rejects(v.getPassphrase())
  mock.selected = await mock.register()
  await assert.rejects(v.getPassphrase())
  mock.selected = ''
  await v.getPassphrase()
  v.forgetPassphrase()
  v.store!.fido2!.keys = []
  await assert.rejects(v.getPassphrase())
})
test('unsupported platform fails before spawning', async () => {
  const property = Object.getOwnPropertyDescriptor(process, 'platform')!
  try {
    Object.defineProperty(process, 'platform', { value: 'linux' })
    await assert.rejects(new WindowsProvider().register([]))
  } finally {
    Object.defineProperty(process, 'platform', property)
  }
})
test('Angular template parses', async () => {
  const { parseTemplate } = await import('@angular/compiler')
  const template = readFileSync('src/index.ts', 'utf8').split('`')[1]
  assert.equal(parseTemplate(template, 'panel.html').errors, null)
})

test('indeterminate save outcome blocks subsequent operations', async (t) => {
  const { app, v, config } = await setup(t)
  config.save = async () => {
    app.storage.platform.loadConfig = async () => {
      throw Error('offline')
    }
    throw Error('interrupted')
  }
  await assert.rejects(app.enable('', ['A'], noop), /Unknown save/)
  assert.equal(app.storage.uncertain, true)
  await assert.rejects(v.getPassphrase())
  await assert.rejects(app.disable('a-long-enough-password'))
})
test('locking during an ordinary write rejects its result', async (t) => {
  const { app, v } = await setup(t)
  await app.enable('', ['A'], noop)
  await v.getPassphrase()
  const result = v.encrypt(data)
  v.forgetPassphrase()
  await assert.rejects(result)
})
test('external configuration change aborts migration before save', async (t) => {
  const { app, disk, old, v } = await setup(t, true)
  await assert.rejects(
    app.enable('old', ['A'], () => {
      disk.content = 'vault: null'
    }),
  )
  assert.equal(disk.saves, 0)
  assert.equal(v.store, old)
})
test('disabled vault delegates to the original methods', async (t) => {
  const { v, app } = await setup(t)
  const saved = await v.encrypt(data, 'pass')
  assert.deepEqual((await v.decrypt(saved, 'pass')).secrets, data.secrets)
  assert.ok(!app.active)
})
