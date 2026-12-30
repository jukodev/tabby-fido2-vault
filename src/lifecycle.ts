import { isDeepStrictEqual as equal } from 'node:util'
import { State, Box, decode, initial, open, random, seal, valid, validate } from './envelope'
import { Provider } from './provider'
import { Storage, Stored, Data } from './storage'

export class Lifecycle {
  private epoch = 0
  private cached?: { state: State; password: string; until: number; fingerprint: string }
  private timer?: ReturnType<typeof setTimeout>
  private pending?: Promise<string>
  private writing = 0
  busy = false
  private readonly encrypt
  private readonly restore
  constructor(
    readonly storage: Storage,
    private provider: Provider,
    private minutes: () => number,
  ) {
    const v = storage.vault
    const { getPassphrase, forgetPassphrase, isOpen, encrypt, setEnabled } = v
    for (const fn of [
      getPassphrase,
      forgetPassphrase,
      isOpen,
      encrypt,
      setEnabled,
      v.decrypt,
      storage.config.save,
      storage.platform.loadConfig,
    ])
      valid(typeof fn === 'function')
    this.encrypt = encrypt.bind(v)
    this.restore = () => Object.assign(v, { getPassphrase, forgetPassphrase, isOpen, encrypt, setEnabled })
    v.forgetPassphrase = () => {
      this.clear()
      forgetPassphrase.call(v)
    }
    v.isOpen = () => (this.active ? this.remembered() !== undefined : isOpen.call(v))
    v.getPassphrase = async () => {
      valid(!this.busy && !storage.uncertain)
      if (!this.active) return getPassphrase.call(v)
      const cached = this.remembered()
      if (cached) return cached
      if (!this.pending) {
        const epoch = this.epoch,
          state = this.state!
        this.pending = this.authenticate(state)
          .then((password) => {
            valid(epoch === this.epoch && state === this.state)
            const ms = Math.max(1000, Math.min(10080, Number(this.minutes()) || 0) * 60000)
            this.cached = { state, password, until: Date.now() + ms, fingerprint: JSON.stringify(state) }
            this.timer = setTimeout(() => {
              this.cached = undefined
            }, ms)
            return password
          })
          .finally(() => {
            this.pending = undefined
          })
      }
      return this.pending
    }
    v.encrypt = async (data, password) => {
      valid(!this.busy && !storage.uncertain)
      this.writing++
      try {
        if (!this.active) return await encrypt.call(v, data, password)
        valid(password === undefined && !storage.config.store.encrypted)
        const state = this.state!
        const epoch = this.epoch
        const pass = await v.getPassphrase()
        const result = await this.encrypt(data, pass)
        valid(epoch === this.epoch && state === this.state)
        return { ...result, fido2: state }
      } finally {
        this.writing--
      }
    }
    v.setEnabled = async (enabled, password) => {
      valid(!this.busy && !this.active && !storage.uncertain)
      return setEnabled.call(v, enabled, password)
    }
  }

  get active() {
    return Object.hasOwn(this.storage.vault.store ?? {}, 'fido2')
  }
  get state() {
    const s = this.storage.vault.store
    if (!this.active) return
    valid(s?.version === 1 && s.fido2 && !this.storage.config.store.encrypted)
    return validate(s.fido2)
  }
  private remembered() {
    if (
      this.cached &&
      this.cached.state === this.state &&
      this.cached.fingerprint === JSON.stringify(this.state) &&
      Date.now() < this.cached.until
    )
      return this.cached.password
    clearTimeout(this.timer)
    this.cached = undefined
  }
  private clear() {
    this.epoch++
    clearTimeout(this.timer)
    this.cached = undefined
    this.provider.cancel()
  }
  dispose() {
    this.storage.vault.forgetPassphrase()
    this.restore()
  }

  private async use<T>(state: State, ids: string[], fn: (id: string, secret: Buffer) => T) {
    const { id, secret } = await this.provider.evaluate(ids, decode(state.vault, 32))
    try {
      valid(ids.includes(id) && secret.length === 32)
      return fn(id, secret)
    } finally {
      secret.fill(0)
    }
  }
  private async authenticate(state: State, id?: string, recovery?: string) {
    let pass: string
    if (recovery !== undefined) {
      valid(state.recovery)
      const secret = decode(recovery, 32)
      try {
        pass = open(state, state.recovery, secret)
      } finally {
        secret.fill(0)
      }
    } else {
      pass = await this.use(state, id ? [id] : state.keys.map((k) => k.id), (selected, s) => {
        const box = state.keys.find((k) => k.id === selected)
        valid(box)
        return open(state, box, s)
      })
    }
    await this.read(this.storage.vault.store!, pass)
    return pass
  }
  private async read(store: Stored, pass: string) {
    valid(pass && store.version === 1)
    const data = await this.storage.vault.decrypt(store, pass)
    valid(Array.isArray(data.secrets) && !data.config)
    return data
  }
  private async enroll(state: State, name: string, pass: string) {
    valid(name.trim() && state.keys.length < 32)
    const exclude = state.keys.map((k) => k.id)
    const id = await this.provider.register(exclude)
    valid(!exclude.includes(id))
    const box = await this.use(state, [id], (_, s) => seal(state, id, name, s, pass))
    await this.verify(state, box, pass)
    state.keys.push(box)
  }
  private async verify(state: State, box: Box, pass: string) {
    valid((await this.use(state, [box.id], (_, s) => open(state, box, s))) === pass)
  }
  private async replace(data: Data, pass: string, state?: State) {
    const next = await this.encrypt(data, pass)
    valid(equal(JSON.parse(JSON.stringify(await this.read(next, pass))), JSON.parse(JSON.stringify(data))))
    if (state) next.fido2 = validate(state)
    return next
  }
  private async change(action: (old: Stored | null, state?: State) => Promise<Stored | void>) {
    valid(
      !this.busy &&
        !this.pending &&
        !this.writing &&
        !this.storage.uncertain &&
        !this.storage.config.store.encrypted,
    )
    const v = this.storage.vault
    const old = v.store ?? null
    const snapshot = JSON.parse(JSON.stringify(old))
    v.forgetPassphrase()
    const epoch = this.epoch
    this.busy = true
    try {
      const next = await action(old, this.state)
      const check = () => valid(epoch === this.epoch && equal(v.store ?? null, snapshot))
      check()
      if (next) {
        if (next.fido2) validate(next.fido2)
        if (old && old.contents !== next.contents) await this.storage.backup(old)
        await this.storage.commit(old, next, check)
      }
    } finally {
      this.busy = false
      v.forgetPassphrase()
    }
  }
  enable(current: string, names: string[], insert: (name: string) => void) {
    return this.change(async (old, state) => {
      valid(!state && names.length > 0)
      const data = old ? await this.read(old, current) : { secrets: [] }
      current = ''
      const pass = random(),
        next = initial()
      for (const name of names) {
        insert(name)
        await this.enroll(next, name, pass)
      }
      return this.replace(data, pass, next)
    })
  }
  disable(password: string) {
    return this.change(async (old, state) => {
      valid(old && state && password.length >= 12)
      return this.replace(await this.read(old, await this.authenticate(state)), password)
    })
  }
  test(id: string) {
    return this.change(async (_, state) => {
      valid(state)
      await this.authenticate(state, id)
    })
  }
  private edit(action: (s: State, pass: string) => Promise<void>, recovery?: string) {
    return this.change(async (old, state) => {
      valid(old && state)
      const pass = await this.authenticate(state, undefined, recovery)
      const copy: State = JSON.parse(JSON.stringify(state))
      await action(copy, pass)
      return { ...old, fido2: copy }
    })
  }
  add(name: string, insert: () => void, recovery?: string) {
    return this.edit(async (s, p) => {
      insert()
      await this.enroll(s, name, p)
    }, recovery)
  }
  rename(id: string, name: string) {
    return this.change(async (old, state) => {
      valid(old && state)
      const pass = await this.authenticate(state, id)
      const keys = state.keys.slice()
      const i = keys.findIndex((k) => k.id === id)
      keys[i] = await this.use(state, [id], (_, secret) =>
        seal(state, id, name, secret, pass, keys[i].created),
      )
      await this.verify(state, keys[i], pass)
      return { ...old, fido2: { ...state, keys } }
    })
  }
  remove(id: string) {
    return this.change(async (old, state) => {
      valid(old && state)
      const keys = state.keys.filter((k) => k.id !== id)
      valid(keys.length && keys.length === state.keys.length - 1)
      await this.authenticate({ ...state, keys })
      return { ...old, fido2: { ...state, keys } }
    })
  }
  recovery(create: boolean, record: (key: string) => boolean) {
    return this.edit(async (s, p) => {
      if (!create) {
        delete s.recovery
        return
      }
      const code = random(),
        secret = decode(code, 32)
      try {
        s.recovery = seal(s, '@recovery', 'Offline recovery', secret, p)
        valid(open(s, s.recovery, secret) === p && record(code))
      } finally {
        secret.fill(0)
      }
    })
  }
}
