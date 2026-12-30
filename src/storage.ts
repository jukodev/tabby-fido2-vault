import { isDeepStrictEqual as equal } from 'node:util'
import { open } from 'node:fs/promises'
import { load } from 'js-yaml'
import { State, valid } from './envelope'

export interface Stored {
  version: number
  contents: string
  keySalt: string
  iv: string
  fido2?: State
}
export interface Data {
  secrets: unknown[]
  config?: unknown
}
export interface Vault {
  store: Stored | null
  getPassphrase(): Promise<string>
  forgetPassphrase(): void
  isOpen(): boolean
  encrypt(data: Data, password?: string): Promise<Stored>
  decrypt(data: Stored, password: string): Promise<Data>
  setEnabled(enabled: boolean, password?: string): Promise<void>
}
export interface Config {
  store: { vault: Stored | null; encrypted: boolean }
  save(): Promise<void>
}
export interface Platform {
  getConfigPath(): string | null
  loadConfig(): Promise<string>
}

export class Storage {
  uncertain = false
  constructor(
    readonly vault: Vault,
    readonly config: Config,
    readonly platform: Platform,
  ) {}
  private async disk() {
    const doc = load(await this.platform.loadConfig()) as Config['store'] | undefined
    valid(!doc?.encrypted)
    return doc?.vault ?? null
  }
  async backup(old: Stored) {
    const path = this.platform.getConfigPath()
    valid(path)
    const file = await open(
      path + '.' + (old.fido2 ? 'hardware' : 'original-password') + '-' + Date.now() + '.json',
      'wx',
      0o600,
    )
    try {
      await file.writeFile(JSON.stringify(old))
      await file.sync()
    } finally {
      await file.close()
    }
  }
  async commit(old: Stored | null, next: Stored, check: () => void) {
    const { vault, config } = this
    valid(!this.uncertain && equal(await this.disk(), old))
    check()
    valid(!config.store.encrypted && equal(config.store.vault, old) && equal(vault.store, old))
    vault.store = config.store.vault = next
    // A backup write may fail after the primary has already committed.
    try {
      await config.save()
    } catch {
      /* establish the outcome from disk below */
    }
    let current
    try {
      current = await this.disk()
      if (equal(current, next)) return
      valid(equal(current, old))
    } catch {
      this.uncertain = true
      throw Error('Unknown save outcome. Restart Tabby.')
    }
    vault.store = config.store.vault = old
    throw Error('Save failed')
  }
}
