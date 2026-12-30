import { Component, Injectable, NgModule, inject, OnDestroy } from '@angular/core'
import { CommonModule } from '@angular/common'
import { FormsModule } from '@angular/forms'
import * as core from 'tabby-core'
import { SettingsTabProvider } from 'tabby-settings'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { Storage } from './storage'
import { Lifecycle } from './lifecycle'
import { WindowsProvider } from './windows'
import { State } from './envelope'

const preference = 'vaultRememberPassphraseFor'
const minutes = () => Number(localStorage.getItem(preference) ?? 1)

@Injectable()
class Integration {
  vault = inject(core.VaultService)
  config = inject(core.ConfigService)
  platform = inject(core.PlatformService)
  service?: Lifecycle
  error = ''
  constructor() {
    try {
      if (process.platform !== 'win32' || process.arch !== 'x64') this.error = 'Windows x64 required.'
      else if (this.platform.getAppVersion().replace(/\.0$/, '') !== '1.0.238')
        this.error = 'Requires Tabby 1.0.238. Review compatibility before upgrading.'
      else
        this.service = new Lifecycle(
          new Storage(this.vault, this.config, this.platform),
          new WindowsProvider(),
          minutes,
        )
    } catch {
      this.error = 'Incompatible Tabby services.'
    }
  }
  stop = () => this.service?.dispose()
}

@Component({
  host: { class: 'content-box' },
  template: ` <h3>FIDO2 Vault</h3>
    <div *ngIf="problem" class="alert alert-danger">{{ problem }}</div>
    <ng-container *ngIf="!problem && host.service as service">
      <p>
        {{
          state
            ? 'Hardware protection enabled'
            : host.vault.store
              ? 'Password protection'
              : 'Vault not yet created'
        }}
      </p>
      <p class="text-muted">Use one external key at a time. Enter its PIN only in Windows Security.</p>
      <div class="alert alert-warning">
        Without offline recovery, losing all keys permanently locks you out. Close other windows and pause
        config sync before changes.
      </div>
      <fieldset [disabled]="service.busy">
        <ng-container *ngIf="!state">
          <h4>1. Prepare the vault</h4>
          <input
            *ngIf="host.vault.store"
            type="password"
            autocomplete="off"
            class="form-control mb-2"
            placeholder="Current master password"
            [(ngModel)]="password"
          />
          <h4>2. Choose keys</h4>
          <input class="form-control mb-2" maxlength="64" placeholder="First key name" [(ngModel)]="name" />
          <input
            class="form-control mb-2"
            maxlength="64"
            placeholder="Second key name (optional)"
            [(ngModel)]="second"
          />
          <h4>3. Register, verify and enable</h4>
          <p>
            Each key needs registration and two verification prompts. The old encrypted vault will be backed
            up beside config.yaml.
          </p>
          <button class="btn btn-primary" [disabled]="!name.trim()" (click)="run('enable')">
            Enable FIDO2
          </button>
        </ng-container>
        <ng-container *ngIf="state">
          <div class="mb-3">
            <button class="btn btn-secondary" (click)="host.vault.forgetPassphrase()">Lock now</button>
            Remember for
            <select [ngModel]="duration" (ngModelChange)="timeout($event)">
              <option *ngFor="let n of [0, 1, 5, 15, 60, 1440, 10080]" [ngValue]="n">{{ n }} min</option>
            </select>
          </div>
          <h4>Registered keys</h4>
          <div class="mb-3" *ngFor="let k of state.keys">
            <strong>{{ k.name }}</strong> · {{ k.created | date: 'medium' }} · {{ k.id.slice(0, 10) }}
            <button class="btn btn-secondary btn-sm" (click)="run('test', k.id)">Test</button>
            <button class="btn btn-secondary btn-sm" (click)="run('rename', k.id)" [disabled]="!name.trim()">
              Rename
            </button>
            <button
              class="btn btn-danger btn-sm"
              [disabled]="state.keys.length === 1"
              (click)="run('remove', k.id)"
            >
              Remove
            </button>
          </div>
          <input
            class="form-control mb-2"
            maxlength="64"
            placeholder="Name for Add or Rename"
            [(ngModel)]="name"
          />
          <button class="btn btn-primary" [disabled]="!name.trim()" (click)="run('add')">
            Add key using existing key
          </button>
          <h4 class="mt-4">Offline recovery {{ state.recovery ? 'enabled' : 'off' }}</h4>
          <p>
            Anyone with this code and the configuration can recover the vault. Write it down away from this
            device.
          </p>
          <button class="btn btn-secondary" (click)="run('create')">
            {{ state.recovery ? 'Replace' : 'Create' }} recovery code
          </button>
          <ng-container *ngIf="state.recovery">
            <button class="btn btn-danger" (click)="run('delete')">Delete code</button>
            <input
              type="password"
              autocomplete="off"
              class="form-control mt-2"
              placeholder="Recovery code for replacement key"
              [(ngModel)]="code"
            />
            <button class="btn btn-secondary" [disabled]="!code || !name.trim()" (click)="run('recover')">
              Add named key with code
            </button>
          </ng-container>
          <h4 class="mt-4">Return to password protection</h4>
          <input
            type="password"
            class="form-control"
            autocomplete="new-password"
            placeholder="New password (12+ characters)"
            [(ngModel)]="password"
          />
          <input
            type="password"
            class="form-control mb-2"
            autocomplete="new-password"
            placeholder="Repeat new password"
            [(ngModel)]="repeat"
          />
          <button
            class="btn btn-danger"
            [disabled]="password.length < 12 || password !== repeat"
            (click)="run('disable')"
          >
            Verify key and disable FIDO2
          </button>
        </ng-container>
      </fieldset>
      <p class="mt-3" role="status">{{ message }}</p>
    </ng-container>`,
})
class Panel implements OnDestroy {
  host = inject(Integration)
  name = ''
  second = ''
  password = ''
  repeat = ''
  code = ''
  duration = minutes()
  message = ''
  api =
    process.platform === 'win32' &&
    spawnSync(join(__dirname, 'webauth.exe'), [], { input: Buffer.of(0), windowsHide: true, timeout: 5000 })
      .status === 0
  get problem() {
    if (this.host.error) return this.host.error
    if (!this.api) return 'Windows WebAuthn API 7 or helper unavailable.'
    if (this.host.config.store?.encrypted) return 'Full configuration encryption is unsupported.'
    if (this.host.service?.storage.uncertain)
      return 'Save outcome unknown. Restart and inspect the configuration.'
    try {
      void this.host.service?.state
    } catch {
      return 'Invalid vault metadata. Restore a verified backup.'
    }
    return ''
  }
  get state(): State | undefined {
    try {
      return this.host.service?.state
    } catch {
      return undefined
    }
  }
  timeout(n: number) {
    this.duration = n
    localStorage.setItem(preference, String(n))
    this.host.vault.forgetPassphrase()
  }
  ngOnDestroy() {
    this.password = this.repeat = this.code = ''
  }
  async run(op: string, id = '') {
    const service = this.host.service!
    const name = this.name.trim()
    const password = this.password,
      code = this.code.trim()
    this.ngOnDestroy()
    this.message = 'Waiting for Windows Security...'
    const ask = (note: string) => {
      if (!window.confirm(note)) throw Error('Cancelled')
    }
    const insert = (label: string) =>
      ask('Insert only ' + label + ' now. Continue to register and verify it twice.')
    try {
      switch (op) {
        case 'enable':
          await service.enable(password, [name, this.second.trim()].filter(Boolean), insert)
          break
        case 'disable':
          await service.disable(password)
          break
        case 'test':
          await service.test(id)
          break
        case 'rename':
          await service.rename(id, name)
          break
        case 'remove':
          ask('Verify a remaining key. Old copies of this envelope will still work.')
          await service.remove(id)
          break
        case 'add':
        case 'recover':
          await service.add(name, () => insert(name), op === 'recover' ? code : undefined)
          break
        case 'create':
        case 'delete':
          if (this.state?.recovery) ask('Remove the current recovery envelope? Backup copies remain valid.')
          await service.recovery(op === 'create', (key) =>
            window.confirm(
              'Write down this private code now. Confirm only after checking every character.\n\n' + key,
            ),
          )
          break
      }
      this.message = 'Verified successfully.'
      this.name = this.second = ''
    } catch {
      this.message =
        'Cancelled or failed. Check the key, password, recovery code and configuration before retrying.'
    }
  }
}
@Injectable()
class Settings extends SettingsTabProvider {
  id = 'fido2-vault'
  title = 'FIDO2 Vault'
  icon = 'key'
  getComponentType() {
    return Panel
  }
}
@NgModule({
  imports: [CommonModule, FormsModule],
  declarations: [Panel],
  providers: [Integration, { provide: SettingsTabProvider, useClass: Settings, multi: true }],
})
export default class Fido2Module implements OnDestroy {
  private host = inject(Integration)
  constructor() {
    window.addEventListener('unload', this.host.stop)
  }
  ngOnDestroy() {
    window.removeEventListener('unload', this.host.stop)
    this.host.stop()
  }
}

