// Exercise the installed package against Angular JIT without opening a Tabby profile.
const assert = require('node:assert/strict')
const Module = require('node:module')
const path = require('node:path')
require('@angular/compiler')
const { Injector, createNgModule } = require('@angular/core')
const root = path.resolve(process.argv[2], 'node_modules/tabby-fido2-vault')
const meta = require(path.join(root, 'package.json'))
assert.ok(meta.author && meta.keywords.includes('tabby-plugin'))
const core = {
  VaultService: class {},
  ConfigService: class {},
  PlatformService: class {},
}
class SettingsTabProvider {}
const original = Module.prototype.require
Module.prototype.require = function (id) {
  if (id === 'tabby-core') return core
  if (id === 'tabby-settings') return { SettingsTabProvider }
  if (id.startsWith('@angular/')) return original.call(module, id)
  return original.call(this, id)
}
const plugin = require(root).default
Module.prototype.require = original
const vault = {
  store: null,
  getPassphrase() {},
  isOpen() {},
  encrypt() {},
  decrypt() {},
  forgetPassphrase() {},
  setEnabled() {},
}
const get = vault.getPassphrase
global.window = { addEventListener() {}, removeEventListener() {} }
global.localStorage = {
  getItem() {
    return null
  },
}
const parent = Injector.create({
  providers: [
    { provide: core.VaultService, useValue: vault },
    {
      provide: core.ConfigService,
      useValue: { store: { encrypted: false }, save() {} },
    },
    {
      provide: core.PlatformService,
      useValue: { getAppVersion: () => '1.0.238', loadConfig() {} },
    },
  ],
})
const ref = createNgModule(plugin, parent)
assert.notEqual(vault.getPassphrase, get)
const [tab] = ref.injector.get(SettingsTabProvider)
const component = tab.getComponentType()
assert.ok(component.ɵcmp.template)
const panel = ref.injector.runInContext(() => new component())
assert.equal(panel.problem, '')
ref.destroy()
assert.equal(vault.getPassphrase, get)
console.log('Packaged module, settings, WebAuthn availability and teardown OK')
