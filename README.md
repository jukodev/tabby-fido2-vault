# tabby-fido2-vault

Unlock Tabby's built-in vault offline using an external FIDO2 key. Windows handles verification and touch. Each enrolled credential can independently recover the same random vault password.

**Pre-release for Windows 11 x64 and Tabby 1.0.238.** The helper requires WebAuthn API 7 or later and a PRF-capable USB or NFC authenticator. The two YubiKey 5C NFC firmware 5.8 scenario still needs [physical validation](docs/manual-testing.md). Use a disposable profile first. No independent security audit or live Tabby validation has been completed.

Full configuration encryption is unsupported. Disable it in Tabby before setup. Close other windows, pause config sync, disable other vault plugins and make an offline copy of config.yaml first. Use a single local Windows account and a trusted plugin set.

## Build on Windows

Install Node 22.19 with npm 10, Visual Studio 2022 or newer with Desktop development with C++, MSVC x64 and Windows SDK 10.0.26100. Run in PowerShell from this checkout.

```powershell
npm ci
npm run lint
npm test
npm run build
node native/probe.cjs
npm pack
```

The lockfile pins JavaScript dependencies. The build uses vswhere, vcvars64, MSVC with static CRT and TypeScript. Packing rebuilds the executable and plugin. Toolchain differences can change binaries. The API probe does not interact with keys. See [manual testing](docs/manual-testing.md) for the opt-in hardware probe and upstream integration tests.

## Install locally

1. In Tabby use Settings → Plugins → Open Plugins Directory. Copy that directory path and quit all Tabby processes.
2. In the build directory run the following, substituting the copied path. Use the plugins directory containing node_modules as the prefix.

```powershell
$plugins = 'C:\path\to\plugins'
npm install --prefix "$plugins" --offline --no-audit --no-fund --ignore-scripts .\tabby-fido2-vault-0.1.0.tgz
```

3. Restart Tabby. Open Settings → FIDO2 Vault. For a new vault leave the current password blank. For an existing vault enter it once. Name one or two keys and select Enable FIDO2. Insert only the requested key for each stage. Complete registration and both verification prompts per key.
4. Lock and independently test each key, including after restarting. Choose offline recovery only if you can store the code securely. **Losing every key without recovery permanently loses access to the current vault.**
5. During normal use select the external security key in Windows Security, enter its PIN when prompted and touch it. Windows and authenticator policy control individual prompts. Tabby's remember interval applies. Zero minutes still coalesces requests for one second.

Use this panel for all protection changes. Native password changes and vault deletion are blocked while active. Before uninstalling or upgrading to an unreviewed Tabby version, return to password protection and verify it after restart. See [recovery](docs/recovery.md).

## Repository guide

- [Architecture and upstream findings](docs/architecture.md) covers the host integration, on-disk format and helper protocol.
- [Threat model](docs/security.md) and [reporting](SECURITY.md) describe trust assumptions and limitations.
- `src/index.ts` registers Angular settings and the module. `lifecycle.ts` coordinates migration, cache and keys. `storage.ts` handles backup and commit. `envelope.ts` handles encryption. `provider.ts` and `windows.ts` isolate the OS integration.
- `native/` contains the helper, build and probe. `tests/` contains the mock, upstream harness and package smoke test. CI runs on Windows.

MIT licensed. The archive bundles js-yaml and argparse under their included licenses. Angular and Tabby services come from the host. No account, external service, Python, .NET or network access is needed at runtime.
