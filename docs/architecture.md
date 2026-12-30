# Architecture and upstream review

Reviewed [Tabby master](https://github.com/Eugeny/tabby/tree/4f0654da4b95ed5b68a34abd09e15d268535c82d) and compared the loader and vault/config services with [stable 1.0.238](https://github.com/Eugeny/tabby/tree/54869e108aaa336fdd01bc4de5b160fd8feccf7b). The runtime gate targets that stable release. Review again before extending the gate.

## Host contract

[HACKING](https://github.com/Eugeny/tabby/blob/v1.0.238/HACKING.md), the [loader](https://github.com/Eugeny/tabby/blob/v1.0.238/app/src/plugins.ts) and [entry point](https://github.com/Eugeny/tabby/blob/v1.0.238/app/src/entry.ts) show that Tabby scans plugin paths for tabby-prefixed modules with the tabby-plugin keyword, reads author metadata, shares Angular 15 and builtin tokens via require, and imports the default NgModule during Angular bootstrap. The module eagerly injects the integration. A multi-provider for SettingsTabProvider returns an inline Angular component. [Tabby's own settings](https://github.com/Eugeny/tabby/blob/v1.0.238/tabby-settings/src/components/vaultSettingsTab.component.ts) use NgbModal for passwords and call save with an explicit replacement password. Our wizard uses masked fields and confirmations. PIN handling stays inside Windows.

[VaultService](https://github.com/Eugeny/tabby/blob/v1.0.238/tabby-core/src/services/vault.service.ts) serializes getPassphrase, opens an unlock modal and caches a string in module scope. Its timer has a one-second minimum. Vault v1 uses PBKDF2-HMAC-SHA512 with 100,000 iterations and an eight-byte salt, then AES-256-CBC with a fresh 16-byte IV over JSON. We delegate all vault encryption and decryption to that service. The host exposes no passphrase provider. [Discussion 11573](https://github.com/Eugeny/tabby/discussions/11573), [Better Vault](https://github.com/TooMuhtsh/tabby-better-vault/blob/865e6116a642b30412d08297d0dbd0bf16daccd6/src/vaultBridge.service.ts) and [KeePassXC](https://github.com/chomoe327/tabby-vault-keepassxc) informed the instance interception.

The module intercepts getPassphrase, forgetPassphrase and isOpen on one instance. A shared promise serializes hardware requests. An epoch invalidates late results. The separate cache uses localStorage.vaultRememberPassphraseFor with a seven-day ceiling. Lock and unload drop references and stop the helper. A wrapper around encrypt preserves vault.fido2 across routine saves and rejects explicit password replacement. setEnabled prevents destructive changes outside the panel. Disabled calls delegate to the host. UI state and secrets already returned to consumers remain under their control.

[ConfigService](https://github.com/Eugeny/tabby/blob/v1.0.238/tabby-core/src/services/config.service.ts) schedules initialization with a timer. Module construction can precede decryption, but maybeDecryptConfig requests a password **before** assigning the decrypted config proxy and calling vault.setStore. Our metadata lives inside the vault record and is unavailable through the service at that point. Full configuration encryption is unsupported. The plugin refuses migration of encrypted configurations and rejects hardware-mode writes through that path. No startup or config loader patches are used.

## Commit protocol

Tabby's ordinary vault.save emits contentChanged and ConfigService schedules a save without exposing its completion to the caller. For transitions we decrypt with an explicit password, generate 32 random bytes, register one or two keys sequentially, verify each envelope by fresh assertion, encrypt through the original service and compare the decrypted JSON with the source. Before replacement, an exclusive file beside config.yaml receives the old encrypted vault and is flushed. We compare disk, service and config snapshots, stage the entire new vault object in both services, await config.save and read back the primary. This preserves the four v1 fields and adds one fido2 member. Key edits use the same commit, leaving ciphertext unchanged.

[Electron storage](https://github.com/Eugeny/tabby/blob/v1.0.238/app/lib/config.ts) atomically replaces config.yaml and then separately writes config.yaml.backup. Failure before replacement restores old in-memory state when the primary is unchanged. An exact new primary counts as committed even if the secondary write failed. Any other outcome blocks plugin operations until restart. A crash can leave registration or backup artifacts. There is no cross-process lock, compare-and-swap, durable multi-file transaction or rollback protection. Concurrent writers, sync and power-loss behavior of the filesystem remain limitations.

## Envelope v1

The fido2 mapping contains version 1, suite HKDF-SHA256+A256GCM, vault (32 random bytes), keys (1–32 envelopes), and optional recovery. Each envelope contains id, name, created (UTC ISO string), salt (32 bytes), nonce (12 bytes), ciphertext (32 bytes) and tag (16 bytes). Binary fields use canonical unpadded base64url. The vault identifier is also the global PRF input, allowing any listed credential to answer one request. A separate fresh HKDF salt and nonce are generated on every seal. The recovery id is @recovery, outside the credential alphabet.

Both HKDF info and GCM AAD are the UTF-8 bytes of ECMAScript JSON.stringify on this exact ordered array, without extra whitespace or Unicode normalization. Version is numeric and all other entries are strings.

```js
['tabby-fido2-vault', version, suite, vault, id, name, created, salt, nonce]
```

HKDF-SHA256 takes the 32-byte Windows PRF result or independently random recovery secret, decoded salt and info, and produces 32 bytes. AES-256-GCM protects the raw 32-byte password. Tabby receives its base64url encoding. Rename reseals and verifies. Decryption authenticates individual records, excluding list membership and Tabby's own CBC data.

## Native boundary

[Microsoft WebAuthn](https://learn.microsoft.com/en-us/windows/win32/webauthn/-webauthn-portal), [SDK declarations](https://github.com/microsoft/webauthn/blob/master/webauthn.h), [python-fido2 Windows](https://github.com/Yubico/python-fido2/blob/main/fido2/client/windows.py), [libfido2 Windows](https://github.com/Yubico/libfido2/blob/main/src/winhello.c) and the [W3C PRF extension](https://www.w3.org/TR/webauthn-3/#prf-extension) informed the implementation. A static C++ helper uses the SDK ABI directly, avoiding managed marshalling and raw HID access. It requires API 7, cross-platform attachment, required UV, USB or NFC transport, UP and UV bits, and clear backup flags. Registration requests ES256, hmac-secret and bEnablePrf with previous credentials excluded. Assertions use the allow list and global PRF input with Windows' default PRF preprocessing. No raw salt flag, signature derivation, attestation trust store or server is involved. The local RP is tabby-vault.invalid.

Each operation starts a fixed executable with inherited private stdin/stdout pipes and discarded stderr. No shell, listening socket or named service is involved. The request starts with one operation byte (0 self-check, 1 create, 2 evaluate). Operations 1 and 2 append 32 input bytes, a one-byte count and that many little-endian uint16 lengths followed by credential bytes. Registration returns a raw credential ID. Evaluation returns its zero-based index and exactly 32 PRF bytes. A nonzero exit, timeout, invalid framing, unsupported capability or missing result fails the request. The provider interface isolates registration, evaluation and cancellation for future platforms.

