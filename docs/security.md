# Threat model

The goal is to protect a locked vault copied from a trusted Windows machine. Trust Windows, its WebAuthn broker, the authenticator, Tabby, its entire plugin set, the helper, the build environment and the user's session. Hardware testing and independent review remain outstanding.

| Event | Protection and remaining risk |
| --- | --- |
| Configuration stolen | Each GCM envelope requires a credential PRF or the optional random recovery code. IDs, labels, timestamps, profiles and unencrypted configuration remain visible. Never put secrets in key names. |
| Key stolen | Windows requests verification and physical presence. The key alone lacks the stored vault and envelope. Remove its envelope, check for backups and rotate if exposure is suspected. |
| Vault and key stolen | UV and authenticator retry enforcement remain essential. Knowing the PIN or compromising verification may allow decryption. Keep spares separate. |
| Offline guessing | The generated password and recovery secret each contain 256 random bits. The PIN never enters HKDF. Old password backups still have the original password's guessing resistance. |
| Wrong PIN | Windows and the authenticator manage retries and lockout. No custom PIN entry, storage, retry loop or reset. Stop on unexpected PIN errors. |
| Tampering or substitution | GCM binds identity, vault, label, date, suite, salt and nonce. A different credential cannot normally open that record. Invalid metadata, wrong PRF length and failed verification abort. An attacker can delete records, substitute a whole configuration, or restore a stale valid copy. No trusted monotonic counter exists. |
| Downgrade | Unsupported PRF and UV fail closed. There is no password fallback for a recognized hardware record. Stripping the entire marker or disabling the plugin can restore Tabby's native UI. The random password still protects the ciphertext. Never type a hardware PIN in a Tabby password field. |
| Endpoint compromise | **Malware under the user account or a malicious plugin can read an unlocked vault**, patch the bridge, capture IPC, replace binaries, initiate requests or steal secrets. Desktop apps can claim the same RP. Approve only operations you initiated. |
| Memory disclosure | Mutable PRF, derived key and plaintext buffers are cleared where practical. Managed strings, intermediate copies, OS-owned WebAuthn responses and Tabby caches cannot be reliably zeroized. Dumps, swap, hibernation, clipboard, accessibility and screen capture can expose data. Use device encryption and protect crash reports. |
| Lost keys | Without the opt-in code or a remaining working credential there is no recovery for the current vault. A separate password backup recovers only its snapshot. |
| Revocation | Removing an envelope leaves old copies usable with the same vault password. The plugin never deletes credentials from a token. Follow the rotation procedure after possible compromise. |
| Supply chain | Review source and lockfile, build in a trusted environment, restrict write access to the profile and plugins, verify trusted hashes and avoid unrelated plugins. The local binary and package are unsigned. A hash from the same compromised distribution cannot establish authenticity. |

## Boundaries

The helper trusts the OS to mediate the local authenticator. Cross-platform selection, reported transport, backup flags and user verification are enforced. No vendor attestation or independent assertion signature verification is performed. Forged devices, compromised drivers or another local provider are outside the trust model. UV does not guarantee a fresh PIN prompt every time. Windows may reuse verification or choose another supported verification method. No PRF output is accepted as a password without opening and checking its envelope during unlock.

Tabby's existing AES-CBC vault lacks an authentication tag. GCM protects the password envelopes only. A successful JSON parse is a compatibility check and cannot establish integrity of legacy ciphertext. Keep trusted backups. An active attacker with write access can corrupt or roll back the file and cause data loss. Vault lock invalidates future retrieval, but cannot recall plaintext already delivered to a connection, native settings panel or another window.

The helper transmits binary results only via inherited pipes. It has no diagnostic output. Do not instrument these pipes, enable sensitive tracing or redirect the probe to capture outputs. Treat any unexpected password or touch prompt as suspicious.
