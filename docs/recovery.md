# Recovery and rollback

## Before a change

Quit other windows, pause synchronization, and make a secure offline copy of config.yaml. Use the config path shown in Tabby's settings. Keep the matching plugin package. A complete copy may include unrelated plaintext settings. Protect backups separately from keys and codes.

## Optional offline code

1. Open Settings → FIDO2 Vault → Create recovery code. Verify a registered key.
2. Transcribe the 43-character case-sensitive code to paper in private. Check every character before confirming. Cancelling leaves the previous configuration unchanged. Check that the panel reports success and recovery enabled.
3. Secure the paper separately. Avoid clipboard history, screenshots, print spooling and cloud storage. Only the encrypted envelope is saved.
4. To recover without the original key, enter a replacement name and the code, choose Add named key with code and enroll a new external key. The code authorizes enrollment without needing an old key. A new key is required to resume normal use. Lock and test before removing old entries.
5. Verify a working key to replace or delete recovery. Stale copies remain valid. At the 32-key limit a working key is needed to remove an entry before adding another. Leave a free slot for recovery.

## Lost or stolen key

Verify another key, then select Remove next to the missing entry with only the remaining key inserted. Removal deletes the live envelope. It cannot revoke copied envelopes. For a fresh random password, return to password protection using a working key and a new strong temporary password, then re-enable FIDO2 with trusted keys only. Recreate recovery if desired. Secure or retire all intermediate backups. Rotate individual stored secrets if they may already have been read.

## Return to native Tabby

Enter and repeat a strong new password of at least 12 characters in the FIDO2 panel and verify a hardware key. Restart, open the native vault and confirm the new password works. Only then uninstall or disable the plugin. Never use native Delete vault as a migration method.

## Interrupted migration

Stop making changes. Quit Tabby and preserve the primary, its .backup and all timestamped JSON files. A completed primary replacement contains ciphertext and metadata together. Try a copy in an isolated profile. If the old primary survived, use the old password. If the new primary survived, verify each key. A failed secondary write can leave a stale .backup.

If restoration is necessary, prefer the complete matching offline config.yaml. Otherwise, with Tabby closed, edit **a copy** of a compatible unencrypted configuration. Replace its entire top-level vault value with the JSON object from the chosen backup. JSON flow mappings are valid YAML, so a single line beginning with `vault: ` followed by the complete object works. Remove the previous vault block and avoid duplicate keys. Test in isolation before restoring. Never paste the object into an online converter.

- `config.yaml.original-password-<time>.json` holds the previous encrypted vault. Use the password valid before that migration.
- `config.yaml.hardware-<time>.json` holds the pre-disable encrypted vault and envelopes. Use the corresponding plugin and key or recovery code.
- Tabby's `config.yaml.backup` is a rolling copy that may already contain the new configuration.

A backup cannot restore later additions. Without any functioning keys, offline code or usable earlier backup, access is permanently lost.
