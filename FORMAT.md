# Vault file format, version 2

All numbers are unsigned and little-endian. "Encrypted" always means
XChaCha20-Poly1305 (IETF), which adds a 16-byte tag at the end.

The entries are encrypted with a random 32-byte **vault key**. Each **slot**
holds that same key, locked in a different way, so each slot can open the vault
on its own.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic: `ENCVAULT` |
| 8 | 4 | Format version: 2 |
| 12 | 4 | Number of slots, 1 to 16 |
| 16 | 24 | Nonce, random, new for each save |
| 40 | 104 each | Slots |
| after the slots | rest | Encrypted entries. Additional data: everything before them |

## Slots

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Type: 1 = password, 2 = extra key |
| 4 | 4 | Password: Argon2id passes (new: 3; accepted: 1 to 16). Else 0 |
| 8 | 8 | Password: Argon2id memory in bytes (new: 256 MiB; accepted: 64 MiB to 1 GiB). Else 0 |
| 16 | 16 | Password: random salt. Extra key: the id of the key |
| 32 | 24 | Nonce, random |
| 56 | 48 | Encrypted vault key. Additional data: the first 32 bytes of the slot |

- **Password:** the slot is encrypted with 32 bytes from Argon2id v1.3
  (parallelism 1), using the password and salt. There is exactly one such slot.
- **Extra key:** the slot is encrypted with 32 random bytes kept elsewhere.
- Slots of an unknown type are skipped when opening and kept when saving.

Setting a new password makes a new vault key and removes all other slots.

## Decrypted entries

A 4-byte entry count (at most 4096), then for each entry its name, user and
secret. Each string is a 4-byte length (at most 4096) followed by that many
bytes, without zero bytes. Names are not empty. Nothing may follow the last entry.

## The key file on a USB stick

`enc.key` in the top folder, 56 bytes: `ENCUSBK1`, a random 16-byte id, and a
random 32-byte key. It is not encrypted.

## The face file (beta)

`<vault>.face`, next to the vault, is what `systemd-creds encrypt --user
--name=enc-face` makes of these 2616 bytes: `ENCFACE1`, a random 16-byte id, a
random 32-byte key, and 5 face templates of 128 floats each. In the vault, the
key has a normal slot of type 2.

## Version 1

Still opened, and saved as version 2. A 64-byte header, then the encrypted
entries with that header as additional data. The key came directly from the
password.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic: `ENCVAULT` |
| 8 | 4 | Format version: 1 |
| 12 | 4 | Argon2id passes |
| 16 | 8 | Argon2id memory in bytes |
| 24 | 16 | Salt |
| 40 | 24 | Nonce |

## What it does not hide or prevent

- Anyone with the file can see that it is a vault, how many keys open it, and
  roughly how big it is. The same stick has the same id in every vault.
- Someone who can write to the file can put back an older copy of it.
- Copies made before a password change or `usb-remove` still open with the old
  password and keys.
