# enc-sync, version 1

How `enc` (client) and `encd` (server) exchange an encrypted vault over TCP.

## Goals

- The server proves its identity before the client sends anything about itself.
- The client proves its identity before the server does any work for it.
- The server never learns the master password or anything stored in the vault.
- Two devices cannot silently overwrite each other's changes.

## Keys

| Key | Who has it |
|---|---|
| Server key pair (X25519) | Private half only on the server |
| Device key pair (X25519) | Private half only on the device, in an encrypted identity file |
| Shared secret (32 random bytes) | The server and that one device |

The **connection code** printed by `encd add` is unpadded URL-safe base64 of the
server's public key (32), the shared secret (32) and the first 4 bytes of the
BLAKE2b-256 hash of those 64 bytes. Send it privately: anyone who has it knows
the shared secret, although they still lack the device's private key.

## Handshake

`Noise_XKpsk3_25519_ChaChaPoly_SHA512` from the
[Noise Protocol Framework](https://noiseprotocol.org/noise.html), with the
prologue `enc-sync/1` and empty payloads.

    client -> server   e, es
    server -> client   e, ee
    client -> server   s, se, psk

The server looks up the device's public key while reading message 3 and closes
the connection if it is unknown or anything fails to decrypt. No reason is given.

## Framing

Every message is a 2-byte big-endian length followed by that many bytes. Each
frame has exactly one valid length, and any other closes the connection. After
the handshake every frame is a Noise transport message (data + 16-byte tag).

## Requests

One request per connection. Both directions start with a 37-byte head:

| Size | Field |
|---|---|
| 1 | Code |
| 32 | Digest: BLAKE2b-256 of a vault file, or zeros for none |
| 4 | Length of the data that follows, big-endian, at most 64 MiB |

The data follows in records of 32768 bytes; the last one may be shorter.

| Request | Code | Digest | Data |
|---|---|---|---|
| GET | 1 | zeros | none |
| PUT | 2 | the version this device last agreed on | the new vault |

| Reply | Code | Meaning |
|---|---|---|
| OK | 0 | Done. For GET: digest and data of the vault |
| EMPTY | 1 | No vault is stored yet |
| CONFLICT | 2 | The stored vault is not the one named in the PUT |
| ERROR | 3 | Not a vault, or the server could not store it |

A PUT of exactly what is already stored gives OK, so it is safe to retry.

## Limits of the protection

- A server that was broken into can delete the vault, or return an **older**
  copy of it. The client cannot always notice. It also has the encrypted file
  and can try to guess the master password, so that must be strong.
- An observer sees who connects to whom, when, and roughly how big the vault is.
- X25519 is not safe against a future quantum computer. The shared secret is
  mixed into the keys to protect recorded traffic, as long as the connection
  code stayed secret, and the vault inside has its own symmetric encryption.
- A revoked device keeps the copies it already has. After losing a device,
  also change the passwords stored in the vault.
