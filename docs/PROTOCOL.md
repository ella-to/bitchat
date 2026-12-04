# bitchat-pq wire protocol (v3)

bitchat-pq keeps the *mesh design* of [bitchat](https://github.com/permissionlesstech/bitchat):
BLE links, TTL flooding, duplicate suppression, fragmentation, signed
announces, and Noise-style end-to-end sessions. It replaces all classical
public-key crypto with NIST post-quantum standards:

| Purpose                     | bitchat                        | bitchat-pq                                   |
|-----------------------------|--------------------------------|----------------------------------------------|
| Key exchange / encryption   | Noise XX, X25519               | Noise **pqXX**, **ML-KEM-768** (FIPS 203)    |
| Signatures                  | Ed25519 (64 B)                 | **ML-DSA-65** (FIPS 204, 3309 B)             |
| AEAD / hash                 | ChaCha20-Poly1305 / SHA-256    | ChaCha20-Poly1305 / SHA-256 (unchanged)      |

Because the signature slot cannot hold a 3309-byte signature, the version
byte is **3** and the GATT UUIDs are new. bitchat-pq and classic bitchat
do not interoperate and never connect to each other.

All integers are big-endian unless stated otherwise.

## 1. Identity

A node's identity is a 32-byte random **master seed**:

```
dsaSeed = HKDF-SHA256(ikm=seed, salt="", info="bitchat-pq/v1/ml-dsa-65",  L=32)
kemSeed = HKDF-SHA256(ikm=seed, salt="", info="bitchat-pq/v1/ml-kem-768", L=64)
ML-DSA-65 key  = ML-DSA.KeyGen_internal(dsaSeed)     public key 1952 B
ML-KEM-768 key = ML-KEM.KeyGen_internal(kemSeed)     encapsulation key 1184 B

fingerprint = SHA-256("bitchat-pq/v1/fingerprint" || kemPK || dsaPK)   32 B
peerID      = fingerprint[0:8]                                          8 B
```

The peer ID is self-certifying: an announce is only accepted if its keys hash
to the sender ID. Show the fingerprint to users for out-of-band verification.

ML-DSA signatures use FIPS 204 context strings for domain separation:
`bitchat-pq/v1/packet` (packet signatures) and `bitchat-pq/v1/handshake`
(handshake transcript signatures). Signing is hedged (randomized).

## 2. Frame format

```
offset size field
0      1    version        = 3
1      1    type           (see §3)
2      1    ttl            hops remaining; originators use 7
3      8    timestamp      ms since Unix epoch
11     1    flags          0x01 HAS_RECIPIENT, 0x02 HAS_SIGNATURE,
                           0x04 IS_COMPRESSED, 0x08 HAS_ROUTE
12     4    payloadLength  bytes of the payload section below
16     8    senderID
[24    8    recipientID]                       if HAS_RECIPIENT
[      1+8n route: count n, then n hop IDs]    if HAS_ROUTE (not in payloadLength)
       ...  payload section:
              if IS_COMPRESSED: originalSize u32 || raw DEFLATE (RFC 1951) data
              else:             payload bytes
[      3309 ML-DSA-65 signature]               if HAS_SIGNATURE
[      padding]
```

* **Compression** is applied by the sender when the payload is at least
  256 bytes, the type is not handshake/encrypted/fragment, and DEFLATE makes
  it smaller. Decoders reject `originalSize > 2 MiB` or a ratio above 1032.
* **Padding** (PKCS#7 style: N bytes of value N, N ≤ 255) rounds frames up to
  the next of 256, 512, …, 2048 bytes. Decoders first try to parse the frame
  as-is (it must consume every byte), then strip padding and retry.
* **Signature** covers `SigningBytes`: the packet encoded with `ttl = 0`, no
  signature, no compression, no padding (so relays can decrement TTL and
  re-encoding is deterministic).
* **Frame ID** for duplicate suppression: `SHA-256(frame without byte 2)[0:16]`
  (byte 2 is the TTL). Relays forward frames byte-for-byte with only the TTL
  byte changed, so the ID is stable across the mesh.

## 3. Message types

| type | name            | addressing | signed      | payload |
|------|-----------------|------------|-------------|---------|
| 0x01 | announce        | broadcast  | always      | Announcement TLV (§4) |
| 0x02 | message         | broadcast  | default yes | UTF-8 text (≤ 32 KiB) |
| 0x03 | leave           | broadcast  | always      | empty |
| 0x10 | noiseHandshake  | directed   | no          | `step u8 || handshake message` (§6) |
| 0x11 | noiseEncrypted  | directed   | no          | transport message (§7) |
| 0x20 | fragment        | inherits   | no          | §5 |
| 0x22 | fileTransfer    | broadcast  | default yes | File TLV (§8) |

## 4. Announce

TLV entries `type u8 || length u16 || value`. Unknown types are ignored.

| tlv  | field        | value |
|------|--------------|-------|
| 0x01 | nickname     | UTF-8, ≤ 64 bytes (required) |
| 0x02 | kemKey       | ML-KEM-768 encapsulation key, 1184 B (required) |
| 0x03 | signingKey   | ML-DSA-65 public key, 1952 B (required) |
| 0x04 | neighbors    | n × 8-byte peer IDs of direct neighbours (≤ 16) |
| 0x05 | capabilities | big-endian bitfield (reserved, currently 0) |

Receivers verify `peerID(kemKey, signingKey) == senderID` and the signature.
An announce received with `ttl == 7` came from a direct neighbour; the
receiver records that link for directed routing. A signed announce with
keys is ~6.5 KB (14 fragments), so the default interval is 30 s; nodes also
announce on every new link and in reply to a newly discovered neighbour.

## 5. Fragmentation

Frames larger than 512 bytes are split. Each fragment is a `fragment` packet
with the original sender, recipient, timestamp, TTL and route and the payload

```
fragmentID [8] random || index u16 || total u16 || originalType u8 || data
```

where concatenating `data` in index order yields the complete encoded
original frame (including its signature and padding). Default chunk:
467 bytes, so each fragment frame is ≤ 512 bytes. Relays forward fragments
individually; only the final recipient(s) reassemble. Receivers bound
concurrent assemblies (128), size (2 MiB) and lifetime (60 s), and check
that the reassembled packet's sender and type match the fragments.

## 6. Session handshake: Noise pqXX

Protocol name `Noise_pqXX_MLKEM768_ChaChaPoly_SHA256`, following the KEM
version of Noise XX from *Post Quantum Noise* (Angel, Dowling, Hülsing,
Schwabe, Weber; ACM CCS 2022), with an explicit ML-DSA identity signature in
each static-key message:

```
pqXX:
  -> e
  <- ekem, s, sig
  -> skem, s, sig
  <- skem
```

Symmetric state is standard Noise (`HASH = SHA-256`, `HKDF` from the Noise
spec, ChaCha20-Poly1305 with 32 zero bits + 64-bit little-endian counter
nonce). `prologue = "bitchat-pq/v1" || initiatorPeerID || responderPeerID`.

Tokens:

* `e` (initiator): generate an ephemeral ML-KEM-768 key; send its 1184-byte
  encapsulation key; `MixHash(ek)`.
* `ekem` (responder): `(ss, ct) = Encaps(re)`; send `ct` (1088 B);
  `MixHash(ct)`; `MixKey(ss)`.
* `skem`: `(ss, ct) = Encaps(rs)`; send `EncryptAndHash(ct)`; `MixKey(ss)`.
  The receiver decapsulates with its static ML-KEM key, which authenticates
  it implicitly.
* `s`: send `EncryptAndHash(static ML-KEM encapsulation key)`.
* `sig`: send `EncryptAndHash(dsaPK || ML-DSA-65.Sign(ctx="bitchat-pq/v1/handshake", role || h))`,
  where `h` is the handshake hash just before this token and `role` is `'R'`
  (message 2) or `'I'` (message 3). The receiver verifies the signature,
  builds the peer identity from `(s, dsaPK)` and **requires its peer ID to
  equal the packet's sender ID**.

Every message ends with `EncryptAndHash(payload)` (currently empty).
Sizes without payload: 1184, 7566, 7582, 1104 bytes (~17.5 KB total,
fragmented). After message 4 both sides `Split()`: the initiator sends with
k1 and receives with k2. The final `h` is the channel-binding value.

Over the mesh each handshake message is a `noiseHandshake` packet whose
payload is `step (1..4) || message`. If both peers initiate at once, the one
with the numerically lower peer ID stays initiator.

Security properties: confidentiality and forward secrecy rest on ML-KEM-768
(ephemeral `ekem` plus both static `skem`s). Mutual authentication rests on
both ML-DSA-65 transcript signatures **and** static ML-KEM decapsulation
(defense in depth). Identity hiding: static keys are encrypted (the
initiator's under keys only the responder's static key can derive).

## 7. Transport messages

```
nonce u64 (big-endian) || ChaCha20-Poly1305(k, nonce32||LE64(nonce), ad, plaintext)
ad        = senderID || recipientID
plaintext = noisePayloadType u8 || data
```

The explicit nonce tolerates mesh reordering; receivers keep a 1024-entry
sliding replay window. Payload types: `0x01` private message (TLV `0x00` id,
`0x01` content; 2-byte lengths), `0x02` read receipt (message ID), `0x03`
delivered (message ID), `0x20` private file (File TLV), `0x7F` opaque
application data. Receivers send `delivered` automatically for messages and
files. If a node receives traffic it cannot decrypt (e.g. it restarted), it
re-initiates the handshake (rate-limited).

## 8. Files

TLV with 4-byte lengths: `0x04` id, `0x01` name, `0x02` MIME type,
`0x03` content (≤ 1 MiB).

## 9. Relaying

On receipt: decode, drop if the frame ID was seen in the last 5 minutes,
drop our own packets and packets whose timestamp is more than 10 minutes
off. Process locally, then if `ttl > 1` and the packet is not addressed to
us, forward the frame with `ttl - 1` after a random 2–80 ms delay:

* directed packets go only to the recipient's link if it is a known direct
  neighbour, otherwise they are flooded;
* broadcast packets go to every link except the one they arrived on, unless
  that link is *shared* (a GATT server notifying several centrals, or a LAN
  multicast group).

## 10. BLE link layer

* Service `D3628603-30E9-4132-8F64-3830342A19C5`, one characteristic
  `0C7D9DF2-3B4B-43A3-997B-5F628E5FD6D3` (read, write, write without
  response, notify).
* Every node is peripheral (advertises the service) and central (scans,
  connects, subscribes, writes without response).
* Frames are split into chunks of at most `ATT_MTU − 3` bytes:

```
byte 0     0xB0 | 0x01 (first) | 0x02 (last)
bytes 1-4  tag        random u32, same for all chunks of one frame
bytes 5-8  frameLen   u32, first chunk only
...        data
```

  The tag lets chunks from several centrals interleave on a GATT server that
  cannot tell its clients apart (BlueZ, WinRT).
