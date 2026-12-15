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
2      1    ttl            hops remaining; originators use their hop limit (default 7, §4)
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
* **Content ID**: `SHA-256("bitchat-pq/v1/content" || signed (0|1) || SigningBytes)[0:16]`.
  The frame ID covers the wire bytes, which anyone can change without
  breaking the signature (append valid padding, recompress). Receivers
  therefore deliver each broadcast (message, file, channel and group
  traffic) once per content ID, and only record the ID after the signature
  verified, so a forged copy cannot suppress the genuine one. It is also the
  ID applications see for public and channel messages.

## 3. Message types

| type | name            | addressing | signed      | payload |
|------|-----------------|------------|-------------|---------|
| 0x01 | announce        | broadcast  | always      | Announcement TLV (§4) |
| 0x02 | message         | broadcast  | default yes | UTF-8 text (≤ 32 KiB) |
| 0x03 | leave           | broadcast  | always      | empty |
| 0x04 | courierEnvelope | directed   | deposit yes | §12 |
| 0x10 | noiseHandshake  | directed   | no          | `step u8 || handshake message` (§6) |
| 0x11 | noiseEncrypted  | directed   | no          | transport message (§7) |
| 0x20 | fragment        | inherits   | no          | §5 |
| 0x21 | requestSync     | one hop    | no          | GCS filter (§11) |
| 0x22 | fileTransfer    | broadcast  | default yes | File TLV (§8) |
| 0x25 | groupMessage    | broadcast  | default yes | group ciphertext (§13) |
| 0x26 | groupFile       | broadcast  | default yes | group ciphertext of a File TLV (§13) |
| 0x29 | voiceFrame      | broadcast  | final only  | voice packet (§15) |
| 0x2C | announceV2      | broadcast  | never       | identity-free presence (§16) |
| 0x2D | channelMessage  | broadcast  | default yes | channel TLV (§14) |
| 0x2E | syncData        | one hop    | no          | one stored frame (§11) |
| 0x2F | channelFile     | broadcast  | default yes | channel file (§14) |

Timestamps: packets more than 10 minutes in the future or older than the
sync window (30 minutes) are dropped; duplicate suppression remembers frame
IDs for that whole window.

A `leave` is honoured only while it is fresh (within the peer timeout) and
newer than the sender's latest announce; an older one is a replay.

## 4. Announce

TLV entries `type u8 || length u16 || value`. Unknown types are ignored.

| tlv  | field        | value |
|------|--------------|-------|
| 0x01 | nickname     | UTF-8, ≤ 64 bytes (required) |
| 0x02 | kemKey       | ML-KEM-768 encapsulation key, 1184 B (required) |
| 0x03 | signingKey   | ML-DSA-65 public key, 1952 B (required) |
| 0x04 | neighbors    | n × 8-byte peer IDs of direct neighbours (≤ 16) |
| 0x05 | capabilities | big-endian bitfield: 0x1 courier, 0x2 relay |
| 0x06 | ttl          | u8: the hop limit the sender originates packets with (absent = 7) |

Receivers verify `peerID(kemKey, signingKey) == senderID` and the signature.
An announce received with `ttl` equal to its originator's hop limit (TLV
0x06, default 7) came from a direct neighbour; the receiver records that
link for directed routing. Nodes choose their hop limit (1 reaches direct
neighbours only); the signed TLV keeps direct-neighbour detection exact.

Applications may pin a peer's identity learned out of band (e.g. a QR code
carrying its fingerprint). A pinned peer's keys never change: an announce,
handshake or courier envelope for its ID with other keys is rejected.
Signed broadcasts from senders whose keys are not known yet are held back
(bounded, 10 minutes) and processed once the keys arrive, instead of being
surfaced unverified. A signed announce with
keys is ~6.5 KB (14 fragments), so the default interval is 30 s; nodes also
announce on every new link and in reply to a newly discovered neighbour.

## 5. Fragmentation

Frames larger than 2531 bytes are split (receivers take any size up to
2 MiB; transports with small packets cut frames up themselves, and 2531
bytes fill exactly five Bluetooth writes of 512, §18). Each fragment is a `fragment` packet
with the original sender, recipient, timestamp, TTL and route and the payload

```
fragmentID [8] random || index u16 || total u16 || originalType u8 || data
```

where concatenating `data` in index order yields the complete encoded
original frame (including its signature and padding). Default chunk:
2453 bytes, so each fragment frame is ≤ 2531 bytes, with a source route of
up to four hops. Relays forward fragments
individually; only the final recipient(s) reassemble. Receivers bound
concurrent assemblies (128), size (2 MiB) and lifetime (60 s without a new
fragment, 10 minutes in all), and check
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
  equal the packet's sender ID**. The only exception is a rotating
  privacy-mode address (§16): a responder may bind an address it knows
  nothing about to the identity proven there, and an initiator only does so
  for an address it saw announced anonymously. An initiator that asked for
  an identity ID never accepts another identity in its place. The full keys
  behind an ID, once known, never change: a handshake, announce or envelope
  presenting other keys for that ID is rejected.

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
epoch u16 || counter u48 (big-endian, 8 bytes) ||
ChaCha20-Poly1305(k_epoch, 32 zero bits || LE64(counter), ad, plaintext)
ad        = senderAddress || recipientAddress || packet timestamp (u64)
plaintext = noisePayloadType u8 || data
```

**Rekeying.** Each direction starts at epoch 0 with its `Split()` key and
ratchets `k_{e+1} = HKDF-SHA256(k_e, info="bitchat-pq/v1/rekey")` after
10 minutes or 65,536 messages, erasing the old key (forward secrecy inside a
session). Receivers fast-forward up to 16 epochs (committing only after a
message authenticates), keep the previous epoch for stragglers, and keep a
1024-entry replay window per epoch. Sessions older than 24 h are replaced
by a fresh pqXX handshake (new ML-KEM exchange) for post-compromise
security.

Payload types: `0x01` private message (TLV `0x00` id, `0x01` content;
2-byte lengths), `0x02` read receipt, `0x03` delivered, `0x06` group invite,
`0x07` group update (§13), `0x08` voice packet (§15), `0x20` private file,
`0x21` file offer, `0x22` file part, `0x23` file acknowledgement (§8),
`0x40` ping, `0x41` pong,
`0x30` recognition secret (§16), `0x31` offline key and `0x32` its
acknowledgement (§12), `0x7F` opaque application data. Receivers
acknowledge messages and files with `delivered` and deduplicate by message
ID. Traffic that cannot be decrypted triggers a (rate-limited) new handshake.

**Order.** Nothing here depends on arrival order. Transport messages are
accepted in any order inside the replay window. The peer that writes
handshake message 4 sends its queued payloads right behind it, and on a mesh
those small packets overtake the fragmented handshake message, so a receiver
keeps transport messages that arrive while a handshake with their sender is
running (at most 32 packets and 256 KiB per peer, 4 MiB in total) and opens
them when it completes; if it fails they are discarded. Applications get
messages in arrival order and sort by the authenticated packet timestamp.

## 8. Files

TLV with 4-byte lengths: `0x04` id, `0x01` name, `0x02` MIME type,
`0x03` content (≤ 1 MiB), and optionally `0x05` what the application says
about the file (≤ 1 KiB, opaque: dimensions and a preview, say).

A private file for a peer that is online and has the capability `0x4`
travels as a **transfer** instead of one large message: an offer and
numbered parts, each a session message of its own, which the receiver
acknowledges.

```
transferID = SHA-256("bitchat-pq/v1/transfer" || file ID)[0:8]
offer 0x21   size u32 || partSize u16 || SHA-256(content) [32] ||
             3 × (len u8 || value): file ID, name, MIME type
             optional: len u16 || the application's bytes (≤ 1 KiB)
part  0x22   transferID || index u16 || data   (partSize bytes, the last less)
ack   0x23   transferID || state u8 || next u16 || bitmap (≤ 64 bytes)
             state 0: every part before next is here, and those set in the
                      bitmap (bit 0 of byte 0 is part next)
             state 1: the whole file is here (now, or delivered before)
             state 2: unknown transfer: offer it again
```

The sender uses parts of 2400 bytes and sends the first ones right behind
the offer. The receiver acknowledges every second part, the first four, and
at once when one is missing or the file is complete; otherwise within 100 ms.
State 1 takes the place of `delivered`. The sender keeps a window of 2–256
parts under way, growing it while parts wait less than 400 ms in queues
along the path and shrinking it beyond that (after RFC 6817), and halves it
when parts are lost: those sent clearly before one that arrived, or all when
nothing is heard for the retransmission timeout (1–20 s). After a timeout, a
new session, or the peer's return, it makes the offer again and goes on from
what the answer says is there. Receivers hold an unfinished file for 10
minutes, at most 4 per peer and 32 MiB in all. Peers without the capability
get payload `0x20`, absent ones a courier envelope (§12).

**Ping.** `0x40` carries an 8-byte nonce and any ballast; the peer answers
`0x41` with the nonce. Nodes with the capability `0x4` answer. A ping goes
out on every link a neighbour is heard on: the answer measures the response
time and proves that this link works both ways, and transfers then use only
the fastest proven link.

## 9. Relaying

On receipt: decode, drop duplicates (frame ID), our own packets and stale
timestamps. Process locally, then if `ttl > 1` and the packet is not
addressed to us, forward the frame with `ttl - 1` after a random 2–80 ms
delay:

* source-routed packets (§10) go only to the next hop;
* other directed packets go only to the recipient's links if it is a known
  direct neighbour, otherwise they are flooded. Hearing a neighbour on a
  link does not prove that it hears us there (an iPhone without Apple's
  multicast entitlement receives on the local network but cannot send), so
  a copy goes out on one link of every transport the neighbour was recently
  heard on directly, i.e. with the TTL its packets start with;
* broadcast packets go to every link except the one they arrived on, unless
  that link is *shared* (a GATT server notifying several centrals, or a LAN
  multicast group).

## 10. Source routing

Announces list each node's direct neighbours (signed). A sender builds a
graph from edges that **both** endpoints list (its own neighbour list is
authoritative for edges touching it), runs BFS to the recipient and, if the
path has 1–4 intermediate hops, writes them into the route field
(`HAS_ROUTE`). A relay finds itself in the route and forwards only to the
next hop (or the recipient after the last hop); nodes not on the route do not
relay. Fragments inherit the route. If a routed private message gets no
`delivered` within 10 s, the sender resends it by flooding and suppresses
routing to that peer for 60 s; handshake retries always flood, on every
link.

Over which links a private message leaves its sender is the sender's choice:
where the recipient was heard lately, everywhere, or one transport after the
other while no `delivered` comes. It may therefore arrive several times, each
time encrypted anew; the message ID tells (§7), and every copy is
acknowledged.

## 11. Gossip sync

Nodes keep recent broadcast frames (public, channel and group messages and
files, and the newest announce per sender) for the sync window (default 30
minutes), up to 1000 items / 16 MiB, each **with the TTL it arrived with**
(for reassembled packets, the TTL of their fragments). On every
new link and every 30 s they send each neighbour a `requestSync` (TTL 1)
whose payload is a Golomb-coded set of the frame IDs they hold (to a new
relay, without the announces of senders not heard there, so that its answer
tells who is):

```
version u8 (1) || P u8 (14) || N u32 (items) || K u32 (distinct values) || rice bits
h(id) = BE64(id[0:8]) mod (N << P), sorted, delta-encoded, Golomb-Rice parameter P
```

The neighbour answers (at most every 5 s per link) on that link only with
up to 200 items / 256 KiB that are not in the filter (an item larger than
that goes alone), announces first. Each item travels inside a `syncData`
packet (TTL 1, never relayed) whose payload is the stored frame with its
TTL lowered by one, the hop it just made (a transparent relay, §17, serves
it unchanged). Items with TTL ≤ 1 are not served, so gossip never carries a
packet further than its originator's hop limit. The receiver processes the
inner frame as if it had arrived over the air and stores it, but does not
flood it live. 1000 IDs ≈ 2 KB, false positive rate 1/16384.

## 12. Couriers (store and forward)

**Forward-secret envelopes.** After a session is established, each side
hands the other an *offline key* inside the session (payload `0x31`:
`generation [8] || epoch u32 || chainKey [32]`), acknowledged with `0x32`
(`generation`) and re-sent until acknowledged. The initiator sends it at
once; the responder waits until it has decrypted something in the session
(what it sends right behind the last handshake message could overtake it).
The key ratchets with the clock, one step per hour:

```
chain_0     = HKDF(seed, "bitchat-pq/v1/offline-chain")        generation = HKDF(seed, "bitchat-pq/v1/offline-id")[0:8]
chain_{h+1} = HKDF(chain_h, "bitchat-pq/v1/offline-step")      epoch = hours since the Unix epoch
messageKey  = HKDF(chain_h, "bitchat-pq/v1/offline-msg" || id)

sealed = 0x03 || id [16] || expiry u64 ms (≤ 24 h) || generation [8] || epoch u32 || nonce [24] ||
         XChaCha20-Poly1305(messageKey, nonce, noisePayload,
                            ad = "bitchat-pq/v1/offline" || header || sender || recipient || packet timestamp)
```

The sender keeps only the current hour's chain key; the recipient keeps 26
hours (an envelope lives at most 24) and erases the rest, so an older
envelope cannot be decrypted with anything left on either device. The
ratchet depends only on the key and the time, so restoring an older backup
loses nothing. The recipient creates the key and stores it before sending
it, keeps up to 4 generations, and retires older ones 26 hours after the
sender first uses a newer one. The offline key authenticates the sender, so
a sealed envelope carries no public keys and no signature (about 80 bytes
plus the message) and its packet is unsigned; couriers cannot check it and
rely on their storage limits. Offline keys and recognition secrets are only
accepted from a live session, never from an envelope.

**Long-term-key envelopes (fallback).** Without an offline key (the two
never had a session), a payload is sealed to the recipient's static ML-KEM
key. It is readable by whoever later obtains that key; senders can refuse
this fallback (`RequireOfflineForwardSecrecy`).

```
deposit = 0x01 || id [16] || expiry u64 ms (≤ 24 h) || senderKEM [1184] || senderDSA [1952] ||
          kemCiphertext [1088] || ChaCha20-Poly1305(k, nonce 0, noisePayload, ad = id || expiry)
k       = HKDF-SHA256(ss, info = "bitchat-pq/v1/courier" || id || sender || recipient || expiry)
```

The packet uses the sender's and recipient's **stable identities** and is
signed by the sender (the included keys let anyone verify it). Nodes with the
courier capability verify and store deposits (caps: 32 per recipient, 64
per sender, 2048 / 32 MiB total) and, when the recipient announces, send
`courierEnvelope` deliveries (`0x02 || deposit frame`, routed like any
directed packet), up to 3 times. A deposit for a recipient that looks online
is still kept, for a single delivery at its next announce ("online" lags
behind someone walking away). Recipients deduplicate by envelope ID and
message ID.

Senders deposit when the recipient is known but offline, and also when a
handshake with a peer that looked online fails three times. Delivery and
read receipts may travel in envelopes too, so a message delivered by a
courier is still acknowledged. Couriers' holdings can be exported and
restored across restarts, so phones keep carrying messages for others even
if the OS kills the app.

## 13. Groups

The creator owns the roster and a 32-byte group key. It distributes
`groupInvite` / `groupUpdate` session payloads (TLV `0x10` state, `0x11`
key; state = id, name, creator, epoch, members) over pairwise sessions or
courier envelopes. Members accept them only from the creator and only with
a higher epoch; an update without the recipient (and without a key) means it
was removed. A roster for an existing group ID that names a different
creator is rejected (group IDs are public, so this is what stops a
takeover). Removing members rotates the key.

```
groupMessage payload = groupID [16] || epoch u32 || nonce [24] ||
                       XChaCha20-Poly1305(key_epoch, nonce, privateMessageTLV,
                                          ad = "bitchat-pq/v1/group" || groupID || epoch ||
                                               senderAddress || packet timestamp (u64))
```

Group messages are flooded, ML-DSA signed by default, and kept in gossip
sync so members catch up through any node. Receivers keep the previous
epoch's key only for the sync window plus clock skew after a rotation
(removed members still hold it), then erase it.

The key travels in a session and the messages are broadcasts, so a message
often arrives before the invite or update carrying its key. Receivers hold
group broadcasts for a group or epoch they have no key for (after the
signature check; at most 32 per group, 256 and 2 MiB in total, 10 minutes;
groups the node is not in are evicted first) and open them when the key
arrives.

`groupFile` (0x26) carries a File TLV (§8) the same way, with the label
`"bitchat-pq/v1/group-file"` in the associated data, so a file can never be
replayed as a message or vice versa.

## 14. Channels

`channelMessage` payload: TLV (2-byte lengths) `0x01` channel name (≤ 64,
lowercase), `0x02` text. Location channels are `geo:<geohash>` at
bitchat's precision levels (2 region, 4 province, 5 city, 6 neighborhood,
7 block); clients usually join the cell and its 8 neighbours. Every node
relays and syncs all channels; only joined channels surface to the app.

`channelFile` payload: `nameLen u8 || channel name || File TLV` (§8): a
public file in a channel, relayed and synced like its messages. Nodes that
do not know the type still relay it, but do not keep it for others.

## 15. Voice

```
voice packet = burstID [8] || seq u16 || flags u8 (0x01 final) || codec u8 || count u8 ||
               count × (len u16 || frame) || [digest [32] if final]
digest       = SHA-256 chain: d_0 = 0^32, d_{i+1} = SHA-256(d_i || body_i) over packets 0..final-1
```

Applications encode audio (e.g. Opus); ~5 frames go in each packet. Public
bursts are `voiceFrame` broadcasts with TTL 3; only the final packet is
signed, so one ML-DSA signature authenticates the whole burst (receivers
verify when every packet arrived). Private bursts ride the session (`0x08`).
Voice is never synced or couriered.

## 16. Privacy mode (rotating peer IDs)

A privacy-mode node transmits from `addr_e = HMAC-SHA256(K, "bitchat-pq/v1/address" || e)[0:8]`
with `K = HKDF(seed, "bitchat-pq/v1/privacy")` and epoch
`e = floor(unix / 900)`, and announces with `announceV2`:

```
version u8 (1) || epoch u32 || caps u64 || tagCount u8 || tags (8 each) || neighborCount u8 || neighbours
tag = HMAC-SHA256(secret_contact, "bitchat-pq/v1/tag" || epoch || addr_e || packet timestamp)[0:8]
```

Tags are padded with random values to a multiple of 16 and shuffled. After
any session, the privacy node sends the peer a per-contact recognition
secret and its nickname (`0x30`, inside the session); the peer then maps
each new address to the stable identity. The tag covers the packet
timestamp, senders use strictly increasing timestamps, and a contact
ignores a presence packet that is not newer than the last it recognised, so
recorded presence cannot be replayed. Broadcast signatures, signed leaves
and courier deposits are disabled in privacy mode because they would reveal
the identity.

Strangers only see anonymous, unlinkable presence, and cannot make the node
identify itself. In pqXX the responder sends its identity first, encrypted
only to the initiator's ephemeral key, so a privacy-mode node:

* answers handshake message 1 only if its payload is a **contact proof**
  `0x01 || HMAC-SHA256(secret, "bitchat-pq/v1/hs-proof" || e || initiatorAddr || responderAddr)[0:16]`,
  where `secret` is the recognition secret it gave that contact (or an open
  invite's secret) and `e` is the initiator's ephemeral ML-KEM key from the
  same message. The proof is useless on another ephemeral key, and a replay
  of the whole message gets a reply only the real contact can read;
* never initiates to an address it does not recognise (message 3 would send
  its identity to whoever answers there);
* ignores handshake and encrypted packets addressed to its permanent ID,
  and does not acknowledge courier envelopes: a reaction from the rotating
  address would reveal which address belongs to that ID.

Contacts always include the proof when they hold a recognition secret for
the peer. `PrivacyAnswerStrangers` disables these rules.

**Invites** pair two nodes that are not contacts yet. An invite is
`0x01 || secret [32] || fingerprint [32]` (65 bytes), shown out of band.
The inviter adds a tag for each open invite to its presence and accepts the
invite secret as a contact proof; the invitee recognises the inviter with
it, opens the handshake, and requires the inviter's keys to hash to the
invite's full fingerprint. Invites are single use and expire (24 h default).

## 17. Internet relays

Relays are ordinary nodes reachable over WebSocket (`/ws`, one binary
message = one frame); clients and other relays dial them and each
connection is a link. They advertise the relay capability (0x2) and usually act as couriers.

A **transparent** relay forwards frames with their TTL unchanged, so peers
connected to it see each other as direct neighbours and their hop limits
only count radio hops. Duplicate suppression still stops loops. A routed
packet reaching a transparent relay (which senders do not list in routes)
goes to the furthest hop of its route, or its recipient, that is the relay's
direct neighbour. Clients mark relay links as hubs and do not answer each
newly seen peer behind a hub with their own announce (newcomers get
announces through gossip sync), which would otherwise storm every client. Relays need no trust: they see addresses and timing, but
private payloads are end-to-end encrypted and public ones are signed.
Servers enforce connection caps (total, per IP), a 64 KiB frame limit and
per-connection rate limits.

## 18. BLE link layer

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
* While a link carries much data (over 4 KiB in a second), the peripheral
  side asks for a short connection interval, and for an ordinary one ten
  seconds after.
