# SimpleX CLI Contact Flow — C Implementation Guide

## Source Codebase Reference

- **simplex-chat**: `/home/user/simplex-chat-analysis/` (v6.4.10)
- **simplexmq**: `/home/user/simplexmq/` (tag 9346b85c, v6.4.8.0)

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Step 1: Create Contact Address](#2-step-1-create-contact-address)
3. [Step 2: Receive AgentInvitation on Contact Queue](#3-step-2-receive-agentinvitation-on-contact-queue)
4. [Step 3: Send AgentConfirmation](#4-step-3-send-agentconfirmation)
5. [Step 4: Receive Messages on Reply Queue](#5-step-4-receive-messages-on-reply-queue)
6. [Encoding Reference](#6-encoding-reference)
7. [Wire Format Reference](#7-wire-format-reference)
8. [Crypto Primitives Required](#8-crypto-primitives-required)
9. [ESP32 Implementation Notes](#9-esp32-implementation-notes)

---

## 1. Architecture Overview

### Encryption Layers (outer → inner)

```
Layer 1: TLS 1.3              (transport to SMP server)
Layer 2: Per-Queue E2E         (NaCl crypto_box, X25519 DH secret)
Layer 3: Double Ratchet E2E    (AES-256-GCM, X448 ratchet keys)
Layer 4: Application JSON      (ChatMessage with XInfo/XMsgNew events)
```

### Key Types Summary

| Key Type | Algorithm | Size | Purpose |
|----------|-----------|------|---------|
| rcvAuthKey | Ed25519 or Ed448 | 32/57 bytes | Authenticate recipient commands (GET, ACK, DEL) |
| sndAuthKey | Ed25519 or Ed448 | 32/57 bytes | Authenticate sender commands (SEND) |
| e2eDhKey (per-queue) | X25519 | 32 bytes | Per-queue NaCl crypto_box E2E |
| rcvDhKey (server) | X25519 | 32 bytes | DH with SMP server for queue crypto |
| X3DH keys (pk1, pk2) | X448 | 56 bytes each | Double Ratchet initialization |
| Ratchet DH keys | X448 | 56 bytes | Double Ratchet chain stepping |
| KEM keys (optional) | SNTRUP761 | 1088 bytes | Post-quantum hybrid (can skip for MVP) |

### Source File Map

| Component | File | Key Lines |
|-----------|------|-----------|
| Agent connection flow | `simplexmq/src/Simplex/Messaging/Agent.hs` | `newConn` ~832, `joinConnection` ~1060 |
| Queue creation/send | `simplexmq/src/Simplex/Messaging/Agent/Client.hs` | `newRcvQueue_` ~1378, `sendConfirmation` ~1646 |
| SMP wire protocol | `simplexmq/src/Simplex/Messaging/Protocol.hs` | Commands, ClientMsgEnvelope ~1067 |
| Binary encoding | `simplexmq/src/Simplex/Messaging/Encoding.hs` | `smpEncode`, `smpP` |
| Agent protocol msgs | `simplexmq/src/Simplex/Messaging/Agent/Protocol.hs` | `AgentMsgEnvelope` ~772 |
| Double Ratchet | `simplexmq/src/Simplex/Messaging/Crypto/Ratchet.hs` | X3DH ~467, init ~643 |
| NaCl crypto_box | `simplexmq/src/Simplex/Messaging/Crypto.hs` | `cbEncrypt` ~1268, `pad` ~1059 |
| Chat message format | `simplex-chat/src/Simplex/Chat/Protocol.hs` | `AppMessageJson` ~210 |
| Chat commands | `simplex-chat/src/Simplex/Chat/Library/Commands.hs` | `APICreateMyAddress` ~1971 |
| Chat subscriber | `simplex-chat/src/Simplex/Chat/Library/Subscriber.hs` | CONF handling ~414, MSG handling ~470 |

---

## 2. Step 1: Create Contact Address

### What Happens

The CLI user types `/address` which triggers `APICreateMyAddress`.

**Source**: `Commands.hs:1971-1982` → calls `createConnection` in Agent.

### 2.1 Key Generation

The agent calls `newConn()` → `newRcvConnSrv()`:

#### A) Per-Queue E2E Keypair (X25519)

```
Source: Agent.hs ~942, Client.hs ~1378-1417

generateKeyPair(g) → (e2ePubKey: PublicKeyX25519, e2ePrivKey: PrivateKeyX25519)

- e2ePubKey (32 bytes): embedded in invitation URI as `dh=<base64url>`
- e2ePrivKey (32 bytes): stored in rcv_queues.e2e_priv_key in SQLite
- Purpose: NaCl crypto_box shared secret for per-queue E2E
```

#### B) Recipient Auth Keypair (Ed25519)

```
Source: Client.hs ~1378

generateAuthKeyPair(a, g) → (rcvPublicKey, rcvPrivateKey)

- rcvPublicKey: sent to SMP server in NEW command
- rcvPrivateKey: stored locally, used to sign GET/ACK/DEL commands
```

#### C) Server DH Keypair (X25519)

```
Source: Client.hs ~1378

generateKeyPair(g) → (dhPubKey, privDhKey: PrivateKeyX25519)

- dhPubKey: sent to SMP server in NEW command
- privDhKey: used to compute rcvDhSecret = DH(serverDhPubKey, privDhKey)
- rcvDhSecret: stored in rcv_queues.rcv_dh_secret
- Purpose: NOT for E2E with peer. This is for server-side queue access crypto.
```

#### D) X3DH Keypairs (X448) — for Double Ratchet

```
Source: Agent.hs ~950-960, Ratchet.hs ~439-445

generateRcvE2EParams(g, maxVersion, pqEnc):
  pk1: PrivateKeyX448 (56 bytes) → stored in ratchets_x3dh.dh1_priv
  pk2: PrivateKeyX448 (56 bytes) → stored in ratchets_x3dh.dh2_priv

Public keys derived:
  publicKey(pk1) → PubKey1 (56 bytes) → encoded in invitation URI e2e params
  publicKey(pk2) → PubKey2 (56 bytes) → encoded in invitation URI e2e params

Optional PQ-KEM (skip for minimal impl):
  pKem: SNTRUP761 keypair → stored in ratchets_x3dh.kem_priv
```

### 2.2 SMP Server Interaction

```
Client → Server: NEW <rcvAuthPubKey> <dhPubKey> [auth] [subMode] [qData] [ntfCreds]
Server → Client: IDS <rcvId> <sndId> <serverDhPubKey> [srvNtfId]
```

**Wire format of NEW command**:
```
Bytes: "NEW " + smpEncode(rcvAuthPubKey) + smpEncode(dhPubKey) + optional...
```

After receiving IDS:
```
rcvDhSecret = X25519.dh(serverDhPubKey, privDhKey)

Store in RcvQueue:
  - rcvId: identifier for our GET/ACK commands
  - sndId: identifier peer will use to SEND to us
  - rcvPrivateKey: for signing our commands
  - rcvDhSecret: for server-queue crypto
  - e2ePrivKey: our X25519 private key for per-queue E2E
```

### 2.3 Invitation URI Construction

The invitation URI combines queue info + X3DH params:

```
Format: smp://<mode>#/?v=<agent-version>&smp=<queue-uris>&e2e=<e2e-params>

Where mode = "contact" (for address) or "invitation" (for 1-time invite)

Queue URI: <host>/<sndId>#/?v=<client-version>&dh=<e2ePubKey_base64url>

E2E params: v=<ratchet-version>&x3dh=<pk1_pub_b64>,<pk2_pub_b64>
```

**Example**:
```
smp://contact#/?v=2..4&smp=smp.example.com/AbCd1234%23/?v=2..4%26dh=<32-byte-X25519-key-base64url>&e2e=v=2&x3dh=<56-byte-X448-key1-b64>,<56-byte-X448-key2-b64>
```

### 2.4 Subscribe to Queue

After creating the address, the client subscribes:
```
Client → Server: SUB
  (signed with rcvPrivateKey, sent to rcvId)
```

---

## 3. Step 2: Receive AgentInvitation on Contact Queue

### What Happens

A peer scans the QR code / pastes the invitation link and calls `joinConnection`.
The peer sends a CONF message to our Contact Queue. We receive it as a subscription event.

### 3.1 What the Peer Did (Joining Side)

The peer performed these operations:

#### A) Created their own SndQueue
```
Generated:
  - sndAuthKey (Ed25519): for authenticating SEND commands
  - e2ePrivKey_peer (X25519): for per-queue E2E DH
  - e2eDhSecret_peer = X25519.dh(our_e2ePubKey, e2ePrivKey_peer)
```

#### B) Performed X3DH Key Agreement (Sender Side)
```
Source: Ratchet.hs ~467-480, pqX3dhSnd

Input:
  spk1, spk2: peer's generated X448 private keys
  rk1, rk2: our X448 public keys (from invitation e2e params)

DH operations:
  dh1 = X448.dh(rk1, spk2)     // our pk1_pub with their sk2
  dh2 = X448.dh(rk2, spk1)     // our pk2_pub with their sk1
  dh3 = X448.dh(rk2, spk2)     // our pk2_pub with their sk2

X3DH KDF (Ratchet.hs ~499-508):
  assocData = pubKeyBytes(spk1) || pubKeyBytes(rk1)
  dhs = dhBytes(dh1) || dhBytes(dh2) || dhBytes(dh3)
  salt = 64 zero bytes
  (headerKey, nextHeaderKey, rootKey) = HKDF-SHA512(salt, dhs, "SimpleXX3DH", 96)
    → split into 3 × 32-byte keys
```

#### C) Initialized Sending Ratchet
```
Source: Ratchet.hs ~643-666, initSndRatchet

Uses rootKdf to derive initial chain key:
  (rcRK, rcCKs, rcNHKs) = rootKdf(ratchetKey, ourDHRr_pub, ourDHRs_priv, None)

rootKdf (Ratchet.hs ~1159-1166):
  dhOut = X448.dh(rcDHRr_pub, rcDHRs_priv)
  (rk', ck, nhk) = HKDF-SHA512("", dhOut, "SimpleXRootRatchet", 96)
    → 3 × 32 bytes: new root key, chain key, next header key
```

#### D) Encrypted the Confirmation

**Double Ratchet encryption** (Ratchet.hs ~902-937):
```
rcEncryptHeader:
  (ck', mk, iv, ehIV) = chainKdf(rcCKs)

  chainKdf (Ratchet.hs ~1168-1172):
    (ck', mk, ivs) = HKDF-SHA512("", ck, "SimpleXChainRatchet", 96)
    iv1 = first 16 bytes of ivs
    iv2 = last 16 bytes of ivs

  header = encodeMsgHeader(version, msgDHRs_pub, msgPN, msgNs)
  (ehAuthTag, ehBody) = AES-256-GCM.encrypt(headerKey, ehIV, paddedHeaderLen, assocData, header)

rcEncryptMsg (Ratchet.hs ~970-975):
  ad_full = assocData || encryptedHeader
  (emAuthTag, emBody) = AES-256-GCM.encrypt(mk, iv, paddedMsgLen, ad_full, agentMsgBody)
```

### 3.2 Message We Receive

The SMP server delivers a MSG to our subscribed Contact Queue.

**SMP-level response**:
```
MSG <msgId> <encryptedBody>
```

### 3.3 Decryption: Layer 2 (Per-Queue E2E)

```
Source: Client.hs ~1682-1686, ~1950-1953

Step 1: Parse ClientMsgEnvelope from the raw message body
  Wire format: [PubHeader][CbNonce: 24 bytes][EncryptedBody: remaining]

  PubHeader = [version: 1-2 bytes][Maybe PublicKeyX25519]
    - For confirmation: includes peer's e2ePubKey (PHConfirmation)
    - For normal messages: PHEmpty ('_')

Step 2: Derive per-queue E2E secret
  For contact queue (first message): We don't have e2eDhSecret yet.
  The peer's e2ePubKey is in the PubHeader (PHConfirmation variant).

  e2eDhSecret = X25519.dh(peer_e2ePubKey, our_e2ePrivKey)

  Alternatively, for already-established connections:
  rcvDhSecret was pre-computed and stored in the RcvQueue.

Step 3: Decrypt
  plaintext = cbDecrypt(e2eDhSecret, cmNonce, cmEncBody)

  cbDecrypt (Crypto.hs ~1302-1334):
    Split cmEncBody into: [16-byte Poly1305 tag][ciphertext]
    (rs, msg) = XSalsa20(e2eDhSecret, cmNonce, ciphertext)
    tag' = Poly1305.auth(rs, ciphertext)
    Verify: tag' == tag (constant-time comparison)
    Return msg

Step 4: Unpad
  unPad (Crypto.hs ~1066-1073):
    Parse [2-byte big-endian length][message][padding]
    Return first `length` bytes of message
```

**Nonce handling**:
- For sending: random 24-byte nonce included in ClientMsgEnvelope
- For receiving (server-assigned msgId): `cbNonce(msgId)` — pad/truncate msgId to 24 bytes

### 3.4 Decryption: Layer 3 (Parse AgentMsgEnvelope)

After per-queue E2E decryption, we have a `ClientMessage`:

```
Source: Protocol.hs ~1067-1090, Agent/Protocol.hs ~772-848

ClientMessage format:
  [PrivHeader][AgentMsgEnvelope body]

  PrivHeader:
    'K' + smpEncode(sndPublicKey)  → PHConfirmation (first message)
    '_'                             → PHEmpty (subsequent messages)

AgentMsgEnvelope for confirmation (tag 'C'):
  [version: 2 bytes]['C'][Maybe E2ERatchetParams][Tail: encConnInfo]

  Where E2ERatchetParams (binary):
    '0' → Nothing
    '1' + [version: 2 bytes][pubKey1: 1+56 bytes][pubKey2: 1+56 bytes][Maybe KEM]
```

### 3.5 Decryption: Layer 3 (Double Ratchet Decrypt)

```
Source: Ratchet.hs ~990-1008, rcDecrypt

The encConnInfo field is an EncRatchetMessage:

Wire format of EncRatchetMessage (Ratchet.hs ~773-787):
  [headerLen: 1 or 2 bytes][encryptedHeader][authTag: 16 bytes][Tail: encryptedBody]

Step 1: Parse EncRatchetMessage
  emHeader = read headerLen bytes of encrypted header
  emAuthTag = read 16 bytes
  emBody = remaining bytes

Step 2: Parse EncMessageHeader from emHeader
  [ehVersion: 2 bytes][ehIV: 16 bytes][ehAuthTag: 16 bytes][ehBody: Large-prefixed]

Step 3: Decrypt header using receiver's header key
  header_plaintext = AES-256-GCM.decrypt(rcHKr, ehIV, assocData, ehBody, ehAuthTag)

  If fails → try next header key (rcNHKr) for ratchet advance:
    header_plaintext = AES-256-GCM.decrypt(rcNHKr, ehIV, assocData, ehBody, ehAuthTag)

Step 4: Parse MsgHeader from header_plaintext
  [msgMaxVersion][msgDHRs: X448 public key][Maybe KEM params][msgPN: Word32][msgNs: Word32]

Step 5: Perform DH ratchet step (if new DH key from peer)
  If peer's DHRs differs from stored rcDHRr:
    - Save skipped message keys
    - Compute new root key: rootKdf(rcRK, msgDHRs, rcDHRs)
    - Generate new DH keypair for our side
    - Update ratchet state

Step 6: Derive message key from chain
  (ck', mk, iv, _) = chainKdf(rcCKr)

Step 7: Decrypt message body
  ad_full = assocData || emHeader
  plaintext = AES-256-GCM.decrypt(mk, iv, ad_full, emBody, emAuthTag)

Step 8: Unpad plaintext
  [2-byte length][message][padding] → message
```

### 3.6 What We Extract

After all decryption layers, we have the `connInfo` ByteString which is a JSON-encoded `ChatMessage`:

```json
{
  "v": {"min": 8, "max": 12},
  "event": "x.contact",
  "params": {
    "profile": {
      "displayName": "Bob",
      "fullName": "Bob Smith",
      "image": null,
      "preferences": {}
    }
  }
}
```

We also extract:
- Peer's `SndE2ERatchetParams` (X448 public keys for our ratchet init)
- Peer's `sndPublicKey` (from PrivHeader PHConfirmation)
- Optional: reply queue info (SMPQueueInfo)

---

## 4. Step 3: Send AgentConfirmation

### What Happens

After receiving the peer's contact request (CONF), we accept it.
We send back an AgentConfirmation with our profile + ratchet keys.

**Source**: `Subscriber.hs:414-427`, `Internal.hs:883-914`

### 4.1 Initialize Our Ratchet (Receiver Side)

```
Source: Ratchet.hs ~483-497, pqX3dhRcv
Source: Ratchet.hs ~674-699, initRcvRatchet

Using our stored X3DH private keys (from ratchets_x3dh) and peer's E2E params:

rpk1, rpk2: our X448 private keys (stored when we created the address)
sk1, sk2: peer's X448 public keys (from AgentConfirmation.e2eEncryption_)

DH operations:
  dh1 = X448.dh(sk2, rpk1)     // peer's pk2_pub with our sk1
  dh2 = X448.dh(sk1, rpk2)     // peer's pk1_pub with our sk2
  dh3 = X448.dh(sk2, rpk2)     // peer's pk2_pub with our sk2

X3DH KDF:
  assocData = pubKeyBytes(sk1) || pubKeyBytes(rpk1_pub)
  dhs = dhBytes(dh1) || dhBytes(dh2) || dhBytes(dh3)
  salt = 64 zero bytes
  (headerKey, nextHeaderKey, rootKey) = HKDF-SHA512(salt, dhs, "SimpleXX3DH", 96)

Initialize Ratchet:
  rcRK = rootKey
  rcSnd = Nothing  (we haven't sent yet)
  rcRcv = Nothing  (we'll create it when peer's first DR message arrives)
  rcNHKs = nextHeaderKey
  rcNHKr = headerKey (swapped from sender's perspective)
  rcDHRs = generate new X448 keypair (our ephemeral DH for ratchet)
```

### 4.2 Generate Our E2E Parameters

```
Source: Ratchet.hs ~448-455, generateSndE2EParams

Generate new X448 keypair pair for our E2E response:
  (ourPk1, ourPk2) → two X448 keypairs

  sndE2EParams = E2ERatchetParams(version, publicKey(ourPk1), publicKey(ourPk2), maybeKEM)
```

### 4.3 Encode the Confirmation Message

**Layer 4: Application (connInfo)**
```
Source: Internal.hs ~911-914

profileToSend = userProfileDirect(user, incognitoProfile, contact, True)
connInfo = encodeConnInfoPQ(pqSup, chatV, XInfo(profileToSend))

This produces JSON:
{
  "v": {"min": 8, "max": 12},
  "event": "x.info",
  "params": {
    "profile": {
      "displayName": "Alice",
      "fullName": "",
      "preferences": {}
    }
  }
}
→ serialized to ByteString
```

**Layer 3: Double Ratchet Encrypt**
```
Source: Agent.hs ~3339-3343, agentRatchetEncrypt

encConnInfo = rcEncryptMsg(msgEncryptKey, paddedLen, connInfoBytes)

Result: EncRatchetMessage bytes
  [headerLen][encryptedHeader][authTag: 16][encryptedBody]
```

**Layer 2: AgentMsgEnvelope**
```
Source: Agent/Protocol.hs ~796-797

AgentConfirmation {agentVersion, e2eEncryption_ = Just sndE2EParams, encConnInfo}

Binary: [version: 2 bytes]['C']['1' + smpEncode(sndE2EParams)][Tail: encConnInfo]
```

**Layer 2: ClientMessage wrapping**
```
Source: Protocol.hs ~1086-1090, Client.hs ~1646-1652

If senderCanSecure (we already sent SKEY):
  privHdr = PHEmpty → '_'
Else (first confirmation):
  privHdr = PHConfirmation(sndPublicKey) → 'K' + smpEncode(sndPublicKey)

clientMsg = ClientMessage(privHdr, smpEncode(agentConfirmation))
Binary: [privHdr][agentConfirmation bytes]
```

**Layer 1: Per-Queue E2E Encrypt**
```
Source: Client.hs ~1925-1933, agentCbEncrypt

cmNonce = random 24 bytes
paddedLen = e2eEncConfirmationLength (15904 bytes)
cmEncBody = cbEncrypt(e2eDhSecret, cmNonce, clientMsgBytes, paddedLen)

cbEncrypt (Crypto.hs ~1268-1283):
  padded = pad(msg, paddedLen)
    → [2-byte big-endian length][msg][padding with '#' chars]

  (rs, ciphertext) = XSalsa20(e2eDhSecret, cmNonce, padded)
  tag = Poly1305.auth(rs, ciphertext)
  result = tag || ciphertext   (16 + paddedLen bytes)

ClientMsgEnvelope:
  cmHeader = PubHeader(smpClientVersion, Just our_e2ePubKey)
  Binary: [version][1 + 32-byte e2ePubKey][cmNonce: 24 bytes][cmEncBody: remaining]
```

**Layer 0: SMP SEND Command**
```
Source: Client.hs ~1646-1652

SEND <flags> <clientMsgEnvelopeBytes>

Wire: "SEND " + smpEncode(MsgFlags) + " " + Tail(cmEnvelopeBytes)
```

### 4.4 SKEY Command (Sender Authentication)

Before sending the confirmation, if the queue mode supports it:

```
Source: Agent.hs ~3270-3281, Client.hs (secureSndQueue)

Client → Server: SKEY <sndPublicKey>
  (authenticates us as the sender for this queue)

Wire: "SKEY " + smpEncode(sndPublicKey)
```

---

## 5. Step 4: Receive Messages on Reply Queue

### What Happens

After the handshake completes, both sides have a duplex connection.
Messages arrive on our receive queue(s) as MSG events.

### 5.1 Server Delivers Message

```
Server → Client (on subscription): MSG <msgId> <encryptedBody>

The msgId is server-assigned and used as nonce source.
```

### 5.2 Layer-by-Layer Decryption

#### Layer 1: Per-Queue E2E Decrypt

```
Source: Client.hs ~1682-1686

Parse ClientMsgEnvelope:
  [PubHeader][CbNonce: 24 bytes][EncBody: rest]

  PubHeader for normal messages:
    [version]['0']  → no e2ePubKey (PHEmpty after connection established)

Decrypt:
  plaintext = cbDecrypt(rcvDhSecret, cbNonce, cmEncBody)

  cbDecrypt = XSalsa20-Poly1305 open:
    [16-byte tag][ciphertext] = cmEncBody
    (rs, msg) = XSalsa20(rcvDhSecret, cmNonce, ciphertext)
    verify Poly1305.auth(rs, ciphertext) == tag
    unPad(msg) → [2-byte len][data][padding] → data
```

#### Layer 2: Parse ClientMessage → AgentMsgEnvelope

```
ClientMessage: [PrivHeader][body]
  PrivHeader = '_' (PHEmpty for normal messages)
  body = AgentMsgEnvelope bytes

AgentMsgEnvelope for message (tag 'M'):
  [version: 2 bytes]['M'][Tail: encAgentMessage]
```

#### Layer 3: Double Ratchet Decrypt

```
Source: Ratchet.hs ~990-1157

encAgentMessage is an EncRatchetMessage:

Parse:
  [headerLen: 1-2 bytes][encHeader][authTag: 16 bytes][encBody: rest]

  Within encHeader, parse EncMessageHeader:
    [ehVersion: 2 bytes][ehIV: 16 bytes][ehAuthTag: 16 bytes][ehBody: Large]

Decrypt header:
  Try current header key (rcHKr):
    plainHdr = AES256GCM.decrypt(rcHKr, ehIV, rcAD, ehBody, ehAuthTag)

  If fails, try next header key (rcNHKr) for ratchet advance:
    plainHdr = AES256GCM.decrypt(rcNHKr, ehIV, rcAD, ehBody, ehAuthTag)
    → triggers DH ratchet step

Parse MsgHeader from plainHdr:
  [version][msgDHRs: X448 pubkey][Maybe KEM][msgPN: Word32][msgNs: Word32]

If ratchet step needed (new DHRs from peer):
  Skip missed messages (save their keys)

  DH ratchet step:
    (rcRK', rcCKr, nhk) = rootKdf(rcRK, msgDHRs, rcDHRs)
    rootKdf: dhOut = X448.dh(msgDHRs, rcDHRs_priv)
             HKDF-SHA512("", dhOut, "SimpleXRootRatchet", 96) → 3×32 bytes

    Generate new DH keypair for sending:
    (rcRK'', rcCKs, nhk2) = rootKdf(rcRK', msgDHRs, newDHRs_priv)

Derive message key:
  (ck', mk, iv, _) = chainKdf(rcCKr)
  chainKdf: HKDF-SHA512("", ck, "SimpleXChainRatchet", 96) → split into:
    ck' (32 bytes): next chain key
    mk (32 bytes): AES-256 message key
    iv1 (16 bytes): message IV
    iv2 (16 bytes): header IV (unused here)

Decrypt body:
  ad_full = rcAD || emHeader  (associated data + encrypted header bytes)
  plaintext = AES256GCM.decrypt(mk, iv1, ad_full, emBody, emAuthTag)

Unpad:
  [2-byte length][message][padding] → message bytes
```

#### Layer 4: Parse AgentMessage

```
Source: Agent/Protocol.hs ~812-832

AgentMessage format:
  'M' + [APrivHeader][AMessage]

  APrivHeader:
    [sndMsgId: Word32 → 4 bytes][prevMsgHash: 1+N bytes]

  AMessage for chat:
    [msgFlags][Tail: chatMessageBytes]
```

#### Layer 5: Parse Chat Message

```
Source: Chat/Protocol.hs ~698-717

chatMessageBytes is JSON:
  If starts with '{': single JSON message
  If starts with '[': batch of JSON messages
  If starts with 'X': zlib-compressed (decompress first, then parse)

JSON structure:
{
  "v": {"min": 8, "max": 12},
  "msgId": "base64-shared-msg-id",
  "event": "x.msg.new",
  "params": {
    "content": {
      "type": "text",
      "text": "Hello!"
    }
  }
}
```

---

## 6. Encoding Reference

### smpEncode Format for Primitive Types

```c
// Bool: 1 byte
'T' or 'F'

// Char: 1 byte
single ASCII byte

// Word16: 2 bytes, big-endian (network order)
bytes[0] = (val >> 8) & 0xFF;
bytes[1] = val & 0xFF;

// Word32: 4 bytes, big-endian
bytes[0..3] = network order

// Int64: 8 bytes as two Word32
high = (int64_t)val >> 32;
low  = val & 0xFFFFFFFF;
encode_word32(high); encode_word32(low);

// ByteString: 1-byte length prefix
bytes[0] = length;  // max 255
bytes[1..N] = data;

// Large ByteString: 2-byte length prefix (big-endian)
bytes[0..1] = length (Word16 big-endian);
bytes[2..N+1] = data;

// Maybe a:
'0' for Nothing
'1' + smpEncode(a) for Just a

// Tail (no length prefix):
raw bytes consumed to end

// Tuple (a, b):
smpEncode(a) + smpEncode(b)  // concatenated

// List:
bytes[0] = count;  // 1-byte count
followed by smpEncode of each element
```

### Key Encoding

```c
// PublicKeyX25519: 1-byte tag + 32 bytes
// In smpEncode: 1-byte length (32) + 32 raw bytes → 33 bytes total

// PublicKeyX448: 1-byte tag + 56 bytes
// In smpEncode: 1-byte length (56) + 56 raw bytes → 57 bytes total

// Ed25519 PublicKey: similarly length-prefixed

// In URI (strEncode): base64url encoding of raw key bytes
```

### Padding Format

```c
// pad(msg, paddedLen):
//   [2-byte big-endian msg_length][msg_bytes][padding with '#' (0x23)]
//   Total: paddedLen + 2 bytes? No — total = paddedLen bytes
//   msg_length must satisfy: msg_length + 2 <= paddedLen
//
// Padding constants:
//   e2eEncConfirmationLength = 15904  (for CONF messages)
//   e2eEncMessageLength      = 16000  (for MSG messages)

void pad(uint8_t *out, const uint8_t *msg, int msg_len, int padded_len) {
    out[0] = (msg_len >> 8) & 0xFF;
    out[1] = msg_len & 0xFF;
    memcpy(out + 2, msg, msg_len);
    memset(out + 2 + msg_len, '#', padded_len - 2 - msg_len);
}

int unpad(const uint8_t *padded, int padded_len, uint8_t **msg, int *msg_len) {
    if (padded_len < 2) return -1;
    *msg_len = (padded[0] << 8) | padded[1];
    if (*msg_len + 2 > padded_len) return -1;
    *msg = padded + 2;
    return 0;
}
```

---

## 7. Wire Format Reference

### 7.1 SMP Transport Block

```
Fixed block size: 16384 bytes (smpBlockSize)

Single transmission in block (no batching):
  [2-byte pad length][1-byte transmission count = 1]
  [2-byte transmission length (Large)][authenticator][transmission data]
  [16-byte auth tag (if TLS-encrypted block)]
  [padding to 16384 bytes]

Batch overhead: 19 bytes = 2 (pad) + 1 (count) + 16 (auth tag)
Available for data: 16365 bytes
```

### 7.2 Transmission Format

```
[authenticator][sessionId?][corrId][entityId][command]

authenticator:
  [1-byte length][signature bytes]  (if signed)
  [1-byte length = 0]              (if unsigned)

sessionId: only if not implied by TLS session
  [1-byte length][session bytes]

corrId: correlation ID for request/response matching
  [1-byte length][id bytes]

entityId: queue ID (rcvId or sndId)
  [1-byte length][id bytes]

command: 3-byte tag + optional space + params
  "NEW " [rcvAuthKey] [dhPubKey] ...
  "SUB"
  "GET"
  "ACK " [msgId]
  "SKEY " [sndKey]
  "SEND " [flags] " " [msgBody]
```

### 7.3 Command-Specific Formats

```
NEW command (create queue):
  "NEW " + smpEncode(rcvAuthPubKey) + smpEncode(rcvDhPubKey)
    + optional: smpEncode(auth) + smpEncode(subMode) + smpEncode(queueData) + smpEncode(ntfCreds)

IDS response (queue created):
  "IDS " + smpEncode(rcvId) + smpEncode(sndId) + smpEncode(srvDhPubKey)
    + optional: smpEncode(srvNtfId) + smpEncode(rcvSwchKey)

SKEY command (set sender key):
  "SKEY " + smpEncode(sndPublicKey)

SEND command (send message):
  "SEND " + smpEncode(MsgFlags) + " " + raw_message_bytes

MSG response (received message):
  "MSG " + smpEncode(msgId) + raw_encrypted_body

SUB command (subscribe):
  "SUB"

GET command (poll message):
  "GET"

ACK command (acknowledge):
  "ACK " + smpEncode(msgId)
```

### 7.4 ClientMsgEnvelope (Per-Queue E2E Layer)

```
[PubHeader][CbNonce: 24 raw bytes][EncBody: remaining bytes]

PubHeader:
  [version: smpEncode(Word16)][Maybe PublicKeyX25519: smpEncode(Maybe)]

  Version: 2 bytes big-endian

  Maybe PublicKeyX25519:
    '0'                                → Nothing (no key, PHEmpty)
    '1' + [1-byte len = 32][32 bytes]  → Just key (PHConfirmation)

EncBody = NaCl crypto_box output:
  [16-byte Poly1305 tag][XSalsa20 ciphertext]
```

### 7.5 ClientMessage (Inside Per-Queue E2E)

```
[PrivHeader][body: remaining bytes]

PrivHeader:
  'K' + smpEncode(APublicAuthKey)  → PHConfirmation (includes sender auth key)
  '_'                               → PHEmpty

  APublicAuthKey: tagged by algorithm
    [1-byte tag][key bytes]
```

### 7.6 AgentMsgEnvelope Tags

```
'C' → AgentConfirmation:
  [version: 2 bytes]['C'][Maybe SndE2ERatchetParams][Tail: encConnInfo]

'M' → AgentMsgEnvelope (normal message):
  [version: 2 bytes]['M'][Tail: encAgentMessage]

'I' → AgentInvitation:
  [version: 2 bytes]['I'][Large: strEncode(connReq)][Tail: connInfo]

'R' → AgentRatchetKey:
  [version: 2 bytes]['R'][E2ERatchetParams][Tail: info]
```

### 7.7 EncRatchetMessage (Double Ratchet Encrypted)

```
[emHeader: Large-prefixed bytes][emAuthTag: 16 bytes][emBody: Tail bytes]

  emHeader contains an EncMessageHeader:
    [ehVersion: 2 bytes][ehIV: 16 bytes][ehAuthTag: 16 bytes][ehBody: Large-prefixed]

    ehBody is AES-256-GCM encrypted MsgHeader:
      [msgMaxVersion: 2 bytes][msgDHRs: X448 pubkey][Maybe KEM][msgPN: Word32][msgNs: Word32]

  emAuthTag: AES-256-GCM auth tag of body encryption (16 bytes)

  emBody: AES-256-GCM encrypted message body
    Decrypted + unpadded = AgentMessage or connInfo bytes
```

---

## 8. Crypto Primitives Required

### For ESP32 C Implementation

#### Required Libraries

| Primitive | Purpose | Recommended C Library |
|-----------|---------|----------------------|
| X25519 | Per-queue E2E DH | libsodium (`crypto_scalarmult_curve25519`) |
| X448 | Double Ratchet DH | libdecaf or manual X448 |
| Ed25519 | SMP command signing | libsodium (`crypto_sign_ed25519`) |
| XSalsa20-Poly1305 | Per-queue NaCl crypto_box | libsodium (`crypto_secretbox_xsalsa20poly1305`) |
| AES-256-GCM | Double Ratchet msg/header encrypt | mbedTLS or esp-idf AES |
| HKDF-SHA512 | Key derivation | mbedTLS HKDF |
| SHA512 | Hashing (for authenticator) | mbedTLS or libsodium |
| TLS 1.3 | Transport to SMP server | mbedTLS |

#### NaCl crypto_box Detail

```c
// SimpleX uses a custom NaCl crypto_box (NOT the standard libsodium box).
// It uses the raw key as XSalsa20 key, NOT the hsalsa20(dh_shared, zero)
// intermediate step that libsodium's crypto_box does.
//
// From Crypto.hs ~1295-1299:
//   cryptoBox secret nonce s = tag <> c
//     where (rs, c) = xSalsa20(secret, nonce, s)
//           tag = Poly1305.auth(rs, c)
//
// This is equivalent to NaCl's crypto_secretbox (symmetric key), NOT crypto_box.
// The DH shared secret IS the symmetric key directly.
//
// In libsodium terms:
//   shared_key = crypto_scalarmult(our_sk, their_pk)   // X25519 DH
//   crypto_secretbox_xsalsa20poly1305(ciphertext, msg, msg_len, nonce, shared_key)
//
// WARNING: libsodium's crypto_box_curve25519xsalsa20poly1305 applies
// HSalsa20 to the DH output first. SimpleX skips this step — it uses
// the raw DH output as the XSalsa20 key. You need crypto_secretbox
// with the raw DH result as the key.
//
// Correction check: Verify by reading Crypto.hs line 1263:
//   dh'(PublicKeyX25519 k, PrivateKeyX25519 pk _) = DhSecretX25519 $ X25519.dh k pk
//   cbEncrypt(DhSecretX25519 secret) = sbEncrypt_ secret
//   sbEncrypt_ secret nonce msg paddedLen = cryptoBox secret nonce <$> pad msg paddedLen
//
// So the DhSecret (raw X25519 output, 32 bytes) is used directly as XSalsa20 key.
// This IS equivalent to crypto_secretbox_xsalsa20poly1305 with the DH output as key.

// C implementation:
int simplex_cb_encrypt(
    const uint8_t shared_secret[32],  // X25519 DH output
    const uint8_t nonce[24],          // Random or msgId-derived
    const uint8_t *padded_msg,        // Already padded
    size_t padded_len,
    uint8_t *out                      // out_len = 16 + padded_len
) {
    return crypto_secretbox_xsalsa20poly1305(
        out,           // [16-byte zero prefix][ciphertext]
        padded_msg,    // [32-byte zero prefix][plaintext] (libsodium convention)
        padded_len,
        nonce,
        shared_secret
    );
    // NOTE: libsodium's crypto_secretbox adds 16-byte zeros to plaintext
    // and produces 16-byte auth tag prefix. Adjust for your library's API.
    //
    // Simplest approach: use crypto_secretbox_easy / crypto_secretbox_open_easy
    // which handle the tag placement automatically.
}
```

#### AES-256-GCM for Double Ratchet

```c
// Used for both header encryption and body encryption
// Key: 32 bytes (from HKDF chain derivation)
// IV: 16 bytes (from HKDF chain derivation) — NOTE: GCM standard is 12 bytes,
//     but SimpleX uses AES with 16-byte IV. Check if this is GCM or another mode.
//
// From Crypto.hs ~1012-1016:
//   encryptAEAD aesKey ivBytes paddedLen ad msg = do
//     aead <- initAEAD @AES256 aesKey ivBytes
//     msg' <- pad msg paddedLen
//     (AuthTag tag, ct) = aeadSimpleEncrypt aead ad msg' 16
//
// This uses crypton/cryptonite's AEAD interface with AES256.
// The auth tag is 16 bytes.
// IV is 16 bytes (AES block size), used with GCM mode.

int simplex_aead_encrypt(
    const uint8_t key[32],
    const uint8_t iv[16],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *plaintext, size_t pt_len,
    uint8_t *ciphertext,       // same length as plaintext
    uint8_t auth_tag[16]       // 16-byte GCM tag
);
```

#### HKDF-SHA512

```c
// SimpleX HKDF: extract-then-expand with SHA512
//
// hkdf salt ikm info outputLen:
//   prk = HKDF-Extract-SHA512(salt, ikm)
//   okm = HKDF-Expand-SHA512(prk, info, outputLen)
//
// hkdf3 (used for X3DH and chain KDF):
//   Output = hkdf(salt, ikm, info, 96)
//   Split into 3 × 32-byte keys

// X3DH KDF:
//   salt = 64 zero bytes
//   ikm = DH1 || DH2 || DH3 [|| PQ_shared_secret]
//   info = "SimpleXX3DH"
//   (headerKey, nextHeaderKey, rootKey) = split(hkdf(salt, ikm, info, 96))

// Root KDF (ratchet step):
//   salt = "" (empty)  — wait, let me re-check...
//   Actually from Ratchet.hs ~1159-1166:
//     rootKdf(RatchetKey rk, k, pk, kemSecret_):
//       dhOut = dhBytes'(dh'(k, pk))
//       ss = dhOut [|| kemSharedKey]
//       (rk', ck, nhk) = hkdf3(rk, ss, "SimpleXRootRatchet")
//   So: salt = rk (current root key), ikm = dhOut, info = "SimpleXRootRatchet"

// Chain KDF:
//   From Ratchet.hs ~1168-1172:
//     chainKdf(RatchetKey ck):
//       (ck', mk, ivs) = hkdf3("", ck, "SimpleXChainRatchet")
//       iv1 = first 16 bytes of ivs
//       iv2 = last 16 bytes of ivs
//   So: salt = "" (empty), ikm = ck, info = "SimpleXChainRatchet"

void simplex_hkdf3(
    const uint8_t *salt, size_t salt_len,
    const uint8_t *ikm, size_t ikm_len,
    const uint8_t *info, size_t info_len,
    uint8_t out1[32], uint8_t out2[32], uint8_t out3[32]
) {
    uint8_t prk[64];  // SHA512 output
    hkdf_extract_sha512(salt, salt_len, ikm, ikm_len, prk);

    uint8_t okm[96];
    hkdf_expand_sha512(prk, 64, info, info_len, okm, 96);

    memcpy(out1, okm, 32);
    memcpy(out2, okm + 32, 32);
    memcpy(out3, okm + 64, 32);
}
```

---

## 9. ESP32 Implementation Notes

### Minimal Implementation Path

For a working ESP32 client that can:
1. Create a contact address
2. Receive contact requests
3. Accept and exchange messages

**Phase 1: Transport (TLS + SMP commands)**
- mbedTLS for TLS 1.3 connection to SMP server
- Implement smpEncode/smpDecode for basic types
- Implement NEW, SUB, GET, ACK, SKEY, SEND commands
- Handle IDS, MSG, OK responses
- Fixed 16384-byte transport blocks

**Phase 2: Per-Queue E2E**
- X25519 DH key generation (libsodium or mbedTLS)
- XSalsa20-Poly1305 encrypt/decrypt (libsodium `crypto_secretbox`)
- ClientMsgEnvelope encode/decode
- Padding (trivial)

**Phase 3: Double Ratchet**
- X448 DH (most complex part — consider libdecaf or goldilocks)
- AES-256-GCM (mbedTLS)
- HKDF-SHA512 (mbedTLS)
- X3DH key agreement
- Ratchet state machine (init, encrypt header, encrypt msg, decrypt, step)
- EncRatchetMessage/EncMessageHeader encode/decode

**Phase 4: Application Layer**
- JSON encode/decode for ChatMessage (cJSON library)
- XInfo profile encoding
- XMsgNew text message encoding

### Memory Considerations

| Buffer | Size | Notes |
|--------|------|-------|
| Transport block | 16384 bytes | Fixed, one at a time |
| Padded confirmation | 15904 bytes | Largest single message |
| Padded message | 16000 bytes | Standard message |
| Ratchet state | ~500 bytes | Per connection |
| X448 keypair | 112 bytes | 56 pub + 56 priv |
| X25519 keypair | 64 bytes | 32 pub + 32 priv |
| Skipped msg keys | variable | Can limit to save RAM |

### Simplifications for MVP

1. **Skip PQ-KEM**: Set `pqSupport = PQSupportOff`. Avoids SNTRUP761 entirely.
2. **Single queue**: Support one contact at a time.
3. **No batching**: One transmission per block.
4. **No proxy**: Direct connection to SMP server only.
5. **No notifications**: Skip NKEY/NSUB.
6. **Skip message integrity checks**: prevMsgHash verification can be deferred.
7. **Limit skipped keys**: Store at most 10 skipped message keys.
8. **Fixed agent version**: Use a fixed version instead of negotiating.

### Critical Gotchas

1. **XSalsa20 key is raw DH output**: Do NOT use libsodium's `crypto_box` (which applies HSalsa20). Use `crypto_secretbox` with the raw X25519 DH result as the key.

2. **AES-256-GCM IV is 16 bytes**: Standard GCM uses 12-byte nonces. Verify that SimpleX's crypton library handles 16-byte IVs correctly (it likely does GCM with GHASH over the full IV).

3. **HKDF salt varies by context**:
   - X3DH: 64 zero bytes
   - Root KDF: current root key (32 bytes)
   - Chain KDF: empty string ("")

4. **Associated data in Double Ratchet**: The AD is `pubKeyBytes(sk1) || pubKeyBytes(rk1)` from the X3DH, and for message body encryption it's `AD || encryptedHeader`.

5. **Padding character is '#' (0x23)**: The pad function uses '#' as fill, not zero bytes.

6. **Version encoding**: VersionSMPC and VersionSMPA are Word16, encoded as 2 bytes big-endian. Version ranges are encoded as two Word16s (min, max).

7. **Entity ID in commands**: The rcvId/sndId are ByteStrings, encoded with 1-byte length prefix in the SMP transmission.

8. **Ed25519 signatures**: SMP commands to the server must be signed. The authenticator field uses Ed25519 signatures over the transmission bytes.

---

## Appendix: Complete Byte Map — Receiving a CONF Message

```
SMP Transport Block (16384 bytes):
├── [0..1]     Pad length (2 bytes, big-endian)
├── [2]        Transmission count (1 byte, = 0x01)
├── [3..4]     Transmission length (2 bytes, Large prefix)
├── [5..N]     Transmission:
│   ├── [+0]       Authenticator length (1 byte)
│   ├── [+1..+L]   Authenticator (signature or empty)
│   ├── [+L+1]     SessionId length (if not implied)
│   ├── [...]       SessionId bytes
│   ├── [...]       CorrId length (1 byte)
│   ├── [...]       CorrId bytes
│   ├── [...]       EntityId length (1 byte)
│   ├── [...]       EntityId bytes (= our rcvId)
│   ├── [...]       "MSG " (4 bytes)
│   ├── [...]       msgId (smpEncoded ByteString)
│   └── [...]       Encrypted body (Tail, to end of transmission):
│       │
│       │  ClientMsgEnvelope:
│       ├── [+0..+1]   PubHeader version (Word16)
│       ├── [+2]        Maybe tag: '1' (has e2ePubKey)
│       ├── [+3]        Key length: 32
│       ├── [+4..+35]   Peer's X25519 e2ePubKey (32 bytes)
│       ├── [+36..+59]  CbNonce (24 bytes, random)
│       └── [+60..]     NaCl encrypted body:
│           ├── [+0..+15]  Poly1305 auth tag (16 bytes)
│           └── [+16..]    XSalsa20 ciphertext of padded ClientMessage:
│               │
│               │  After decrypt + unpad:
│               │  ClientMessage:
│               ├── 'K'        PrivHeader tag (PHConfirmation)
│               ├── [...]      smpEncode(sndPublicKey)
│               └── [...]      AgentMsgEnvelope body:
│                   │
│                   │  AgentConfirmation:
│                   ├── [+0..+1]  Agent version (Word16)
│                   ├── [+2]      'C' tag
│                   ├── [+3]      '1' (Just e2eParams)
│                   ├── [+4..+5]  E2E version (Word16)
│                   ├── [+6]      Key1 length (56)
│                   ├── [+7..+62] Peer's X448 pubKey1 (56 bytes)
│                   ├── [+63]     Key2 length (56)
│                   ├── [+64..+119] Peer's X448 pubKey2 (56 bytes)
│                   ├── [+120]    Maybe KEM: '0' (None for non-PQ)
│                   └── [+121..]  EncRatchetMessage (Tail):
│                       │
│                       │  Double-Ratchet encrypted connInfo:
│                       ├── [+0]      Header length (1 byte)
│                       ├── [+1..+H]  EncMessageHeader:
│                       │   ├── [+0..+1]  ehVersion (Word16)
│                       │   ├── [+2..+17] ehIV (16 bytes)
│                       │   ├── [+18..+33] ehAuthTag (16 bytes)
│                       │   └── [+34..]   ehBody (Large-prefixed AES-GCM ciphertext)
│                       ├── [+H+1..+H+16] emAuthTag (16 bytes, body auth)
│                       └── [+H+17..]     emBody (AES-GCM ciphertext):
│                           │
│                           │  After AES-GCM decrypt + unpad:
│                           │  connInfo = JSON ChatMessage:
│                           │  {"v":{"min":8,"max":12},
│                           │   "event":"x.contact",
│                           │   "params":{"profile":{
│                           │     "displayName":"Bob",
│                           │     "fullName":""}}}
│                           │
├── [N+1..16367]  Padding (to fill block)
└── [16368..16383] Auth tag (16 bytes, if block-level encryption)
```

---

## Appendix: HKDF Constants

| Context | Salt | IKM | Info String | Output |
|---------|------|-----|-------------|--------|
| X3DH | 64 × 0x00 | DH1∥DH2∥DH3[∥PQ] | `"SimpleXX3DH"` | 96 → 3×32 (HK, NHK, RK) |
| Root Ratchet | current_root_key | DH(peer_pub, our_priv) | `"SimpleXRootRatchet"` | 96 → 3×32 (RK', CK, NHK) |
| Chain Ratchet | `""` (empty) | current_chain_key | `"SimpleXChainRatchet"` | 96 → CK'(32) + MK(32) + IVs(32) |

IVs from Chain Ratchet: split 32 bytes into iv1(16) + iv2(16).
- iv1: used for message body AES-GCM
- iv2: used for header AES-GCM

---

## Appendix: State Machine for Connection

```
                    ┌─────────────┐
                    │ No Connection│
                    └──────┬──────┘
                           │ /address (NEW → IDS → SUB)
                           ▼
                    ┌─────────────┐
                    │  Listening   │ rcvQueue.status = Active
                    │  (Contact)   │ X3DH keys stored
                    └──────┬──────┘
                           │ Receive CONF (AgentConfirmation)
                           ▼
                    ┌─────────────┐
                    │  Confirming  │ Decrypt CONF, extract peer profile
                    │              │ Initialize our ratchet (pqX3dhRcv)
                    └──────┬──────┘
                           │ Accept: send CONF back (AgentConfirmation)
                           │ SKEY → SEND confirmation
                           ▼
                    ┌─────────────┐
                    │  Connected   │ DuplexConnection
                    │  (Duplex)    │ Both sides have ratchet state
                    └──────┬──────┘
                           │ MSG events (both directions)
                           ▼
                    ┌─────────────┐
                    │  Messaging   │ Double Ratchet stepping
                    │              │ on each message
                    └─────────────┘
```
