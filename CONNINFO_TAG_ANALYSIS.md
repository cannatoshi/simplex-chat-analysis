# ConnInfo Tag 'I' (0x49) Analysis

## Summary

The decrypted plaintext of the `encConnInfo` field inside an `AgentConfirmation` envelope
starts with **`'I'` (0x49)**, which is the tag for **`AgentConnInfo`** — the initiating
party's connection information message. This is the correct and expected tag when the
**initiating party** (the one who created the invitation link) sends its confirmation.

The tag `'D'` (0x44) = **`AgentConnInfoReply`** is sent by the **accepting/joining party**.

If you are decrypting a message sent by the **joiner** in response to a contact link, the
body after double-ratchet decryption would start with `'D'`, not `'I'`. Conversely, if you
are decrypting a message sent by the **initiator** confirming the connection, it starts with
`'I'`.

---

## Two-Layer Encoding

There are **two distinct layers** where tag bytes appear:

### Layer 1: AgentMsgEnvelope (outer, on-wire)

Defined in `simplexmq/src/Simplex/Messaging/Agent/Protocol.hs:794-821`.

Format: `<agentVersion> <tag> <payload...>`

| Tag  | Constructor          | Purpose                              |
|------|----------------------|--------------------------------------|
| `'C'`| `AgentConfirmation`  | Connection confirmation (E2E + encrypted connInfo) |
| `'M'`| `AgentMsgEnvelope`   | Standard encrypted agent message     |
| `'I'`| `AgentInvitation`    | Invitation (plaintext body)          |
| `'R'`| `AgentRatchetKey`    | Ratchet key renegotiation            |

### Layer 2: AgentMessage (inner, after double-ratchet decryption)

Defined in `simplexmq/src/Simplex/Messaging/Agent/Protocol.hs:826-848`.

After decrypting the `encConnInfo` field of an `AgentConfirmation` envelope with the
double ratchet, the resulting plaintext is an `AgentMessage`:

| Tag  | Constructor             | Purpose                                   |
|------|-------------------------|-------------------------------------------|
| **`'I'`**| **`AgentConnInfo`**      | **Initiating party's queue confirmation (connInfo only)** |
| **`'D'`**| **`AgentConnInfoReply`** | **Accepting party's duplex confirmation (reply queues + connInfo)** |
| `'R'`| `AgentRatchetInfo`      | Ratchet info for renegotiation             |
| `'M'`| `AgentMessage`          | Private header + AMessage (regular messages) |

---

## Encoding Details

### `AgentConnInfo` ('I') — what you are seeing

```haskell
-- Protocol.hs:838
AgentConnInfo cInfo -> smpEncode ('I', Tail cInfo)
```

Wire format:
```
'I' <connInfo bytes...>
```

After the `'I'` byte, the rest is raw `ConnInfo` (`ByteString`), which is a **serialized
ChatMessage** from the simplex-chat layer.

### `AgentConnInfoReply` ('D')

```haskell
-- Protocol.hs:839
AgentConnInfoReply smpQueues cInfo -> smpEncode ('D', smpQueues, Tail cInfo)
```

Wire format:
```
'D' <length-prefixed SMP queue info list> <connInfo bytes...>
```

After the `'D'` byte, there is first a **NonEmpty list of `SMPQueueInfo`** (the reply
queues for duplex communication), followed by the `ConnInfo` bytes.

---

## What is ConnInfo?

```haskell
-- Protocol.hs:374
type ConnInfo = ByteString
```

At the simplexmq level, `ConnInfo` is an opaque `ByteString`. The simplex-chat application
layer encodes it via `encodeConnInfo` / `encodeConnInfoPQ` in
`src/Simplex/Chat/Library/Internal.hs:1763-1779`:

```haskell
encodeConnInfoPQ pqSup v chatMsgEvent = do
  vr <- chatVersionRange
  let info = ChatMessage {chatVRange = vr, msgId = Nothing, chatMsgEvent}
  case encodeChatMessage maxEncodedInfoLength info of
    ECMEncoded connInfo -> ...
```

The `ConnInfo` content is a **ChatMessage** serialized as either:
- **JSON** (starts with `{` or `[`) — `AppMessageJson`
- **Binary** — `AppMessageBinary` (tag byte + optional msgId + body)
- **Compressed** — starts with `'X'` followed by zstd-compressed data

Parsing logic (`src/Simplex/Chat/Protocol.hs:698-717`):
```haskell
parseChatMessages msg = case B.head msg of
  'X' -> decodeCompressed (B.tail msg)
  c -> parseUncompressed c msg
  where
    parseUncompressed c s = case c of
      '{' -> [ACMsg SJson <$> J.eitherDecodeStrict' s]
      '[' -> ...
      _   -> [ACMsg SBinary <$> (appBinaryToCM =<< strDecode s)]
```

The ChatMsgEvent inside is typically **`XInfo Profile`** (user profile information) for
direct contacts, or `XGrpLinkInv` for group links.

---

## Which Party Sends Which Tag?

### Duplex Handshake (v2+, current protocol)

1. **Accepting/Joining party** calls `mkAgentConfirmation` which creates:
   - `AgentConnInfoReply (qInfo :| []) connInfo` → tag **`'D'`**
   - This includes the reply queue(s) so the initiator can send messages back
   - Code: `Protocol.hs:3283-3288`

2. **Initiating party** calls `enqueueConfirmation` which creates:
   - `AgentConnInfo connInfo` → tag **`'I'`**
   - No reply queues needed (initiator already has the receive queue)
   - Code: `Protocol.hs:3290-3292`

### Processing on receipt

- **Initiator receives `'D'`** (from joiner's confirmation):
  - `Agent.hs:2929`: `AgentConnInfoReply smpQueues connInfo -> ...`
  - Emits `CONF confId pqSupport srvs connInfo` event to the chat layer

- **Joiner/Acceptor receives `'I'`** (from initiator's confirmation):
  - `Agent.hs:2960`: `AgentConnInfo connInfo -> ...`
  - Emits `INFO pqSupport connInfo` event to the chat layer

---

## Why You See 'I' Instead of 'D'

If you decrypted the `encConnInfo` of an `AgentConfirmation` and found `'I'`:

- The message was sent by the **initiating party** (the one who created the invitation/contact link)
- The receiving side is the **accepting/joining party** (the one who scanned/used the link)
- This is the initiator confirming the connection with their profile info
- The joining party would have previously sent their `'D'` tagged `AgentConnInfoReply`

If you expected `'D'`, you may be looking at a different direction of the handshake than
assumed. The flow is:

```
Joiner                          Initiator
  |                                |
  |-- AgentConfirmation('C') ----->|   encConnInfo decrypts to 'D' (AgentConnInfoReply)
  |                                |   → CONF event on initiator side
  |                                |
  |<--- AgentConfirmation('C') ----|   encConnInfo decrypts to 'I' (AgentConnInfo)
  |                                |   → INFO event on joiner side
  |                                |
  |<--- AgentMsgEnvelope('M') ----|   HELLO message
  |-- AgentMsgEnvelope('M') ----->|   HELLO message
  |                                |
  |         CON (connected)        |
```
