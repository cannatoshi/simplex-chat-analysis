# Zstd Compressed ConnInfo / Message Format Analysis

## Context

After body decryption, the plaintext starts with tag `'I'`. Following that payload we see:
```
58 01 31 22 b1 28 b5 2f fd ...
```

- `0x58` = ASCII `'X'` = compressed format marker
- `0x28 0xB5 0x2F 0xFD` = Zstd magic number (at offset +4 from 'X')

This document explains every byte between `'X'` and the Zstd frame.

---

## 1. Exact Byte Layout

```
Offset  Hex    Meaning
------  -----  --------------------------------------------------
0       58     'X' — markCompressedBatch tag (stripped before decoding)
                ↓ smpDecode starts here (NonEmpty Compressed)
1       01     List length = 1 (NonEmpty count byte, 1 item)
2       31     '1' (ASCII 0x31) — Compressed constructor tag
                (vs '0' = Passthrough, uncompressed)
3-4     22 b1  Big-endian Word16 = 0x22B1 = 8881 bytes
                This is the "Large" length prefix (2-byte length)
5-8     28 b5  Zstd magic number 0xFD2FB528 (little-endian)
        2f fd  ← Zstd frame starts here at offset 5
...            Zstd compressed data (8881 bytes total)
```

### Breakdown

| Field | Size | Your Bytes | Interpretation |
|-------|------|-----------|----------------|
| Compressed batch marker | 1 byte | `58` ('X') | Signals `decodeCompressed` path |
| NonEmpty list count | 1 byte | `01` | 1 compressed item in the batch |
| Compressed variant tag | 1 byte | `31` ('1') | `Compressed Large` (zstd-compressed) |
| Large length prefix | 2 bytes | `22 b1` | Big-endian Word16 = 8881 bytes of zstd data |
| Zstd frame | N bytes | `28 b5 2f fd ...` | Standard zstd frame (magic + blocks) |

So the 3 bytes `01 31 22b1` between 'X' and the Zstd magic are:
- **`01`** = list count (NOT a version byte)
- **`31`** = ASCII '1' = "this item is zstd-compressed" (vs '0' = passthrough)
- **`22 b1`** = 2-byte big-endian length of the compressed payload

---

## 2. The Two `Compressed` Variants

```haskell
data Compressed
  = Passthrough ByteString   -- tag '0', for messages ≤ 180 bytes
  | Compressed Large          -- tag '1', zstd-compressed
```

### Passthrough encoding (tag '0'):
```
30        '0' tag
XX        1-byte length prefix (max 255)
[data]    raw uncompressed bytes
```

### Compressed encoding (tag '1'):
```
31        '1' tag
XX XX     2-byte big-endian length prefix (Word16, "Large")
[data]    zstd compressed frame
```

The threshold: messages ≤ 180 bytes use Passthrough, larger ones use Compressed.

---

## 3. SMP Encoding of NonEmpty Compressed

```haskell
instance Encoding a => Encoding (L.NonEmpty a) where
  smpEncode = smpEncodeList . L.toList

smpEncodeList xs = B.cons (lenEncode $ length xs) . B.concat $ map smpEncode xs
```

So `NonEmpty Compressed` is encoded as:
```
[1 byte: item count] [item1] [item2] ...
```

For a single compressed message (the common case):
```
01                       — 1 item
31 XX XX [zstd-frame]    — the single Compressed item
```

For a batch of multiple items:
```
03                       — 3 items
31 XX XX [zstd-frame1]   — item 1 (compressed)
30 XX [raw-data]         — item 2 (passthrough)
31 XX XX [zstd-frame2]   — item 3 (compressed)
```

---

## 4. Pseudo-Code for Decompression

```python
import zstandard as zstd

def decode_compressed_message(data: bytes) -> list:
    """
    data = everything after the 'I' tag (or the full message body)
    """
    assert data[0] == 0x58  # 'X'
    payload = data[1:]       # strip 'X' marker

    # --- SMP decode NonEmpty Compressed ---
    item_count = payload[0]  # e.g., 0x01
    offset = 1
    results = []

    for _ in range(item_count):
        tag = payload[offset]  # '0' or '1'
        offset += 1

        if tag == 0x30:  # '0' = Passthrough
            length = payload[offset]  # 1-byte length
            offset += 1
            raw = payload[offset : offset + length]
            offset += length
            results.append(raw)

        elif tag == 0x31:  # '1' = Compressed (Large)
            length = int.from_bytes(payload[offset : offset + 2], 'big')  # 2-byte BE
            offset += 2
            compressed_data = payload[offset : offset + length]
            offset += length

            # Verify zstd magic (optional)
            assert compressed_data[:4] == b'\x28\xb5\x2f\xfd'

            # Decompress (max 65536 bytes)
            dctx = zstd.ZstdDecompressor()
            decompressed = dctx.decompress(compressed_data, max_output_size=65536)
            results.append(decompressed)

        else:
            raise ValueError(f"Unknown Compressed tag: {tag:#x}")

    # --- Parse each decompressed item ---
    messages = []
    for item in results:
        if len(item) == 0:
            messages.append(("error", "empty string"))
            continue

        first_byte = item[0:1]
        if first_byte == b'{':
            # Single JSON ChatMessage
            messages.append(("json", json.loads(item)))
        elif first_byte == b'[':
            # Batch of JSON ChatMessages
            for msg in json.loads(item):
                messages.append(("json", msg))
        else:
            # Binary-encoded AppMessage
            messages.append(("binary", decode_smp_binary(item)))

    return messages
```

---

## 5. What Comes Out After Decompression?

The decompressed content is a **JSON ChatMessage** (most common) or binary-encoded message. The first byte determines the format:

- **`{`** → Single JSON object: `ChatMessage`
- **`[`** → JSON array of `ChatMessage` objects (batch)
- **anything else** → SMP binary-encoded `AppMessage`

### Typical JSON ChatMessage structure:

```json
{
  "v": "8",           // chat protocol version range
  "msgId": "abc123",  // optional message ID
  "event": "x.msg.new",
  "params": {
    "content": {
      "type": "text",
      "text": "Hello!"
    }
  }
}
```

The `event` field determines the message type (`x.msg.new`, `x.msg.update`, `x.info`, `x.ok`, `x.grp.mem.info`, etc.).

---

## 6. ConnInfo Compression Path

For connection info specifically (handshake messages like `XInfo`, `XOk`, `XGrpAcpt`), the same format is used:

```haskell
-- src/Simplex/Chat/Library/Internal.hs:1768-1778
encodeConnInfoPQ pqSup v chatMsgEvent = do
  vr <- chatVersionRange
  let info = ChatMessage {chatVRange = vr, msgId = Nothing, chatMsgEvent}
  case encodeChatMessage maxEncodedInfoLength info of
    ECMEncoded connInfo -> case pqSup of
      PQSupportOn | v >= pqEncryptionCompressionVersion
                  && B.length connInfo > maxCompressedInfoLength -> do
        let connInfo' = compressedBatchMsgBody_ connInfo  -- 'X' + smpEncode(NonEmpty Compressed)
        pure connInfo'
      _ -> pure connInfo  -- uncompressed
```

ConnInfo is compressed when:
1. PQ encryption support is ON (`PQSupportOn`)
2. Chat version ≥ 8 (`pqEncryptionCompressionVersion`)
3. Encoded size > 10,968 bytes (`maxCompressedInfoLength`)

The compressed ConnInfo uses **identical byte layout** as regular messages: `'X' + smpEncode(NonEmpty Compressed)`.

---

## 7. Zstd Dictionary

**No dictionary is used.** The compression uses standard Zstd with compression level 3:

```haskell
compressionLevel :: Num a => a
compressionLevel = 3
```

Plain `Codec.Compression.Zstd.compress 3` — no dictionary ID, no custom dictionary. Any standard Zstd decompressor will work.

---

## 8. Size Limits

| Constant | Value | Purpose |
|----------|-------|---------|
| `maxLengthPassthrough` | 180 bytes | Below this, no compression (Passthrough) |
| `maxCompressedMsgLength` | 13,380 bytes | Compression trigger for messages |
| `maxCompressedInfoLength` | 10,968 bytes | Compression trigger for ConnInfo |
| `maxDecompressedMsgLength` | 65,536 bytes | Max decompressed size (bomb protection) |
| `compressionLevel` | 3 | Zstd compression level |

---

## 9. Source Locations

| File | Lines | What |
|------|-------|------|
| `src/Simplex/Chat/Protocol.hs` | 698-724 | `parseChatMessages`, `decodeCompressed`, `compressedBatchMsgBody_` |
| `src/Simplex/Chat/Library/Internal.hs` | 1768-1778 | `encodeConnInfoPQ` (ConnInfo compression) |
| `src/Simplex/Chat/Library/Commands.hs` | 3697 | Short link data compression (direct zstd, no SMP framing) |
| simplexmq: `Simplex.Messaging.Compression` | — | `Compressed` type, `compress1`, `decompress1` |
| simplexmq: `Simplex.Messaging.Encoding` | — | `Encoding` instances, SMP binary format |
