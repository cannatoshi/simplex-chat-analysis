# Auftrag 45h — ACK-Handshake Agent-Level Logik

**Repo:** simplexmq @ `9346b85` (referenziert von simplex-chat `cabal.project`)
**Hauptdatei:** `src/Simplex/Messaging/Agent.hs` (simplexmq)

---

## Terminologie

| Begriff | Bedeutung |
|---------|-----------|
| **Alice** | Initiating Party — erstellt Invitation, besitzt Q_A (ihre Receive-Queue) |
| **Bob** | Joining Party — tritt bei, erstellt Q_B (seine Reply-Receive-Queue) |
| **Q_A** | Alices Receive-Queue (erstellt bei `NEW`/`newConn`) |
| **Q_B** | Bobs Reply-Receive-Queue (erstellt bei `JOIN`/`joinConn` → `createReplyQueue`) |
| **ACKd** | Agent hat SMP-ACK sofort intern gesendet |
| **ACKPending** | Kein ACK — wartet auf explizites `ackMessage` der Chat-Schicht |

---

## 1. ACK nach ConnInfo (AM_CONN_INFO)

### Antwort: Ja — der Agent ACKt die Confirmation-MSG sofort, OHNE auf die Chat-Schicht zu warten.

### Code-Pfad

Wenn eine SMP `MSG` auf einer Queue eintrifft, wird `processSMP` aufgerufen.
Für die erste Nachricht (kein `e2eDhSecret` gesetzt, aber `e2ePubKey` vorhanden):

```haskell
-- Agent.hs:2711-2715
(Nothing, Just e2ePubKey) -> do
  let e2eDh = C.dh' e2ePubKey e2ePrivKey
  decryptClientMessage e2eDh clientMsg >>= \case
    (SMP.PHConfirmation senderKey, AgentConfirmation {e2eEncryption_, encConnInfo, agentVersion}) ->
      smpConfirmation srvMsgId conn (Just senderKey) ... >> ack
```

**Entscheidend ist `>> ack` am Ende von Zeile 2715.** Die `ack`-Funktion:

```haskell
-- Agent.hs:2848-2849
ack :: AM ACKd
ack = enqueueCmd (ICAck rId srvMsgId) $> ACKd
```

Dies erzeugt einen internen `ICAck`-Command, der asynchron vom Command-Worker abgearbeitet wird:

```haskell
-- Agent.hs:1526
ICAck rId srvMsgId -> withServer $ \srv -> tryWithLock "ICAck" $ ack srv rId srvMsgId
```

Welcher `ackQueueMessage` aufruft → `sendAck` an den SMP-Server.

### Unterschied zu A_MSG (User-Nachrichten)

Regulaere User-Nachrichten (`A_MSG`) werden explizit **NICHT** sofort geACKt:

```haskell
-- Agent.hs:2749-2753
-- note that there is no ACK sent for A_MSG, it is sent with agent's user ACK command
A_MSG body -> do
    logServer "<--" c srv rId $ "MSG <MSG>:" <> logSecret' srvMsgId
    notify $ MSG msgMeta msgFlags body
    pure ACKPending  -- <== KEIN ACK!
```

Hier wartet der Agent auf `ackMessage`/`ackMessageAsync` von der Chat-Schicht (Subscriber.hs).

### Fazit Frage 1
**Confirmation-Messages (AM_CONN_INFO / AM_CONN_INFO_REPLY) werden sofort intern geACKt.** Die Chat-Schicht bekommt nur das Event (`CONF` bzw. `INFO`) und muss kein ACK senden.

---

## 2. Komplette Q_B Sequenz (Was Bob auf der Reply-Queue empfängt)

### Rollen-Klarstellung

- Q_B ist Bobs Receive-Queue.
- Alice sendet an Q_B.
- Bob empfängt auf Q_B.

### Nachricht 1: `AgentConfirmation` mit `AgentConnInfo` (SMP Confirmation)

**Gesendet von Alice** nach `allowConnection` → `ICAllowSecure` → `connectReplyQueues`:

```haskell
-- Agent.hs:3227-3236
connectReplyQueues c cData ownConnInfo sq_ (qInfo :| _) = do
  ...
  sq' <- maybe upgradeConn pure sq_
  void $ agentSecureSndQueue c NRMBackground cData sq'  -- SKEY an Q_B
  enqueueConfirmation c cData sq' ownConnInfo Nothing    -- Confirmation senden
```

**Empfangen von Bob** in `processSMP` → `smpConfirmation` (DuplexConnection-Fall):

```haskell
-- Agent.hs:2956-2967
(DuplexConnection _ (rq' :| _) _, Nothing) -> do
  g <- asks random
  (agentMsgBody, pqEncryption) <- agentRatchetDecrypt ...
  parseMessage agentMsgBody >>= \case
    AgentConnInfo connInfo -> do
      notify $ INFO pqSupport connInfo           -- Event an App
      setRcvQueueConfirmedE2E db rq dhSecret ...
      case senderKey of
        Just k -> enqueueCmd $ ICDuplexSecure rId k  -- Queue sichern + HELLO senden
        Nothing -> notify (CON pqEncryption) >> setRcvQueueStatus db rq' Active
```

| Eigenschaft | Wert |
|-------------|------|
| Envelope | `AgentConfirmation` (per-Queue E2E, `PHConfirmation`-Header) |
| ACK-Timing | **Sofort** (`>> ack` → `ICAck` → `ackQueueMessage`) |
| App-Event | `INFO connInfo` |
| Side-Effect | Enqueued `ICDuplexSecure` |

### Nachricht 2: `HELLO` (Double-Ratchet verschluesselt)

**Gesendet von Alice** nachdem sie Bobs HELLO auf Q_A empfangen hat.
Alices `helloMsg`-Handler (Zeile 2975) erkennt `sndStatus /= Active` und ruft `enqueueDuplexHello` auf:

```haskell
-- Agent.hs:2989-2995
| otherwise -> enqueueDuplexHello sq
  where
    enqueueDuplexHello sq = do
      let cData' = toConnData conn'
      void $ enqueueMessage c cData' sq SMP.MsgFlags {notification = True} HELLO
```

**Empfangen von Bob** in `processSMP` → `agentClientMsg` → Dispatch auf `HELLO`:

```haskell
-- Agent.hs:2748
HELLO -> helloMsg srvMsgId msgMeta conn'' >> ackDel msgId
```

Bobs `helloMsg`-Handler erkennt `sndStatus == Active` (Bob hat bereits HELLO gesendet):

```haskell
-- Agent.hs:2982-2988
DuplexConnection _ _ (sq@SndQueue {status = sndStatus} :| _)
    | sndStatus == Active -> do
        atomically $ incSMPServerStat c userId srv connCompleted
        notify $ CON pqEncryption    -- Verbindung steht!
```

| Eigenschaft | Wert |
|-------------|------|
| Envelope | `AgentMsgEnvelope` (Double-Ratchet verschluesselt, `PHEmpty`) |
| ACK-Timing | **Sofort + Delete** (`ackDel msgId` → `ICAckDel` → ACK + DB-Loesch) |
| App-Event | `CON pqEncryption` (Verbindung hergestellt) |

### Nachricht 3+: `A_MSG` (User-Nachrichten)

Ab hier normale Nachrichten. ACK wird **NICHT** sofort gesendet — wartet auf `ackMessage` der Chat-Schicht.

```haskell
-- Agent.hs:2750-2753
A_MSG body -> do
    notify $ MSG msgMeta msgFlags body
    pure ACKPending
```

### Zusammenfassungstabelle Q_B

| # | Nachrichtentyp | Envelope | ACK-Modus | App-Event |
|---|---------------|----------|-----------|-----------|
| 1 | `AgentConfirmation`/`AgentConnInfo` | Per-Queue E2E, PHConfirmation | **Sofort** (`ICAck`) | `INFO` |
| 2 | `HELLO` | Double-Ratchet, PHEmpty | **Sofort+Del** (`ICAckDel`) | `CON` |
| 3+ | `A_MSG` | Double-Ratchet, PHEmpty | **Deferred** (`ACKPending`) | `MSG` |

---

## 3. HELLO Timing

### Antwort: HELLO wird NACH dem Queue-Securing gesendet, NICHT sofort nach ConnInfo-Empfang.

### Ausloeser-Kette

Wenn Bob die Confirmation (Nachricht 1) auf Q_B empfängt, wird `ICDuplexSecure` enqueued. Dieser Command:

```haskell
-- Agent.hs:1549-1551
ICDuplexSecure _rId senderKey -> withServer' . tryWithLock "ICDuplexSecure" .
  withDuplexConn $ \(DuplexConnection cData (rq :| _) (sq :| _)) -> do
    secure rq senderKey                                                    -- ERST Queue sichern
    void $ enqueueMessage c cData sq SMP.MsgFlags {notification = True} HELLO  -- DANN HELLO senden
```

Die `secure`-Funktion:

```haskell
-- Agent.hs:1602-1606
secure rq@RcvQueue {server} senderKey = do
    secureQueue c NRMBackground rq senderKey    -- SMP KEY-Command an Server
    atomically $ incSMPServerStat c userId server connSecured
    withStore' c $ \db -> setRcvQueueStatus db rq Secured
```

### Zeitliche Abfolge

```
Bob empfaengt Confirmation auf Q_B
  → smpConfirmation verarbeitet
  → notify INFO
  → ack (sofort, ICAck)
  → enqueueCmd ICDuplexSecure
        ↓ (asynchron, Command-Worker)
  → secure rq senderKey   (SMP KEY an Server → Q_B wird Secured)
  → enqueueMessage HELLO  (HELLO wird an Q_A gesendet, NICHT an Q_B)
```

**Bob sendet HELLO an Q_A (Alices Queue), nicht an Q_B.**
**Alice sendet Reply-HELLO an Q_B erst nachdem sie Bobs HELLO auf Q_A empfangen hat.**

### Kommentar im Quellcode bestaetigt dies

```haskell
-- Agent/Protocol.hs:984-987
-- - in v2 duplexHandshake it is sent only once, when it is known
--   that the queue was secured.
```

---

## 4. ACK-Kette: Vollständiger MSG/ACK-Zyklus

### Gesamtablauf beider Queues (v2 duplexHandshake)

```
ALICE (Initiating)                         BOB (Joining)
═══════════════                            ═══════════════

1. NEW → erstellt Q_A
   (RcvConnection)

                                           2. JOIN → erstellt SndQueue an Q_A
                                              + erstellt Q_B (Reply-Queue)
                                              → sendet AgentConfirmation
                                                (AgentConnInfoReply + Q_B-Adresse)
                                                an Q_A
                                              (DuplexConnection)

3. Q_A empfaengt Confirmation ──────────── [MSG auf Q_A]
   → smpConfirmation (RcvConnection)
   → notify CONF
   → ack (ICAck) ──────────────────────── [ACK #1 auf Q_A]

4. User ruft allowConnection
   → ICAllowSecure
   → secure Q_A (SMP KEY)
   → connectReplyQueues:
     → agentSecureSndQueue (SKEY an Q_B)
     → enqueueConfirmation
       (AgentConnInfo an Q_B)

                                           5. Q_B empfaengt Confirmation ── [MSG auf Q_B]
                                              → smpConfirmation (DuplexConnection)
                                              → notify INFO
                                              → ack (ICAck) ──────────── [ACK #1 auf Q_B]
                                              → enqueueCmd ICDuplexSecure

                                           6. ICDuplexSecure:
                                              → secure Q_B (SMP KEY)
                                              → enqueueMessage HELLO an Q_A

7. Q_A empfaengt HELLO ────────────────── [MSG auf Q_A]
   → helloMsg
   → sndStatus /= Active
   → enqueueDuplexHello (HELLO an Q_B)
   → ackDel (ICAckDel) ───────────────── [ACK #2 auf Q_A]

                                           8. Q_B empfaengt Reply-HELLO ── [MSG auf Q_B]
                                              → helloMsg
                                              → sndStatus == Active ✓
                                              → notify CON ★ (Bob connected!)
                                              → ackDel (ICAckDel) ──── [ACK #2 auf Q_B]

9. HELLO-Delivery erfolgreich
   → AM_HELLO_ Handler
   → setSndQueueStatus Active
   → RcvQueue status == Active ✓
   → notify CON ★ (Alice connected!)
```

### MSG/ACK-Zyklen pro Queue

| Queue | MSG #1 | ACK #1 | MSG #2 | ACK #2 | Gesamt |
|-------|--------|--------|--------|--------|--------|
| **Q_A** | Confirmation (AgentConnInfoReply) | ICAck (sofort) | HELLO (von Bob) | ICAckDel (sofort) | **2 Zyklen** |
| **Q_B** | Confirmation (AgentConnInfo) | ICAck (sofort) | Reply-HELLO (von Alice) | ICAckDel (sofort) | **2 Zyklen** |

### Die drei ACK-Modi im Agent

```haskell
-- 1. Internes ACK (Handshake-Nachrichten)
ack :: AM ACKd
ack = enqueueCmd (ICAck rId srvMsgId) $> ACKd          -- Agent.hs:2848-2849

-- 2. Internes ACK + Message-Loesch (HELLO, QADD, QKEY, etc.)
ackDel :: InternalId -> AM ACKd
ackDel aId = enqueueCmd (ICAckDel rId srvMsgId aId) $> ACKd  -- Agent.hs:2850-2851

-- 3. Deferred ACK (User-Nachrichten A_MSG)
-- Kein ACK gesendet, wartet auf ackMessage der App
pure ACKPending                                          -- Agent.hs:2753
```

### Welche Nachrichten welchen ACK-Modus nutzen

| Nachricht | ACK-Modus | Zeile |
|-----------|-----------|-------|
| `AgentConfirmation` (CONN_INFO/CONN_INFO_REPLY) | `ack` (sofort) | 2715, 2717 |
| `HELLO` | `ackDel` (sofort + loesch) | 2748 |
| `A_MSG` | `ACKPending` (deferred) | 2753 |
| `A_RCVD` | `ACKPending` oder `ack` | 2754 |
| `QADD` | `ackDel` | 2756 |
| `QKEY` | `ackDel` | 2757 |
| `QUSE` | `ackDel` | 2758 |
| `QTEST` | `ackDel` | 2761 |
| `EREADY` | `ackDel` | 2762 |
| `A_QCONT` | `ackDel` | 2755 |

---

## Zusammenfassung

1. **ACK nach ConnInfo:** Ja, der Agent ACKt `AM_CONN_INFO` sofort nach Empfang und Verarbeitung (`>> ack`, Zeile 2715). Die Chat-Schicht muss kein ACK senden.

2. **Q_B Sequenz:** Exakt 2 Nachrichten im Handshake — (1) AgentConfirmation/AgentConnInfo → sofort geACKt, (2) Reply-HELLO → sofort geACKt+geloescht. Erst ab Nachricht 3 (A_MSG) greift das deferred-ACK-Modell.

3. **HELLO Timing:** HELLO wird NICHT sofort nach ConnInfo gesendet, sondern erst nach `ICDuplexSecure`, das zuerst `secureQueue` (SMP KEY-Command) ausfuehrt. Zudem: Bob sendet sein HELLO an Q_A, Alice sendet Reply-HELLO an Q_B erst nachdem sie Bobs HELLO empfangen hat.

4. **ACK-Kette:** Jede Queue durchlaeuft exakt 2 MSG/ACK-Zyklen im Handshake. Alle Handshake-ACKs sind intern/sofort (kein Warten auf die App). Die Kette ist: `Confirmation → ACK → HELLO → ACK+DEL → CON`.
