# Auftrag 21b: NOT_AVAILABLE und HELLO — Connection-State-Analyse

## 1. Wird NOT_AVAILABLE irgendwo in simplex-chat speziell behandelt oder weitergeleitet?

### Ergebnis: NEIN — keine spezielle Behandlung

NOT_AVAILABLE ist als Variante des `ConnectionErrorType` definiert (Teil der CONN-Fehlerfamilie aus dem Agent-Protokoll), wird aber im Chat-Layer **nirgends speziell pattern-gematcht**.

**Definition (Agent-Protokoll-Ebene):**
- `bots/api/TYPES.md:1567` — als Union-Typ-Variante dokumentiert
- `apps/ios/SimpleXChat/APITypes.swift:855` — Swift-Enum-Case
- `apps/multiplatform/.../SimpleXAPI.kt:7421` — Kotlin-Serializable-Klasse
- `packages/simplex-chat-client/types/typescript/src/types.ts:1815` — TypeScript-Interface

**Haskell Chat-Layer — View.hs:2536-2555:**
```haskell
ChatErrorAgent err entity_ -> case err of
  CMD PROHIBITED cxt -> [...]
  SMP _ SMP.AUTH -> [...]                -- speziell behandelt
  SMP _ (SMP.BLOCKED ...) -> [...]       -- speziell behandelt
  BROKER _ (NETWORK _) | not isCmd -> [] -- unterdrückt
  BROKER _ TIMEOUT | not isCmd -> []     -- unterdrückt
  AGENT A_DUPLICATE -> [...]             -- speziell behandelt
  CONN NOT_FOUND _ -> [...]              -- speziell behandelt
  -- ↓↓↓ NOT_AVAILABLE landet hier: ↓↓↓
  e -> [withConnEntity <> "smp agent error: " <> sShow e | logLevel <= CLLWarning || isCmd]
```

**NOT_AVAILABLE fällt durch zum Catch-All-Case** (Zeile 2555) und wird als generischer
`"smp agent error: ..."` angezeigt — nur bei LogLevel ≤ Warning oder in Command-Modus.

**Subscriber.hs — processConnMERR (Zeile 1495-1508):**
```haskell
processConnMERR connEntity conn err = case err of
  SMP _ SMP.AUTH -> ...    -- Auth-Counter inkrementieren, ggf. Contact deaktivieren
  SMP _ SMP.QUOTA -> ...   -- Quota-Counter setzen, Connection inaktiv
  _ -> pure ()             -- ← NOT_AVAILABLE: NICHTS passiert
```

**Zusammenfassung NOT_AVAILABLE:**

| Aspekt | Verhalten |
|--------|-----------|
| Spezielle Behandlung | Keine |
| State-Transition | Keine |
| Counter-Änderung | Keine |
| Weiterleitung | Nur als generischer `ChatErrorAgent` an View |
| UI-Anzeige | Generisch: `"smp agent error: CONN NOT_AVAILABLE"` |
| Vergleich: SMP AUTH | → authErrCounter++, ggf. Contact disabled |
| Vergleich: SMP QUOTA | → quotaErrCounter++, Connection inactive |

---

## 2. Connection-State-Checks auf Chat-Ebene die HELLO blockieren könnten

### Hinweis: "HELLO" im Chat-Kontext

Im simplex-chat existiert kein expliziter `HELLO`-Message-Typ auf Chat-Ebene. HELLO ist ein **Agent-Protokoll-Handshake-Schritt**, der intern zwischen SMP-Agent-Instanzen abläuft. Die Chat-Ebene sieht stattdessen die resultierenden Events: `CONF`, `INFO`, `JOINED`, `CON`.

### Connection-Status-Lebenszyklus

Definiert in `src/Simplex/Chat/Types.hs:1716-1733`:

```
ConnNew         → Initiator hat createConnection aufgerufen
ConnPrepared    → Vorbereitet für Retry (Link-Reuse)
ConnJoined      → Joiner hat joinConnection aufgerufen
ConnRequested   → Initiator empfing CONF-Event
ConnAccepted    → Initiator rief allowConnection auf
ConnSndReady    → Nach JOINED/INFO — kann senden
ConnReady       → Nach CON — bidirektional bereit
ConnDeleted     → Terminal-Zustand
```

### Gates die das Senden (und damit die Handshake-Vervollständigung) blockieren

**Gate 1 — `contactSendConn_` (Internal.hs:1683-1692):**
```haskell
contactSendConn_ ct@Contact {activeConn} = case activeConn of
  Nothing -> err $ CEContactNotReady ct           -- kein Conn-Objekt
  Just conn
    | not (connReady conn) -> err $ CEContactNotReady ct  -- Status ≠ ConnReady/ConnSndReady
    | not (contactActive ct) -> err $ CEContactNotActive ct
    | connDisabled conn -> err $ CEContactDisabled ct      -- authErrCounter ≥ 10
    | otherwise -> Right conn
```

**Gate 2 — `memberSendAction` (Internal.hs:1973-1980):**
```haskell
memberSendAction gInfo events members m = case memberConn m of
  Nothing -> pendingOrForwarded
  Just conn@Connection {connStatus}
    | connDisabled conn || connStatus == ConnDeleted || memberStatus == GSMemRejected -> Nothing
    | connInactive conn -> Just MSAPending         -- quotaErrCounter ≥ 5
    | connStatus == ConnSndReady || connStatus == ConnReady -> sendBatchedOrSeparate conn
    | otherwise -> pendingOrForwarded              -- ConnNew/Joined/Requested/Accepted → Pending
```

**Gate 3 — `connReady` Hilfsfunktion (Types.hs:1640-1641):**
```haskell
connReady :: Connection -> Bool
connReady Connection {connStatus} = connStatus == ConnReady || connStatus == ConnSndReady
```

**Gate 4 — `connDisabled` (Types.hs:1646-1647):**
```haskell
connDisabled :: Connection -> Bool
connDisabled Connection {authErrCounter} = authErrCounter >= authErrDisableCount  -- ≥ 10
```

**Gate 5 — `connInactive` (Types.hs:1655-1656):**
```haskell
connInactive :: Connection -> Bool
connInactive Connection {quotaErrCounter} = quotaErrCounter >= quotaErrInactiveCount  -- ≥ 5
```

### Vollständige Liste der Blockierungsbedingungen

| Bedingung | Quelle | Effekt |
|-----------|--------|--------|
| `connStatus ∉ {ConnSndReady, ConnReady}` | Internal.hs:1979, 1687 | Messages pending/queued, nicht gesendet |
| `connStatus == ConnDeleted` | Internal.hs:1977 | Keine Verarbeitung möglich |
| `connDisabled` (authErrCounter ≥ 10) | Internal.hs:1977, 1689 | Connection deaktiviert, kein Senden |
| `connInactive` (quotaErrCounter ≥ 5) | Internal.hs:1978 | Messages als Pending gehalten |
| `memberStatus == GSMemRejected` | Internal.hs:1977, Subscriber.hs:806 | Member abgelehnt, kein Senden |
| `activeConn == Nothing` | Internal.hs:1685 | Kein Connection-Objekt vorhanden |
| `not (contactActive ct)` | Internal.hs:1688 | Contact nicht aktiv |

---

## 3. Wie reagiert die Chat-Ebene auf Agent-Events HELLO und CON?

### Event-Empfangs-Pipeline

```
Agent Event Queue (TBQueue subQ)
    │
    ▼
agentSubscriber (Commands.hs:4125-4140)
    │  forever $ atomically (readTBQueue q) >>= process
    │
    ▼
processAgentMessage (Subscriber.hs:91-107)
    │  1. Entity-Lock erwerben (verhindert parallele Modifikation)
    │  2. User per ConnId nachschlagen
    │  3. critical-Wrapper für DB-Fehler
    │
    ▼
processAgentMessageConn (Subscriber.hs:356)
    │  1. updateConnStatus — DB + In-Memory-Status aktualisieren
    │  2. Route zu processDirectMessage oder processGroupMessage
    │
    ▼
CON-Handler (Direct: Zeile 572 / Group: Zeile 806)
```

### CON-Event — Status-Mapping (Subscriber.hs:388-394)

```haskell
agentMsgConnStatus = \case
  JOINED True _ -> Just ConnSndReady
  CONF {}       -> Just ConnRequested
  INFO {}       -> Just ConnSndReady
  CON _         -> Just ConnReady     -- ← bidirektional bereit
  _             -> Nothing
```

### CON bei Direct-Connections (Subscriber.hs:572-617)

Voraussetzungen: Contact-Objekt muss existieren (Pattern-Match `Just ct`).

Ablauf:
1. **PQ-Encryption aktualisieren** — wenn `pqEnc == PQEncOn`, DB-Update
2. **Netzwerk-Status setzen** — `setContactNetworkStatus ct' NSConnected`
3. **Event emittieren** — `CEvtContactConnected user ct' incognitoProfile`
4. **E2E-Info-ChatItem erzeugen** — zeigt Verschlüsselungsinfo an
5. **Feature-Items erstellen** — Chat-Banner, Feature-Enabled-Items
6. **Probe Contacts** — Matching-Probes senden (falls Connection initiiert war)
7. **Auto-Reply** — falls UserContactLink mit Auto-Reply konfiguriert
8. **Legacy Group-Link** — ggf. Group-Member-Connection erstellen

### CON bei Group-Connections (Subscriber.hs:806-894)

**Guard:**
```haskell
CON _pqEnc -> unless (memberStatus m == GSMemRejected
                   || memberStatus membership == GSMemRejected) $ do
```

Ablauf nach Bestehen des Guards:
1. **Pending Messages senden** — `sendPendingGroupMessages` (sofern `not connDisabled`)
2. **Notifications aktivieren** — `toggleConnectionNtfs`
3. **Kategorie-spezifische Verarbeitung:**

| Member-Kategorie | Aktion |
|-------------------|--------|
| **GCHostMember** | Member-Status → `GSMemConnected`, ggf. auch User-Membership → `GSMemConnected`, `CEvtUserJoinedGroup` emittieren, Feature-Items erstellen |
| **GCInviteeMember** | Status → `GSMemConnected` (oder Pending bleibt), `CEvtJoinedGroupMember` emittieren, dann `introduceToAll` oder `introduceToModerators` |
| **GCPreMember / GCPostMember** | Status → `GSMemConnected`, `notifyMemberConnected`, Probing starten, `XGrpMemCon` an Inviter senden |

### Voraussetzungen für erfolgreiche CON-Verarbeitung

1. **Connection muss in DB existieren** — `getUserByAConnId` muss User finden (Subscriber.hs:105)
2. **Entity-Lock muss erwerbbar sein** — `withEntityLock` (Subscriber.hs:101)
3. **Contact/Member-Objekt muss existieren** — Pattern-Match in `processDirectMessage`/`processGroupMessage`
4. **Für Groups: Member nicht rejected** — `memberStatus ≠ GSMemRejected` (Subscriber.hs:806)

### Was passiert, wenn CON NICHT empfangen wird?

- Connection bleibt in `ConnSndReady` (oder früherem Status)
- `connReady` gibt `True` für `ConnSndReady` zurück → **Senden ist möglich**
- Aber Empfang ist nicht bestätigt → unidirektional
- Keine automatische Retry-Logik auf Chat-Ebene für fehlende CON-Events

---

## Gesamtbild: NOT_AVAILABLE → HELLO → CON Zusammenhang

```
Szenario: Server meldet NOT_AVAILABLE für eine Connection

    Agent empfängt NOT_AVAILABLE
         │
         ▼
    Chat-Layer erhält ERR/MERR mit CONN NOT_AVAILABLE
         │
         ▼
    processConnMERR: case _ -> pure ()   ← KEINE Aktion
         │
         ▼
    View: generischer "smp agent error"  ← nur bei Warning-LogLevel
         │
         ▼
    Kein State-Change, kein Counter-Update, kein Retry

    Konsequenz:
    - Connection-Status bleibt unverändert
    - Wenn Status < ConnSndReady: HELLO kann nicht stattfinden
    - Kein automatisches Reconnect oder Retry
    - NOT_AVAILABLE wird effektiv ignoriert
```

**Kritische Beobachtung:** Im Gegensatz zu `SMP AUTH` (das nach 10 Fehlern die Connection deaktiviert) und `SMP QUOTA` (das nach 5 Warnungen die Connection als inaktiv markiert) hat `CONN NOT_AVAILABLE` **keinerlei adaptive Reaktion**. Der Fehler wird protokolliert und verworfen.
