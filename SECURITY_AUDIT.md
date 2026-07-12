# Audit di sicurezza — FlashForge Dashboard (add-on Home Assistant)

Data: 2026-07-12 · Ambito: intero repository, inclusa la cronologia git.

Obiettivo dichiarato: evitare che estranei possano prendere il controllo della stampante 3D.

## Riepilogo

Il progetto è complessivamente ben scritto e **non contiene segreti** (né nei file attuali né
nella cronologia git: seriale, check code e password arrivano solo dalla configurazione
dell'add-on a runtime). Il rischio principale non è la fuga di dati, ma la **superficie di
controllo della stampante**: la porta diretta 8099 è esposta sulla LAN **senza autenticazione
di default**, e chi la raggiunge può caricare G-code arbitrario e avviare/fermare stampe.

| # | Gravità | Problema |
|---|---------|----------|
| 1 | 🔴 Alta | Porta diretta 8099 esposta di default senza autenticazione |
| 2 | 🟠 Media | Server ingress (8100) senza auth, raggiungibile da altri container |
| 3 | 🟠 Media | Basic Auth su HTTP in chiaro, senza rate-limit né confronto constant-time |
| 4 | 🟠 Media | multer 1.x con advisory DoS note; upload senza limite di dimensione |
| 5 | 🟡 Bassa | Header/multipart injection tramite il nome file caricato |
| 6 | 🟡 Bassa | Possibile XSS tramite messaggi d'errore inseriti con `innerHTML` |
| 7 | ℹ️ Info | Comandi stampante esposti via MQTT: proteggere il broker |
| 8 | ✅ OK | Nessun segreto nel repository o nella cronologia git |

---

## 1. 🔴 Porta 8099 esposta senza autenticazione di default

**Dove:** `flashforge-dashboard/config.yaml` (`ports: 8099/tcp: 8099`, `auth_username`/`auth_password` vuoti di default) e `server.js:764-770`.

L'add-on pubblica sempre la porta 8099 sull'host Home Assistant. Le credenziali Basic Auth
sono opzionali e vuote di default (`AUTH_ENABLED = false`), quindi **chiunque sulla rete
locale** (ospiti sul Wi-Fi, dispositivi IoT compromessi, ecc.) ha pieno controllo:
`/api/upload` accetta G-code arbitrario con `printNow=1`, `/api/control` mette in
pausa/annulla, `/api/print` avvia stampe. Un G-code malevolo può danneggiare fisicamente la
stampante (temperature, movimenti fuori corsa). Se poi la porta venisse esposta a Internet
(port forwarding/UPnP), il controllo sarebbe pubblico.

**Rimedi consigliati (in ordine di preferenza):**
1. In `config.yaml` disabilitare la porta di default: `ports: 8099/tcp: null` — l'utente la
   abilita esplicitamente dal pannello Rete dell'add-on solo se gli serve.
2. In `server.js`, avviare il `directServer` **solo se** `AUTH_ENABLED` è true (o rifiutare
   tutte le richieste con 403 e un messaggio che spiega come impostare le credenziali).
3. In ogni caso, loggare un avviso ben visibile quando la porta è attiva senza auth.

## 2. 🟠 Server ingress (porta 8100) senza autenticazione

**Dove:** `server.js:760, 888`.

Il server ingress non ha (correttamente) Basic Auth perché Home Assistant autentica a monte,
ma ascolta su tutte le interfacce del container: **altri add-on/container sulla rete Docker
interna** possono raggiungerlo direttamente saltando il login di HA. La linea guida ufficiale
per gli add-on con ingress è accettare connessioni solo dal proxy ingress del Supervisor
(`172.30.32.2`).

**Rimedio:** middleware sul server ingress che rifiuta le richieste il cui
`req.socket.remoteAddress` non è `172.30.32.2` (gestendo il prefisso IPv6-mapped
`::ffff:172.30.32.2`). Stesso controllo nell'handler `upgrade` WebSocket.

## 3. 🟠 Basic Auth: HTTP in chiaro, niente rate-limit, confronto non constant-time

**Dove:** `server.js:413-435` e `handleWsUpgrade` (`server.js:777-803`).

- Le credenziali viaggiano in chiaro su HTTP: intercettabili da chiunque sniffi la LAN.
- Nessuna protezione brute-force: un attaccante può provare password all'infinito.
- Il confronto `user !== AUTH_USERNAME || pass !== AUTH_PASSWORD` non è a tempo costante
  (timing attack teorico, rischio pratico basso in LAN).

**Rimedi:**
- Usare `crypto.timingSafeEqual` su hash SHA-256 delle stringhe (evita anche il problema
  delle lunghezze diverse).
- Aggiungere un rate-limit semplice sui tentativi falliti (es. max 10/minuto per IP).
- Documentare nel README che l'accesso remoto va fatto tramite HA (ingress/Nabu Casa) o un
  reverse proxy TLS, mai esponendo la 8099 a Internet.

## 4. 🟠 multer 1.x vulnerabile (DoS) e upload senza limiti

**Dove:** `package.json` (`multer ^1.4.5-lts.1`, risolto a `1.4.5-lts.2` nel lock) e `server.js:65`.

La serie multer 1.x è deprecata e affetta da advisory DoS note (CVE-2025-47935,
CVE-2025-47944, CVE-2025-7338), risolte nella 2.x. Inoltre `multer.memoryStorage()` è usato
**senza `limits`**: un upload enorme viene bufferizzato interamente in RAM e può far crashare
l'add-on (OOM).

**Rimedi:**
- Aggiornare a `multer ^2.0.2` (API compatibile per questo uso).
- Impostare `limits: { fileSize: 200 * 1024 * 1024, files: 1 }` (o una soglia adeguata ai
  G-code tipici).

## 5. 🟡 Injection nel multipart inoltrato alla stampante

**Dove:** `server.js:544` — `filename="${req.file.originalname}"`.

Il nome file originale viene interpolato senza sanitizzazione nell'header
`Content-Disposition` del body multipart ricostruito a mano: un nome contenente `"` o CRLF
può alterare la richiesta inviata alla stampante. Richiede un client già autenticato, quindi
impatto basso, ma la correzione è banale.

**Rimedio:** `req.file.originalname.replace(/[\r\n"]/g, '_')` prima dell'interpolazione (e
idealmente anche negli header `printNow`/`levelingBeforePrint`, forzandoli a `'0'|'1'`).

## 6. 🟡 XSS tramite messaggi d'errore nel frontend

**Dove:** `frontend/public/app.js:293` — `fileList.innerHTML = \`...Errore: ${e.message}\``.

I nomi file sono gestiti correttamente con `textContent`, ma i messaggi d'errore vengono
inseriti con `innerHTML`. `e.message` può contenere testo proveniente dalla risposta della
stampante (`Printer returned 500: <body>` in `server.js:88`), quindi una stampante
compromessa o uno spoofing sulla LAN potrebbe iniettare HTML nella dashboard.

**Rimedio:** costruire il messaggio con `textContent` (come già fatto altrove).

## 7. ℹ️ Superficie MQTT

**Dove:** `server.js:307-337`.

Chi ha accesso al broker MQTT può fermare/mettere in pausa la stampa pubblicando sui topic
`flashforge/<device>/command/#`. Il filtraggio dei payload (`KNOWN_MQTT_COMMAND_PAYLOADS`) è
un buon accorgimento. Assicurarsi che il broker Mosquitto richieda autenticazione (default
nell'add-on ufficiale HA) e valutare ACL per limitare chi può pubblicare sui topic `command`.
La connessione è `mqtt://` senza TLS: accettabile all'interno della rete Docker di HA.

## 8. ✅ Verifiche superate

- **Nessun segreto committato**: scansione dell'intera cronologia (95 commit) per IP reali,
  password, seriali, check code — trovati solo placeholder (`your_serial_number_here`,
  `192.168.1.100` di esempio nel vecchio `webapp/.env.example`).
- **Dipendenze principali aggiornate**: express 4.22.2, mqtt 5.15.1, node-fetch 2.7.0 nel
  lock file (unica eccezione: multer, vedi punto 4).
- **Frontend**: nomi file renderizzati con `textContent`/`encodeURIComponent` — niente XSS
  dai dati della stampante nel percorso principale.
- **Nessun uso di `eval`, `child_process` o deserializzazione pericolosa** nel server.
- Il `check_code` non viene mai loggato né esposto da `/api/config`.

## Nota sul modello di minaccia

L'API HTTP della stampante FlashForge (porta 8898) usa solo `serialNumber` + `checkCode` in
chiaro, e la porta TCP 8899 del firmware è tipicamente **senza alcuna autenticazione**: anche
con l'add-on perfettamente blindato, chiunque sulla LAN può parlare direttamente con la
stampante. La difesa più efficace resta **segmentare la rete** (VLAN/rete IoT dedicata per la
stampante, raggiungibile solo da Home Assistant) e non esporre mai stampante o add-on a
Internet se non tramite l'accesso remoto autenticato di Home Assistant.
