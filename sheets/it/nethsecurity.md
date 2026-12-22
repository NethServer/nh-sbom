# Scheda di Sicurezza: NethSecurity

> BOZZA, non ancora approvata. Le parti tra [parentesi quadre] sono da completare.

**Versione:** 0.1 · **Data:** [gg/mm/aaaa] · **Prossima revisione:** entro 12 mesi
**Produttore:** Nethesis S.r.l. · **Contatto sicurezza:** sviluppo@nethesis.it

## 1. Prodotto e ambito

NethSecurity è un firewall basato su OpenWrt, con VPN, filtri di rete e interfaccia web. Il controller, facoltativo, è un'applicazione per NethServer 8 che gestisce più firewall da un unico punto.

- **Inclusi:** immagine del firewall 8.9.0 (15 dicembre 2026, basata su OpenWrt 25.12.6), interfaccia web, API e pacchetti dei canali ufficiali Nethesis; controller distribuito dal Software Center di NethServer 8.
- **Esclusi:** personalizzazioni, software di terze parti installato dal Partner o dal cliente, repository aggiunti a mano, infrastruttura del cliente. NethServer 8 ha una scheda propria.

## 2. Misure di sicurezza

| Area | Misura |
|---|---|
| Accesso | Amministratori con account personale. Alcune operazioni sono riservate a `root`, per esempio gestire gli amministratori, cambiare le impostazioni SSH e scaricare i backup. 2FA disponibile per l'interfaccia web del firewall e del controller: va attivata da ogni utente e non copre l'accesso SSH. La password iniziale di `root` è pubblica: la configurazione guidata, che si può saltare, chiede di cambiarla. Finché resta quella iniziale, l'interfaccia mostra un avviso a `root`. |
| Tracciabilità | Accessi e operazioni svolte dall'interfaccia web sono registrati nei log con il nome dell'utente. Anche il controller registra accessi e operazioni. |
| Rete | Nelle nuove installazioni l'interfaccia web e SSH non sono raggiungibili da Internet (WAN); il firewall risponde al ping. Le installazioni precedenti alla 8.9.0 mantengono la regola già presente per la porta 9090. Threat Shield IP, che comprende la protezione dai tentativi ripetuti di accesso, e IPS sono disattivati all'inizio. Le blocklist Nethesis e Yoroi richiedono un servizio aggiuntivo. |
| Comunicazioni | Interfaccia web in HTTPS. VPN disponibili: OpenVPN, IPsec e WireGuard. Il firewall si registra al controller in HTTPS, poi comunica con una VPN OpenVPN dedicata, con un certificato per ogni firewall. |
| Backup | Backup manuale della configurazione, cifrato o no. Con una subscription e una passphrase impostata, ogni notte il backup viene inviato cifrato al cloud Nethesis, se la configurazione è cambiata. Senza passphrase l'invio non avviene. Conservazione e luogo dei backup nel cloud: [da completare]. |
| Log | Con uno spazio dati configurato i log restano sul firewall per 1 anno. Senza, restano in memoria per 7 giorni al massimo, fino a 50 MB, e si perdono al riavvio. Sulle installazioni fisiche lo spazio dati è creato in automatico; sulle macchine virtuali va aggiunto. I log si possono inviare a un server syslog, al controller (180 giorni, modificabili) o a Cloud Log Manager, servizio a pagamento. |
| Assistenza remota | Solo con subscription Enterprise. La sessione è avviata dall'amministratore del firewall, passa da una VPN verso Nethesis e dà accesso amministrativo completo. Scade dopo 24 ore, si può prolungare una volta di 7 giorni e chiudere in ogni momento. |
| Dati inviati a Nethesis | Ogni giorno il firewall invia dati tecnici (versione, hardware, funzioni in uso) con un identificativo casuale. Se è registrato, invia anche inventario e stato del sistema e, con Threat Shield IP attivo, gli indirizzi IP pubblici bloccati per tentativi ripetuti di accesso. L'invio dei dati tecnici giornalieri e degli indirizzi bloccati si disattiva da riga di comando. |

## 3. Aggiornamenti e supporto

- **Pacchetti:** correggono errori e vulnerabilità senza riavviare il firewall. L'installazione automatica si attiva quando il firewall viene registrato con una subscription. Senza subscription è disponibile, ma va attivata.
- **Immagini:** aggiornano tutto il sistema, compreso il kernel, e richiedono un riavvio. Si installano a mano o in automatico nei giorni e nell'ora scelti. L'installazione automatica è disattivata all'inizio e non è disponibile con l'alta affidabilità.
- **Controlli:** i pacchetti sono firmati. L'immagine scaricata dal firewall passa da HTTPS e ne viene controllata l'impronta SHA-256.
- **Controller:** si aggiorna come le altre applicazioni di NethServer 8. Permette anche di aggiornare i firewall collegati.
- **Versioni supportate:** la versione corrente riceve tutti gli aggiornamenti. La penultima può ricevere solo quelli di sicurezza, fino all'uscita dell'immagine successiva. Per alcune correzioni può servire passare alla versione corrente. Le versioni più vecchie non ricevono aggiornamenti.
- **Subscription:** gli aggiornamenti di sicurezza sono disponibili anche senza. L'assistenza tecnica Nethesis richiede una subscription valida.
- **Elenco dei componenti (SBOM):** allegato, in formato CycloneDX, alle release su GitHub del firewall 8.9.0 e del controller 2.5.1.
- **Aggiornamenti di sicurezza fino al:** [data]. NethSecurity segue la politica di fine vita di OpenWrt.

## 4. Gestione delle vulnerabilità

- **Segnalazioni:** via email a sviluppo@nethesis.it, tramite GitHub Security Advisory o, per i Partner, con il sistema di ticket. Le segnalazioni sono gestite in orario d'ufficio.
- **Controllo dei componenti:** i componenti esposti o che trattano dati esterni sono monitorati tramite gli avvisi dei progetti di origine e l'elenco CISA KEV.
- **Nuove immagini del firewall:** il firewall non usa container. Le correzioni arrivano come pacchetti o, quando non basta, con una nuova immagine firmware. Le immagini escono di norma ogni 4-6 mesi e possono essere anticipate per vulnerabilità critiche o già sfruttate.
- **Ricostruzione delle immagini del controller:** quando arriva un aggiornamento di sicurezza per un componente esposto, a ogni normale rilascio e dopo una verifica annuale, se ci sono aggiornamenti, fino a fine vita.
- **Valutazione:** in base alla gravità (CVSS) e alla reale sfruttabilità nel prodotto.
- **Tempi:** [obiettivi per gravità, da definire nella politica di gestione delle vulnerabilità]. I tempi sono obiettivi, non livelli di servizio garantiti.
- **Avvisi ai Partner:** pubblicati sul forum partner.nethesis.it.
- **Divulgazione:** dopo il rilascio della correzione, un primo avviso invita ad aggiornare. I dettagli sono pubblicati dopo almeno 15 giorni.

## 5. Ciclo di sviluppo

- Codice sorgente pubblico su GitHub.
- Modifiche con revisione e test prima del rilascio.
- Ambienti di sviluppo, test e produzione separati.
- Nessun dato personale reale fuori dalla produzione.
- Protezione dei dati considerata fin dalla progettazione.

## 6. Continuità

- **Chi la cura:** il Partner o il cliente che gestisce il firewall.
- **Ripristino:** si installa l'immagine e si carica un backup della configurazione. Il backup non contiene i log.
- **Alta affidabilità:** facoltativa, con due firewall. Se il principale si ferma, il secondo prende il suo posto. La configurazione è sincronizzata ogni 10 minuti.
- **Controller:** il firewall funziona anche senza. I suoi dati rientrano nel backup di NethServer 8, che va configurato.
- **Servizi Nethesis usati:** server degli aggiornamenti, portale delle subscription, backup nel cloud, assistenza remota e, se acquistati, blocklist e Cloud Log Manager.

## 7. Cosa spetta a Partner e cliente

- Cambiare la password di `root` prima di collegare il firewall a Internet.
- Creare un account personale per ogni amministratore, attivare la 2FA e usare `root` solo quando serve.
- Non aprire l'interfaccia web e SSH a Internet, o limitarli a indirizzi noti. Se si apre la porta 443, per esempio per il reverse proxy, disattivare su quella porta l'interfaccia web.
- Sui firewall installati prima della 8.9.0, controllare se la porta 9090 è aperta da Internet.
- Installare pacchetti e nuove immagini, e restare su una versione supportata.
- Impostare la passphrase dei backup e conservarla: se si perde, i backup cifrati non si possono ripristinare. Provare il ripristino.
- Sulle macchine virtuali aggiungere un disco per i log, o inviarli a un sistema esterno.
- Attivare Threat Shield IP e IPS dove servono.
- Nel controller, cambiare le password iniziali, compresa quella di Grafana, attivare la 2FA e limitare gli indirizzi che possono accedere.
- Avviare l'assistenza remota solo quando serve e chiuderla alla fine.
- Segnalare a Nethesis gli incidenti entro 24 ore.

## 8. Validità

Questa scheda descrive il prodotto alla data indicata. Non sostituisce il contratto e non limita gli obblighi di legge.
