# Scheda di Sicurezza: NethVoice

> BOZZA, non ancora approvata. Le parti tra [parentesi quadre] sono da completare.

**Versione:** 0.1 · **Data:** [gg/mm/aaaa] · **Prossima revisione:** entro 12 mesi
**Produttore:** Nethesis S.r.l. · **Contatto sicurezza:** sviluppo@nethesis.it

## 1. Prodotto e ambito

NethVoice è un centralino telefonico VoIP che funziona come applicazione di NethServer 8. Comprende un'interfaccia web per gli utenti (NethVoice CTI), un'applicazione per computer (NethLink) e un'app per smartphone.

- **Inclusi:** NethVoice 1.8.8 e NethVoice Proxy 1.8.2, distribuiti dal Software Center di NethServer 8; NethVoice CTI; NethLink 1.7.0 per Windows e macOS; configurazione automatica dei telefoni; trascrizione, riassunti e agenti vocali; app mobile per iOS e Android, basata sulla piattaforma Acrobits.
- **Schede separate:** NethServer 8, che copre account, nodi, firewall, certificati, backup e log; servizi cloud Nethesis, per NethVoice ospitato da Nethesis.
- **Esclusi:** telefoni, gateway e loro firmware, operatori telefonici, servizi di intelligenza artificiale di terzi, NethLink per Linux, personalizzazioni, infrastruttura del cliente.

## 2. Misure di sicurezza

| Area | Misura | Stato |
|---|---|---|
| Accesso | Gli utenti di NethVoice CTI e NethLink entrano con l'account del dominio utenti. I permessi, per esempio registrare o ascoltare chiamate altrui, dipendono dal profilo assegnato. | Attivo |
| Accesso | Autenticazione a due fattori (2FA) per NethVoice CTI. Dopo 5 codici errati la verifica si blocca per 15 minuti. Non copre l'interfaccia di amministrazione di NethVoice. | Da attivare, per ogni utente |
| Tracciabilità | Accessi a NethVoice CTI riusciti e falliti registrati nei log, con il nome dell'utente. | Attivo |
| Rete | Telefoni, app e linee esterne passano da NethVoice Proxy, che separa il centralino da Internet. Le eccezioni sono configurate dall'amministratore. | Attivo |
| Rete | Blocco degli indirizzi IP che provano molte password, su SIP e pagine web, con l'applicazione CrowdSec. Le regole per NethVoice sono attive nelle nuove installazioni di CrowdSec, dalla versione 1.2.0. Se CrowdSec era già installato, vanno attivate a mano. | Da installare su ogni nodo con NethVoice o NethVoice Proxy |
| Comunicazioni | Pagine web e configurazione dei telefoni in HTTPS. Audio e video nel browser cifrati (WebRTC). | Attivo |
| Comunicazioni | App mobile: segnalazione SIP cifrata con TLS. | Attivo |
| Comunicazioni | Telefoni: segnalazione SIP cifrata con TLS e audio cifrato con SRTP. Attive all'inizio per i telefoni associati dalla configurazione guidata, se il telefono le supporta; si possono disattivare per ogni telefono. Il proxy accetta anche connessioni SIP non cifrate. | Dipende dal telefono |
| Comunicazioni | Linee esterne: la cifratura dipende dall'operatore. Per quasi tutti gli operatori preconfigurati l'audio non è cifrato. | Dipende dall'operatore |
| Backup | Database, registrazioni, messaggi vocali, trascrizioni, chat e configurazione dei telefoni rientrano nel backup di NethServer 8, che è cifrato. | Da configurare |
| Log | Raccolti e conservati da NethServer 8. | Attivo |

**Limiti della cifratura:** le chiamate non sono cifrate da un capo all'altro. Il proxy decifra l'audio e lo passa al centralino in chiaro. Se i due sono su server diversi, il tratto è protetto dalla VPN del cluster.

**Porte aperte verso l'esterno:**

- Proxy: 5060 (SIP, TCP e UDP) e 5061 (SIP con TLS, TCP), modificabili; 10000-20000 UDP (audio). Se il proxy è dietro un NAT e sono configurate reti locali, anche 6060 (TCP e UDP) e 6061 (TCP).
- Pagine web e configurazione dei telefoni: 443 TCP.
- Per ogni centralino, con numeri assegnati all'installazione: audio e video (UDP, e una porta TCP per il video), rubrica dei telefoni (LDAPS), scarico delle registrazioni (SFTP, servizio spento all'inizio) e IAX, un protocollo obsoleto.

**Configurazione dei telefoni:** ogni telefono scarica la configurazione, comprese le credenziali SIP, da un indirizzo che contiene un codice segreto. Senza il codice riceve una configurazione priva di credenziali. La password di amministrazione dei telefoni è generata a caso all'installazione. Per i modelli compatibili, un servizio Nethesis comunica al produttore del telefono l'indirizzo MAC e l'indirizzo di configurazione, segreto compreso.

**Dati personali:**

| Dato | All'inizio | Dove e per quanto tempo |
|---|---|---|
| Registro delle chiamate | Attivo | Sul server. Nessuna cancellazione automatica. |
| Registrazioni delle chiamate | Nessuna registrazione automatica. I profili Standard e Avanzato permettono all'utente di registrare le proprie chiamate. | Sul server, anche su un disco dedicato. Nessuna cancellazione automatica: va configurata. |
| Messaggi vocali | Da attivare per ogni utente | Sul server. Nessuna cancellazione automatica: va configurata. Possono essere inviati per email. |
| Trascrizioni e riassunti | Spenti | Sul server. Nessuna cancellazione automatica. |
| Chat | Spenta | Messaggi sul server, per 365 giorni (modificabili). Gli allegati scadono insieme ai messaggi, o prima se l'utente supera lo spazio disponibile. Gli utenti con il permesso Chat possono invitare persone esterne con un link. |
| Agenti vocali (anteprima) | Spenti | Dati delle chiamate per 90 giorni. Testo solo se richiesto, cifrato, da 1 a 24 ore. L'audio non viene registrato. |

**Servizi esterni:**

- **Deepgram:** riceve l'audio delle chiamate e dei messaggi vocali, solo se si attivano le rispettive trascrizioni. Riceve anche i testi da trasformare in voce, se si usa questa funzione.
- **OpenAI:** se è impostata una chiave OpenAI, riceve il testo delle trascrizioni delle chiamate, anche con i riassunti spenti. Con i riassunti attivi produce anche una valutazione del tono. Con gli agenti vocali riceve l'audio e il contenuto della conversazione, comprese le risposte dei colleghi consultati dall'agente.
- **Account e chiavi:** quelli di Deepgram e OpenAI sono del cliente o del Partner. Luogo e durata del trattamento dipendono dal contratto con questi fornitori.
- **App mobile, accesso e rubrica:** l'app richiede una subscription Enterprise. L'accesso e la rubrica passano da un servizio gestito da Nethesis, su un server ad Amsterdam (DigitalOcean). Il servizio riceve le credenziali dell'utente e fornisce all'app quelle SIP. Conserva una copia temporanea di nomi utente, numeri interni e foto di operatori e gruppi. Nei log restano gli errori, con il nome dell'utente, senza una scadenza fissa.
- **App mobile, chiamate:** per ricevere le chiamate con l'app chiusa, le credenziali SIP dell'utente sono conservate sui server di Acrobits, nell'Unione Europea e negli Stati Uniti. Acrobits dichiara di cancellare i dati personali entro 7 giorni da quando l'utente smette di usare il servizio e disinstalla l'app, salvo obblighi di legge, e di non registrare né conservare l'audio delle chiamate.
- **App mobile, chat:** se la chat è attiva, le notifiche passano dai server di Acrobits e contengono il mittente e il testo del messaggio. Allegati della chat e server di Acrobits: [da completare].
- **Chat nel browser:** se l'utente attiva le notifiche, queste passano dal servizio di notifica del produttore del browser, con il contenuto cifrato.

## 3. Aggiornamenti e supporto

- **NethVoice e NethVoice Proxy:** si aggiornano come le altre applicazioni di NethServer 8. Con una subscription attiva gli aggiornamenti sono automatici, di notte, salvo diversa scelta dell'amministratore. Senza subscription si installano a mano dal Software Center.
- **NethLink:** avvisa quando c'è una nuova versione, che l'utente scarica e installa. I programmi di installazione per Windows e macOS sono firmati.
- **App mobile:** si aggiorna dagli store di Apple e Google.
- **Telefoni:** il firmware va caricato dall'amministratore. Fanno eccezione i NethPhone, aggiornati da Nethesis.
- **Elenco dei componenti (SBOM):** allegato, in formato CycloneDX, alle release su GitHub di NethVoice 1.8.8, NethVoice Proxy 1.8.2 e NethLink 1.7.0.
- **Aggiornamenti di sicurezza fino al:** [data].

## 4. Gestione delle vulnerabilità

- **Segnalazioni:** via email a sviluppo@nethesis.it, tramite GitHub Security Advisory o, per i Partner, con il sistema di ticket. Le segnalazioni sono gestite in orario d'ufficio.
- **Controllo dei componenti:** i componenti esposti o che trattano dati esterni sono monitorati tramite gli avvisi dei progetti di origine e l'elenco CISA KEV.
- **Ricostruzione delle immagini:** quando arriva un aggiornamento di sicurezza per un componente esposto, a ogni normale rilascio e dopo una verifica annuale, se ci sono aggiornamenti, fino a fine vita. NethLink e l'app mobile non usano container: le correzioni arrivano con una nuova versione.
- **Valutazione:** in base alla gravità (CVSS) e alla reale sfruttabilità nel prodotto.
- **Tempi:** [obiettivi per gravità, da definire nella politica di gestione delle vulnerabilità]. I tempi sono obiettivi, non livelli di servizio garantiti.
- **Avvisi ai Partner:** pubblicati sul forum partner.nethesis.it.
- **Divulgazione:** dopo il rilascio della correzione, un primo avviso invita ad aggiornare. I dettagli sono pubblicati dopo almeno 15 giorni.

## 5. Ciclo di sviluppo

- Codice sorgente pubblico su GitHub, esclusa l'app mobile.
- Modifiche con revisione e test prima del rilascio.
- Ambienti di sviluppo, test e produzione separati.
- Nessun dato personale reale fuori dalla produzione.
- Protezione dei dati considerata fin dalla progettazione.

## 6. Continuità

- **Chi la cura:** il Partner o il cliente che gestisce il server.
- **Ripristino:** NethVoice e NethVoice Proxy si ripristinano dal backup di NethServer 8. Il backup va configurato e deve comprendere entrambe le applicazioni.
- **Allarmi:** avvisi per servizi fermi, linee non raggiungibili e problemi DNS. Sono spenti all'inizio e vanno attivati sia in NethVoice sia in NethVoice Proxy.
- **Servizi Nethesis usati:** aggiornamenti e subscription, configurazione automatica dei telefoni tramite il produttore, accesso dell'app mobile.
- **Servizi di terzi:** operatori telefonici e, se attivati, Deepgram, OpenAI e Acrobits.

## 7. Cosa spetta a Partner e cliente

- Installare CrowdSec su ogni nodo con NethVoice o NethVoice Proxy e controllare che la protezione per NethVoice sia attiva.
- Usare password robuste per l'amministratore, gli utenti e gli interni SIP configurati a mano. Attivare la 2FA in NethVoice CTI.
- Aprire le porte SIP solo a operatori e telefoni che ne hanno bisogno. Chiudere all'esterno le porte SFTP, IAX e rubrica, se non servono.
- Usare certificati validi per NethVoice e NethVoice Proxy. Lasciare attiva la cifratura sui telefoni e aggiornare il firmware. Scegliere, se possibile, operatori che offrono la cifratura.
- Assegnare solo a chi ne ha bisogno i permessi di registrazione, ascolto e intrusione.
- Decidere per quanto tempo conservare registro delle chiamate, registrazioni, messaggi vocali e trascrizioni. Configurare la cancellazione di registrazioni e messaggi vocali.
- Prima di attivare registrazioni, trascrizioni o agenti vocali, verificare gli obblighi verso chi chiama e verso i dipendenti, e il contratto con i fornitori esterni.
- Aggiornare NethLink quando segnala una nuova versione.
- Configurare i backup di NethVoice e NethVoice Proxy, provare il ripristino e attivare gli allarmi.
- Segnalare a Nethesis gli incidenti entro 24 ore.

## 8. Validità

Questa scheda descrive il prodotto alla data indicata. Non sostituisce il contratto e non limita gli obblighi di legge.
