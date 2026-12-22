# Scheda di Sicurezza: NethServer 8

> BOZZA, non ancora approvata. Le parti tra [parentesi quadre] sono da completare.

**Versione:** 0.1 · **Data:** [gg/mm/aaaa] · **Prossima revisione:** entro 12 mesi
**Produttore:** Nethesis S.r.l. · **Contatto sicurezza:** sviluppo@nethesis.it

## 1. Prodotto e ambito

NethServer 8 è una piattaforma per installare e gestire applicazioni in container su uno o più server Linux, chiamati nodi. I nodi formano un cluster, amministrato da un'unica interfaccia web.

- **Inclusi:** la piattaforma (core) e le applicazioni distribuite dal repository `subscription` di Nethesis, tra cui posta elettronica e condivisione file. Il cluster deve avere una subscription attiva e usare Rocky Linux 9, l'unica distribuzione per cui la subscription è disponibile.
- **Schede separate:** WebTop e NethVoice.
- **Esclusi:** applicazioni di NethForge e di altri repository, software di terze parti installato sul server, personalizzazioni, hardware, rete e virtualizzazione del cliente.

## 2. Misure di sicurezza

| Area | Misura | Stato |
|---|---|---|
| Accesso | Utenti amministratori personali per l'interfaccia di gestione. | Da creare |
| Accesso | Autenticazione a due fattori (2FA) per gli amministratori del cluster. | Da attivare, per ogni utente |
| Accesso | Regole su complessità e scadenza delle password degli utenti, per i domini interni. | Configurabili |
| Accesso | Supporto remoto di Nethesis solo su richiesta, tramite VPN. La sessione scade dopo 24 ore, salvo modifica dell'amministratore, e comunque dopo 7 giorni. | Con subscription Enterprise, da avviare |
| Tracciabilità | Registro delle azioni eseguite dagli amministratori nell'interfaccia di gestione, con data, utente e azione. Resta sul nodo leader: se un altro nodo diventa leader, il registro precedente non è più accessibile. | Attivo |
| Rete | Firewall su ogni nodo: dalla rete pubblica sono raggiungibili solo le porte aperte. All'inizio sono SSH, HTTP, HTTPS e VPN del cluster. Le applicazioni aprono da sole le porte che richiedono. | Attivo |
| Rete | Blocco degli indirizzi IP che compiono attacchi noti, con l'applicazione CrowdSec. | Da installare su ogni nodo |
| Comunicazioni | Traffico tra i nodi in una VPN WireGuard cifrata. | Attivo |
| Comunicazioni | Interfaccia di gestione in HTTPS. Il certificato iniziale è autofirmato. | Attivo |
| Comunicazioni | Certificati Let's Encrypt, rinnovati in automatico se il nodo resta raggiungibile da Internet e il DNS è corretto. I certificati caricati a mano non si rinnovano da soli. | Da richiedere |
| Backup | Backup delle applicazioni cifrati (Restic), con destinazione, orario e conservazione scelti dall'amministratore. | Da configurare |
| Backup | Backup della configurazione del cluster, cifrato con una password scelta dall'amministratore. | Da configurare |
| Log | Log di tutti i nodi raccolti sul nodo leader e conservati 365 giorni. La durata si può cambiare. | Attivo |
| Log | Invio dei log a un server syslog esterno o a Cloud Log Manager (quest'ultimo richiede la subscription). | Da configurare |

**Posta elettronica (Mail):**

- Filtro antispam e antivirus. Le firme antivirus ufficiali di ClamAV sono disattivate all'inizio, quelle di altri fornitori sono attive.
- Porte cifrate con TLS per i programmi di posta. Firma DKIM attiva, da completare nel DNS del cliente.
- Il controllo che impedisce a un utente di inviare con l'indirizzo di un altro è da attivare.

**Condivisione file (Samba):**

- Accesso solo con credenziali del dominio, senza accesso anonimo. Permessi per utente e gruppo.
- Registro degli accessi ai file e cestino, da attivare per ogni cartella condivisa.

## 3. Aggiornamenti e supporto

- Con la subscription attiva, gli aggiornamenti di sistema operativo, core e applicazioni si installano da soli, di notte tra le 0 e le 6, dal martedì al venerdì.
- Sono attivi all'inizio. L'amministratore può disattivarli per tutto il cluster o per singole applicazioni. Sono sospesi durante la migrazione da NethServer 7.
- Gli aggiornamenti di Rocky Linux arrivano da una copia gestita da Nethesis, sincronizzata ogni settimana, e sono distribuiti in modo graduale. Possono quindi arrivare dopo la pubblicazione ufficiale.
- Alcuni aggiornamenti, come quelli del kernel, hanno effetto solo dopo il riavvio del nodo, che spetta all'amministratore.
- Senza subscription gli aggiornamenti non sono automatici.
- **Aggiornamenti di sicurezza fino al:** [data].

## 4. Gestione delle vulnerabilità

- **Segnalazioni:** via email a sviluppo@nethesis.it, tramite GitHub Security Advisory o, per i Partner, con il sistema di ticket. Le segnalazioni sono gestite in orario d'ufficio.
- **Controllo dei componenti:** i componenti esposti o che trattano dati esterni sono monitorati tramite gli avvisi dei progetti di origine e l'elenco CISA KEV.
- **Ricostruzione delle immagini:** quando arriva un aggiornamento di sicurezza per un componente esposto, a ogni normale rilascio e dopo una verifica annuale, se ci sono aggiornamenti, fino a fine vita.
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

- **Chi la cura:** il Partner o il cliente che gestisce il server.
- **Ripristino:** le applicazioni incluse nei backup si ripristinano da lì, anche su un altro cluster. La procedura di ripristino completo vale per i cluster con un solo nodo e richiede il backup della configurazione e la sua password.
- **Più nodi:** se il nodo leader non è recuperabile, un altro nodo può essere promosso a mano. Le applicazioni del nodo perso si ripristinano dal backup.
- **Non inclusi nel backup:** i certificati Let's Encrypt, da richiedere di nuovo, e le esclusioni dagli aggiornamenti automatici, da reimpostare.
- **Servizi esterni necessari:** i server Nethesis per aggiornamenti, subscription e supporto remoto, e i registri pubblici di immagini (ghcr.io, docker.io, quay.io). Se non sono raggiungibili, aggiornamenti, nuove installazioni e verifica della subscription possono fermarsi.

## 7. Cosa spetta a Partner e cliente

- Cambiare subito la password iniziale dell'utente `admin`, prima di rendere il server raggiungibile da Internet.
- Creare un utente per ogni amministratore e attivare la 2FA.
- Mantenere attiva la subscription e gli aggiornamenti automatici. Aggiornare a mano le applicazioni escluse.
- Pianificare i riavvii dei nodi dopo gli aggiornamenti che li richiedono.
- Configurare i backup di tutte le applicazioni su una destinazione esterna al server e provare il ripristino.
- Conservare fuori dal server il backup della configurazione, la sua password e le chiavi di cifratura.
- Limitare l'accesso a SSH e all'interfaccia di gestione alle sole reti necessarie.
- Configurare le notifiche email degli allarmi, per esempio per backup falliti e certificati in scadenza.
- Usare certificati validi e tenere aggiornato il DNS.
- Segnalare a Nethesis gli incidenti entro 24 ore.

## 8. Validità

Questa scheda descrive il prodotto alla data indicata. Non sostituisce il contratto e non limita gli obblighi di legge.
