# Catalogo dei 100 progetti

Ogni scheda apre l’implementazione, contiene una coppia di scenari sintetici riproducibili e descrive una scelta tecnica da discutere. Dalla directory `hiring-lab`, esegui `python3 lab.py run 26` per il primo caso di rilascio.

[Guida ai quattro casi da presentare](WALKTHROUGHS.md) · [Quickstart](README.md)

## SOC e sicurezza difensiva

| ID | Progetto | Cosa puoi verificare |
| --- | --- | --- |
| 001 | [Authentication Incident Timeline](projects/001-authentication-incident-timeline.md) | Correla gli esiti di autenticazione in una finestra configurabile e restituisce una cronologia con il numero di sorgenti e account distinti. |
| 002 | [Dormant Account Review](projects/002-dormant-account-review.md) | Confronta l’ultima attività degli account abilitati con una soglia e restituisce le identità da verificare. |
| 003 | [Mail Authentication Review](projects/003-mail-authentication-review.md) | Confronta i risultati di autenticazione registrati dal gateway con il dominio mittente e restituisce l’esito dell’allineamento esatto. |
| 004 | [Process Lineage Review](projects/004-process-lineage-review.md) | Confronta le immagini dei processi padre e figlio con le coppie sotto osservazione e restituisce corrispondenze e riferimenti mancanti. |
| 005 | [DNS Error Summary](projects/005-dns-error-summary.md) | Raggruppa le risposte DNS per client e restituisce i client che superano le soglie di volume e frequenza NXDOMAIN. |
| 006 | [Outbound Flow Volume](projects/006-outbound-flow-volume.md) | Somma i byte inviati dalle reti interne verso destinazioni esterne e restituisce le sorgenti che raggiungono la soglia. |
| 007 | [HTTP Error Regressions](projects/007-http-error-regressions.md) | Confronta le proporzioni di risposte HTTP 5xx in due finestre e restituisce le rotte peggiorate e quelle con pochi dati. |
| 008 | [Host Heartbeat Coverage](projects/008-host-heartbeat-coverage.md) | Confronta l’ultimo segnale per host con l’inventario atteso e restituisce gli stati di copertura e i timestamp futuri. |
| 009 | [Scheduled Task Drift](projects/009-scheduled-task-drift.md) | Confronta due inventari di attività pianificate e restituisce aggiunte, rimozioni e campi modificati. |
| 010 | [Inventory Hash Matcher](projects/010-inventory-hash-matcher.md) | Confronta gli hash degli artefatti inventariati con gli indicatori forniti e restituisce i file concordanti e i record non validi. |
| 011 | [Network Range Classification](projects/011-network-range-classification.md) | Confronta gli indirizzi con i CIDR configurati e restituisce l’etichetta dell’intervallo più specifico. |
| 012 | [Certificate Expiry Inventory](projects/012-certificate-expiry-inventory.md) | Legge le date di scadenza di un inventario e restituisce per ogni endpoint i giorni rimanenti e lo stato. |
| 013 | [Public Bucket Grant Review](projects/013-public-bucket-grant-review.md) | Legge i permessi di un inventario di bucket e restituisce le concessioni ampie e lo stato del blocco configurato. |
| 014 | [Role Grant Drift](projects/014-role-grant-drift.md) | Confronta i permessi registrati con la baseline dei ruoli e restituisce le concessioni aggiunte e rimosse. |
| 015 | [Vulnerability Backlog Triage](projects/015-vulnerability-backlog-triage.md) | Ordina i rilievi già forniti in base a gravità, esposizione e sfruttamento segnalato, restituendo una priorità motivata. |
| 016 | [Component Inventory Diff](projects/016-component-inventory-diff.md) | Confronta due esportazioni dei componenti software e restituisce le versioni aggiunte o rimosse per pacchetto ed ecosistema. |
| 017 | [JSON Log Normalizer](projects/017-json-log-normalizer.md) | Legge righe JSON di un’esportazione, uniforma ora e livello e restituisce gli eventi validi e le righe scartate con motivo. |
| 018 | [Repeat Alert Grouping](projects/018-repeat-alert-grouping.md) | Raggruppa gli alert che condividono regola ed entità entro un intervallo configurabile e conserva gli identificativi originali. |
| 019 | [Active Indicator Feed Merge](projects/019-active-indicator-feed-merge.md) | Unisce gli indicatori ancora validi in più feed locali e restituisce i valori normalizzati con scadenza e provenienza attiva. |
| 020 | [Detection Quality Metrics](projects/020-detection-quality-metrics.md) | Confronta gli esiti di una regola con le etichette attese e restituisce la matrice di confusione, la precisione e il richiamo. |
| 021 | [First Response SLA](projects/021-first-response-sla.md) | Confronta l’apertura e la prima risposta dei ticket con le scadenze per priorità e restituisce lo stato al momento del report. |
| 022 | [Restore Drill Freshness](projects/022-restore-drill-freshness.md) | Legge gli esiti delle prove di ripristino e restituisce l’ultimo esito e la validità temporale dell’ultimo successo per dataset. |
| 023 | [Change Window Reconciliation](projects/023-change-window-reconciliation.md) | Incrocia gli eventi di modifica con le approvazioni per oggetto, azione e orario e restituisce gli abbinamenti trovati. |
| 024 | [Hourly Log Coverage Gaps](projects/024-hourly-log-coverage-gaps.md) | Distribuisce gli eventi ricevuti in fasce orarie e restituisce le fasce senza eventi per ogni sorgente attesa. |
| 025 | [Incident Handoff Audit](projects/025-incident-handoff-audit.md) | Controlla un passaggio di consegne e restituisce i campi mancanti, i riferimenti senza evidenza e l’esito dell’ordine cronologico. |

## Test, preproduzione e rilascio

| ID | Progetto | Cosa puoi verificare |
| --- | --- | --- |
| 026 | [Release Evidence Gate](projects/026-release-evidence-gate.md) | Collega build Jenkins, risultati JUnit, rollout OpenShift e misure canary allo stesso digest per decidere se promuoverlo. |
| 027 | [Jenkins Critical Path](projects/027-jenkins-critical-path.md) | Usa durate e dipendenze degli stage Jenkins per stimare il percorso critico e confrontarlo con la durata seriale. |
| 028 | [JUnit Retry Classifier](projects/028-junit-retry-classifier.md) | Raggruppa le sequenze di esiti JUnit per identificare successi, fallimenti e casi passati solo dopo un retry. |
| 029 | [Quarantine Expiry Audit](projects/029-quarantine-expiry-audit.md) | Confronta scadenze e responsabili della quarantena dei test con una data di riferimento e segnala le voci da rivedere. |
| 030 | [Duration Aware Test Shards](projects/030-duration-aware-test-shards.md) | Assegna i test agli shard usando le durate storiche e mostra il carico stimato e i test senza misure. |
| 031 | [Artifact Promotion Ledger](projects/031-artifact-promotion-ledger.md) | Ricostruisce la promozione di un digest tra gli ambienti e segnala passaggi mancanti, fuori ordine o con un digest diverso. |
| 032 | [Change Window Guard](projects/032-change-window-guard.md) | Verifica con timestamp espliciti che una release cada interamente in una finestra approvata e fuori dai blocchi. |
| 033 | [Canary Error Budget Comparison](projects/033-canary-error-budget-comparison.md) | Confronta gli errori canary con quelli della baseline e decide se promuovere, bloccare o raccogliere più richieste. |
| 034 | [Blue Green Traffic Rehearsal](projects/034-blue-green-traffic-rehearsal.md) | Simula i pesi di traffico tra versione stabile e candidata e segnala salti, pesi incoerenti e backend non pronti. |
| 035 | [Rollback Signal Replay](projects/035-rollback-signal-replay.md) | Rigioca la serie di errori e latenza per individuare il primo istante in cui una regola di rollback sarebbe scattata. |
| 036 | [OpenShift Rollout Triage](projects/036-openshift-rollout-triage.md) | Legge repliche, generazione osservata e motivi dei pod di uno snapshot OpenShift per classificare lo stato del rollout. |
| 037 | [Surge Capacity Audit](projects/037-surge-capacity-audit.md) | Calcola quante repliche aggiuntive entrano sui nodi eleggibili a partire da CPU e memoria residue per nodo. |
| 038 | [Drain Disruption Plan](projects/038-drain-disruption-plan.md) | Confronta le repliche pronte coinvolte in un drain simultaneo con le interruzioni autorizzate per workload. |
| 039 | [Configuration Parity Audit](projects/039-configuration-parity-audit.md) | Confronta due configurazioni e restituisce i percorsi divergenti, applicando le eccezioni approvate senza esporre i valori. |
| 040 | [Service Selector Audit](projects/040-service-selector-audit.md) | Incrocia selettori, namespace e porte dei Service con i pod pronti e individua le porte senza endpoint. |
| 041 | [Deployment Resource Policy](projects/041-deployment-resource-policy.md) | Verifica richieste e limiti dei container e calcola le risorse dichiarate da tutte le repliche rispetto al budget. |
| 042 | [Feature Flag Promotion Audit](projects/042-feature-flag-promotion-audit.md) | Controlla che un aumento di esposizione di un flag rispetti il passo massimo e abbia responsabile, approvazioni regionali e verifica QA. |
| 043 | [Preprod Environment Lease Planner](projects/043-preprod-environment-lease-planner.md) | Pianifica richieste per un ambiente preprod condiviso con priorità, finestre disponibili e scadenze. |
| 044 | [HTTP Contract Compatibility](projects/044-http-contract-compatibility.md) | Confronta operazioni HTTP normalizzate e segnala modifiche ai campi che possono interrompere i consumer esistenti. |
| 045 | [Database Migration Order Gate](projects/045-database-migration-order-gate.md) | Controlla l'ordine di una migrazione e impedisce la rimozione dello schema precedente finché mancano le verifiche di rollout. |
| 046 | [Cache Origin Headroom](projects/046-cache-origin-headroom.md) | Stima il carico all'origine con cache calda e fredda usando traffico e tasso di hit per route. |
| 047 | [Regional Synthetic Quorum](projects/047-regional-synthetic-quorum.md) | Verifica che il numero richiesto di regioni abbia una sonda sintetica positiva entro la finestra di freschezza. |
| 048 | [CI Queue Delay Report](projects/048-ci-queue-delay-report.md) | Riassume le attese dei job avviati e l'età di quelli ancora in coda per individuare i runner più congestionati. |
| 049 | [Release Note Coverage Audit](projects/049-release-note-coverage-audit.md) | Collega i commit di prodotto ai ticket e controlla che ciascuno abbia una nota di release e una verifica QA. |
| 050 | [Incident Timeline Reconstruction](projects/050-incident-timeline-reconstruction.md) | Ordina gli eventi di un incidente e calcola durata d'impatto, tempo di rilevamento e tempo di presa in carico. |

## Affidabilità, dati e supporto IT

| ID | Progetto | Cosa puoi verificare |
| --- | --- | --- |
| 051 | [SLO Budget Replay](projects/051-slo-budget-replay.md) | Ricalcola disponibilità e budget degli errori da contatori di richieste e da una finestra temporale con obiettivo esplicito. |
| 052 | [USB Dock Power Budget](projects/052-usb-dock-power-budget.md) | Calcola il margine di potenza di una dock USB dal limite di ingresso, dalle riserve e dai consumi delle periferiche. |
| 053 | [Support QA Sample Allocation](projects/053-support-qa-sample-allocation.md) | Distribuisce il campione di revisione tra le code usando volumi, capienza e obiettivi minimi di rappresentazione. |
| 054 | [Ingestion Deduplication](projects/054-ingestion-deduplication.md) | Raggruppa le righe ingerite per chiave e restituisce per ciascuna la versione vincente. |
| 055 | [Tracked Snapshot Diff](projects/055-tracked-snapshot-diff.md) | Confronta due snapshot e restituisce chiavi aggiunte, rimosse e modificate nei campi monitorati. |
| 056 | [Source Watermark Audit](projects/056-source-watermark-audit.md) | Misura il ritardo di ogni fonte dal suo ultimo timestamp e indica se il report può partire. |
| 057 | [Partition Backfill Planner](projects/057-partition-backfill-planner.md) | Pianifica intervalli di rielaborazione giornaliera partendo da date richieste e partizioni già concluse. |
| 058 | [Warehouse Partition Reconciliation](projects/058-warehouse-partition-reconciliation.md) | Confronta il numero di righe tra fonte e destinazione per partizione e segnala scostamenti o assenze. |
| 059 | [Warehouse Schema Drift Check](projects/059-warehouse-schema-drift.md) | Confronta due schemi di tabella e classifica le modifiche a campi, tipi e valori nulli. |
| 060 | [Batch Deadline Planner](projects/060-batch-deadline-planner.md) | Trasforma durate e dipendenze di attività batch in un calendario, un percorso critico e un margine sulla scadenza. |
| 061 | [Worker Pool Overlap Analyzer](projects/061-worker-pool-overlap.md) | Individua gli intervalli in cui le esecuzioni concorrenti eccedono gli slot di un pool di worker. |
| 062 | [Consumer Backlog Forecast](projects/062-consumer-backlog-forecast.md) | Stima il tempo necessario per raggiungere la soglia di arretrato usando il ritmo di arrivo ed elaborazione. |
| 063 | [Storage Invoice Allocation](projects/063-storage-invoice-allocation.md) | Ripartisce tra i team una fattura di archiviazione in centesimi usando i byte attribuiti a ciascuno. |
| 064 | [Cloud Invoice Variance](projects/064-cloud-invoice-variance.md) | Confronta due fatture per servizio e mostra variazioni, voci nuove o rimosse e scostamenti oltre soglia. |
| 065 | [Fleet Headroom Check](projects/065-fleet-headroom-check.md) | Calcola la capacità residua di ogni gruppo dopo la perdita del nodo attivo più capiente. |
| 066 | [Skill Based Ticket Assignment](projects/066-skill-based-ticket-assignment.md) | Assegna i ticket in ordine di priorità in base alle competenze richieste e alla capacità residua dei tecnici. |
| 067 | [Hardware Stockroom Reorder Planner](projects/067-hardware-stockroom-reorders.md) | Calcola il riordino per articolo da scorte, riserve, domanda attesa, tempi di consegna e confezioni. |
| 068 | [Service Dependency Impact](projects/068-service-dependency-impact.md) | Attraversa le dipendenze dichiarate per elencare i servizi a valle di un guasto e la loro distanza minima. |
| 069 | [Software License Seat Review](projects/069-software-license-seat-review.md) | Confronta licenze acquistate e assegnate e individua le postazioni inattive candidabili al recupero. |
| 070 | [Request Latency Rollup](projects/070-request-latency-rollup.md) | Aggrega durate e codici HTTP per rotta e restituisce percentili, richieste lente ed errori del server. |
| 071 | [Heartbeat Gap Scan](projects/071-heartbeat-gap-scan.md) | Confronta gli heartbeat registrati con la cadenza attesa e restituisce intervalli mancanti ed eventi fuori griglia. |
| 072 | [Onboarding Kit Readiness](projects/072-onboarding-kit-readiness.md) | Calcola quanti kit di onboarding possono essere assemblati per sede dalle scorte e dalla distinta dei componenti. |
| 073 | [Global Support Coverage](projects/073-global-support-coverage.md) | Unisce turni di supporto con fusi orari diversi e indica i periodi senza copertura nella finestra richiesta. |
| 074 | [Runbook Staleness Review](projects/074-runbook-staleness-review.md) | Individua le procedure operative da riesaminare usando l'età dell'ultima prova e soglie commisurate alla criticità. |
| 075 | [Data Quality Rule Gate](projects/075-data-quality-rule-gate.md) | Applica regole di presenza, unicità e tipo alle righe e restituisce errori puntuali e decisione di rilascio. |

## Strumenti per software, media e localizzazione

| ID | Progetto | Cosa puoi verificare |
| --- | --- | --- |
| 076 | [Runbook Map](projects/076-runbook-map.md) | Parte da una nota Markdown e individua procedure irraggiungibili, collegamenti interrotti e nomi ambigui. |
| 077 | [Translation Contract](projects/077-translation-contract.md) | Confronta due dizionari di traduzione e localizza chiavi o segnaposto persi nella lingua di arrivo. |
| 078 | [Ending Route Finder](projects/078-ending-route-finder.md) | Esplora scene e flag di un gioco narrativo e restituisce la sequenza di scelte più corta per ogni finale raggiungibile. |
| 079 | [Mesh Buffer Map](projects/079-mesh-buffer-map.md) | Controlla byteOffset e byteLength di viste buffer glTF e misura byte coperti, condivisi o non referenziati. |
| 080 | [Audio Cue Clock](projects/080-audio-cue-clock.md) | Converte indici frame in posizioni campione e riporta l’errore di arrotondamento come frazione esatta. |
| 081 | [Handoff Overlap](projects/081-handoff-overlap.md) | Incrocia turni espressi nei fusi IANA e restituisce gli slot UTC interamente coperti da tutti i team. |
| 082 | [Theme Contrast Bench](projects/082-theme-contrast-bench.md) | Calcola il contrasto di coppie di colori RGB e verifica ogni risultato rispetto a una soglia configurabile. |
| 083 | [Subtitle Pace Desk](projects/083-subtitle-pace-desk.md) | Ordina sottotitoli con timecode e segnala sovrapposizioni temporali e righe che superano la velocità di lettura scelta. |
| 084 | [Form Label Ledger](projects/084-form-label-ledger.md) | Esamina un frammento HTML e restituisce i controlli senza etichetta esplicita, implicita o aria-label rilevata. |
| 085 | [Binding Collision Desk](projects/085-binding-collision-desk.md) | Confronta combinazioni di tasti per contesto e trova azioni diverse assegnate allo stesso input. |
| 086 | [Basket Penny Split](projects/086-basket-penny-split.md) | Ripartisce uno sconto in centesimi sulle righe del carrello e riconcilia esattamente il totale. |
| 087 | [Loyalty Event Replay](projects/087-loyalty-event-replay.md) | Ricalcola saldo e premi da eventi di accredito e riscatto, riconoscendo gli eventi ripetuti. |
| 088 | [Sprite Shelf Planner](projects/088-sprite-shelf-planner.md) | Colloca sprite in un atlante a ripiani e restituisce coordinate, area utile e richieste rimaste fuori. |
| 089 | [Glyph Fallback Ledger](projects/089-glyph-fallback-ledger.md) | Incrocia testo Unicode e intervalli dei font e mostra quale font copre ciascun carattere e quali caratteri mancano. |
| 090 | [Locale Fallback Trace](projects/090-locale-fallback-trace.md) | Applica preferenze linguistiche ordinate a un set di traduzioni disponibili e identifica la preferenza soddisfatta. |
| 091 | [Stereo Peak Report](projects/091-stereo-peak-report.md) | Misura il picco per canale e localizza i campioni che raggiungono o superano il fondo scala. |
| 092 | [Zine Signature Planner](projects/092-zine-signature-planner.md) | Trasforma il numero di pagine in un piano di stampa fronte e retro per un fascicolo piegato a sella. |
| 093 | [Asset Credit Roll](projects/093-asset-credit-roll.md) | Ricostruisce i crediti dal sottoinsieme degli asset effettivamente usati e segnala le schede di provenienza incomplete. |
| 094 | [Portable Archive Names](projects/094-portable-archive-names.md) | Confronta i percorsi di un pacchetto e trova nomi che possono collidere dopo normalizzazione Unicode e confronto senza distinzione tra maiuscole e minuscole. |
| 095 | [Savegame Migration Desk](projects/095-savegame-migration-desk.md) | Migra tre versioni di un salvataggio convertendo inventario e checkpoint e mantenendo i campi aggiuntivi. |
| 096 | [Stick Noise Envelope](projects/096-stick-noise-envelope.md) | Stima una zona morta candidata dalla distanza massima del joystick a riposo più un margine esplicito. |
| 097 | [Render Sequence Gaps](projects/097-render-sequence-gaps.md) | Ricostruisce gli intervalli di frame mancanti in un render e identifica duplicati o frame fuori intervallo. |
| 098 | [Cut List Conform](projects/098-cut-list-conform.md) | Converte tagli sorgente in un montaggio sequenziale con posizioni di timeline e durata totale in frame. |
| 099 | [Glossary Concordance](projects/099-glossary-concordance.md) | Indicizza un insieme di documenti e trova i termini di glossario presenti come parole o frasi complete. |
| 100 | [Decision Record Lineage](projects/100-decision-record-lineage.md) | Segue i rinvii tra decisioni architetturali e identifica la decisione vigente, i riferimenti pendenti e gli eventuali cicli. |
