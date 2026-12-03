# 025 · Incident Handoff Audit

Controlla un passaggio di consegne e restituisce i campi mancanti, i riferimenti senza evidenza e l’esito dell’ordine cronologico.

**Ruolo** Incident Response Analyst · [Implementazione Python](../packs/soc/projects.py#L673) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 25
python3 lab.py run 25 --edge
python3 lab.py sample 25 > esempio.json
python3 lab.py run 25 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "available_evidence": [
    "LOG-14",
    "LOG-15"
  ],
  "handoff": {
    "case_id": "IR-25A",
    "owner": "sec-ops-shift-b",
    "summary": "Unusual failed authentications under review.",
    "next_action": "Compare the identity provider export with gateway events.",
    "timeline": [
      {
        "time": "2026-03-10T09:00:00Z",
        "event": "Failure cluster started",
        "evidence_id": "LOG-14"
      },
      {
        "time": "2026-03-10T10:01:00+01:00",
        "event": "Gateway trace exported",
        "evidence_id": "LOG-15"
      }
    ]
  }
}
```

</details>

**Risultato atteso**

```json
{
  "case_id": "IR-25A",
  "ready": true,
  "missing_fields": [],
  "unknown_evidence_ids": [],
  "invalid_timeline_entries": [],
  "chronological": true
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "available_evidence": [
    "LOG-14"
  ],
  "handoff": {
    "case_id": "IR-25B",
    "owner": " ",
    "summary": "Identity review open.",
    "timeline": [
      {
        "time": "2026-03-10T09:05:00Z",
        "event": "Trace referenced",
        "evidence_id": "LOG-99"
      },
      {
        "time": "2026-03-10T09:00:00Z",
        "event": " ",
        "evidence_id": "LOG-14"
      }
    ]
  }
}
```

</details>

**Risultato atteso**

```json
{
  "case_id": "IR-25B",
  "ready": false,
  "missing_fields": [
    "owner",
    "next_action"
  ],
  "unknown_evidence_ids": [
    "LOG-99"
  ],
  "invalid_timeline_entries": [
    2
  ],
  "chronological": false
}
```

## Da discutere al colloquio

Il controllo verifica la presenza dei riferimenti, mentre il turno ricevente deve ancora aprire le evidenze e valutarne il contenuto.
