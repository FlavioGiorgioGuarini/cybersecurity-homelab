# 031 · Artifact Promotion Ledger

Ricostruisce la promozione di un digest tra gli ambienti e segnala passaggi mancanti, fuori ordine o con un digest diverso.

**Ruolo** Release Engineer · [Implementazione Python](../packs/release/evidence.py#L205) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 31
python3 lab.py run 31 --edge
python3 lab.py sample 31 > esempio.json
python3 lab.py run 31 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "candidate_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f",
  "required_order": [
    "build",
    "integration",
    "preprod"
  ],
  "records": [
    {
      "stage": "preprod",
      "artifact_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f",
      "completed_at": "2026-12-03T11:24:00+01:00"
    },
    {
      "stage": "build",
      "artifact_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f",
      "completed_at": "2026-12-03T10:00:00Z"
    },
    {
      "stage": "integration",
      "artifact_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f",
      "completed_at": "2026-12-03T10:14:00Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "PASS",
  "missing_stages": [],
  "digest_mismatches": [],
  "out_of_order": [],
  "unexpected_stages": []
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "candidate_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f",
  "required_order": [
    "build",
    "integration",
    "preprod"
  ],
  "records": [
    {
      "stage": "build",
      "artifact_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f",
      "completed_at": "2026-12-03T10:00:00Z"
    },
    {
      "stage": "preprod",
      "artifact_digest": "sha256:712bb3e0712bb3e0712bb3e0712bb3e0712bb3e0712bb3e0712bb3e0712bb3e0",
      "completed_at": "2026-12-03T10:59:00+01:00"
    },
    {
      "stage": "benchmark",
      "artifact_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f",
      "completed_at": "2026-12-03T10:15:00Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "BLOCK",
  "missing_stages": [
    "integration"
  ],
  "digest_mismatches": [
    "preprod"
  ],
  "out_of_order": [
    "preprod"
  ],
  "unexpected_stages": [
    "benchmark"
  ]
}
```

## Da discutere al colloquio

Il registro usa la cronologia dichiarata dalle fonti, quindi gli orologi delle fonti devono essere sincronizzati.
