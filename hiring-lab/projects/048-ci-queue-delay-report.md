# 048 · CI Queue Delay Report

Riassume le attese dei job avviati e l'età di quelli ancora in coda per individuare i runner più congestionati.

**Ruolo** CI Engineer · [Implementazione Python](../packs/release/readiness.py#L140) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 48
python3 lab.py run 48 --edge
python3 lab.py sample 48 > esempio.json
python3 lab.py run 48 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "as_of": "2026-12-03T10:10:00Z",
  "slow_queue_threshold_seconds": 120,
  "jobs": [
    {
      "id": "checkout-842",
      "runner_label": "linux-x64",
      "queued_at": "2026-12-03T10:00:00Z",
      "started_at": "2026-12-03T10:01:00Z"
    },
    {
      "id": "api-333",
      "runner_label": "linux-x64",
      "queued_at": "2026-12-03T10:00:00Z",
      "started_at": "2026-12-03T10:03:00Z"
    },
    {
      "id": "catalog-703",
      "runner_label": "linux-x64",
      "queued_at": "2026-12-03T10:03:00Z",
      "started_at": "2026-12-03T10:04:35Z"
    },
    {
      "id": "mobile-77",
      "runner_label": "mac-arm64",
      "queued_at": "2026-12-03T10:05:00Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "labels": [
    {
      "label": "linux-x64",
      "started_jobs": 3,
      "pending_jobs": 0,
      "p50_seconds": 95.0,
      "p95_seconds": 180.0,
      "oldest_pending_seconds": null
    },
    {
      "label": "mac-arm64",
      "started_jobs": 0,
      "pending_jobs": 1,
      "p50_seconds": null,
      "p95_seconds": null,
      "oldest_pending_seconds": 300.0
    }
  ],
  "slow_labels": [
    "linux-x64",
    "mac-arm64"
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "as_of": "2026-12-03T10:10:00Z",
  "slow_queue_threshold_seconds": 120,
  "jobs": [
    {
      "id": "mobile-81",
      "runner_label": "mac-arm64",
      "queued_at": "2026-12-03T11:08:00+01:00"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "labels": [
    {
      "label": "mac-arm64",
      "started_jobs": 0,
      "pending_jobs": 1,
      "p50_seconds": null,
      "p95_seconds": null,
      "oldest_pending_seconds": 120.0
    }
  ],
  "slow_labels": []
}
```

## Da discutere al colloquio

Il percentile con nearest rank è riproducibile, ma con pochi job la stima del p95 può coincidere con il massimo.
