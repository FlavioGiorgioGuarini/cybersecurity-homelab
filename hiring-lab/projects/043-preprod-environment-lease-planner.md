# 043 · Preprod Environment Lease Planner

Pianifica richieste per un ambiente preprod condiviso con priorità, finestre disponibili e scadenze.

**Ruolo** QA Lead · [Implementazione Python](../packs/release/platform.py#L264) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 43
python3 lab.py run 43 --edge
python3 lab.py sample 43 > esempio.json
python3 lab.py run 43 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "existing": [
    {
      "id": "load-suite",
      "start": "2026-12-03T11:00:00+01:00",
      "end": "2026-12-03T11:30:00+01:00"
    }
  ],
  "requests": [
    {
      "id": "billing-regression",
      "priority": 1,
      "earliest_start": "2026-12-03T09:30:00Z",
      "latest_end": "2026-12-03T11:30:00Z",
      "duration_minutes": 60
    },
    {
      "id": "checkout-hotfix",
      "priority": 2,
      "earliest_start": "2026-12-03T09:30:00Z",
      "latest_end": "2026-12-03T10:00:00Z",
      "duration_minutes": 30
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "scheduled": [
    {
      "id": "checkout-hotfix",
      "start": "2026-12-03T09:30:00Z",
      "end": "2026-12-03T10:00:00Z"
    },
    {
      "id": "billing-regression",
      "start": "2026-12-03T10:30:00Z",
      "end": "2026-12-03T11:30:00Z"
    }
  ],
  "rejected": []
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "existing": [],
  "requests": [
    {
      "id": "wallet-smoke",
      "priority": 5,
      "earliest_start": "2026-12-03T09:00:00Z",
      "latest_end": "2026-12-03T09:30:00Z",
      "duration_minutes": 30
    },
    {
      "id": "catalog-smoke",
      "priority": 5,
      "earliest_start": "2026-12-03T09:00:00Z",
      "latest_end": "2026-12-03T10:00:00Z",
      "duration_minutes": 45
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "scheduled": [
    {
      "id": "wallet-smoke",
      "start": "2026-12-03T09:00:00Z",
      "end": "2026-12-03T09:30:00Z"
    }
  ],
  "rejected": [
    "catalog-smoke"
  ]
}
```

## Da discutere al colloquio

Un algoritmo greedy rende le assegnazioni prevedibili, con il costo di poter scartare combinazioni globalmente fattibili.
