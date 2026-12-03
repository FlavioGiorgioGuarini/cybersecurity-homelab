# 061 · Worker Pool Overlap Analyzer

Individua gli intervalli in cui le esecuzioni concorrenti eccedono gli slot di un pool di worker.

**Ruolo** IT Operations Engineer · [Implementazione Python](../packs/operations/operations.py#L40) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 61
python3 lab.py run 61 --edge
python3 lab.py sample 61 > esempio.json
python3 lab.py run 61 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "slots": 2,
  "jobs": [
    {
      "id": "export",
      "started_at": "2026-03-10T09:00:00Z",
      "ended_at": "2026-03-10T09:30:00Z"
    },
    {
      "id": "load",
      "started_at": "2026-03-10T09:05:00Z",
      "ended_at": "2026-03-10T09:20:00Z"
    },
    {
      "id": "report",
      "started_at": "2026-03-10T09:10:00Z",
      "ended_at": "2026-03-10T09:40:00Z"
    },
    {
      "id": "repair",
      "started_at": "2026-03-10T09:20:00Z",
      "ended_at": "2026-03-10T09:25:00Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "peak_concurrency": 3,
  "over_capacity": [
    {
      "from": "2026-03-10T09:10:00Z",
      "until": "2026-03-10T09:20:00Z",
      "running": [
        "export",
        "load",
        "report"
      ],
      "extra_slots_needed": 1
    },
    {
      "from": "2026-03-10T09:20:00Z",
      "until": "2026-03-10T09:25:00Z",
      "running": [
        "export",
        "repair",
        "report"
      ],
      "extra_slots_needed": 1
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "slots": 1,
  "jobs": [
    {
      "id": "billing",
      "started_at": "2026-03-10T09:00:00Z",
      "ended_at": "2026-03-10T09:10:00Z"
    },
    {
      "id": "archive",
      "started_at": "2026-03-10T09:10:00Z",
      "ended_at": "2026-03-10T09:20:00Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "peak_concurrency": 1,
  "over_capacity": []
}
```

## Da discutere al colloquio

Spiega perché un job che termina quando ne parte un altro non consuma uno slot aggiuntivo.
