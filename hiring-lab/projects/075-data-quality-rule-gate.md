# 075 · Data Quality Rule Gate

Applica regole di presenza, unicità e tipo alle righe e restituisce errori puntuali e decisione di rilascio.

**Ruolo** Data Quality Analyst · [Implementazione Python](../packs/operations/data.py#L213) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 75
python3 lab.py run 75 --edge
python3 lab.py sample 75 > esempio.json
python3 lab.py run 75 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "rows": [
    {
      "order_id": "INV-1",
      "amount_cents": 100
    },
    {
      "order_id": "INV-2",
      "amount_cents": -20
    },
    {
      "order_id": "INV-1",
      "amount_cents": null
    },
    {
      "amount_cents": true
    }
  ],
  "rules": [
    {
      "id": "id-required",
      "field": "order_id",
      "check": "required",
      "max_failures": 0
    },
    {
      "id": "id-unique",
      "field": "order_id",
      "check": "unique",
      "max_failures": 0
    },
    {
      "id": "amount-type",
      "field": "amount_cents",
      "check": "nonnegative_integer",
      "max_failures": 2
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "passed": false,
  "rules": [
    {
      "id": "id-required",
      "failing_row_indices": [
        3
      ],
      "failure_count": 1,
      "passed": false
    },
    {
      "id": "id-unique",
      "failing_row_indices": [
        2
      ],
      "failure_count": 1,
      "passed": false
    },
    {
      "id": "amount-type",
      "failing_row_indices": [
        1,
        3
      ],
      "failure_count": 2,
      "passed": true
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "rows": [
    {
      "batch_id": 0,
      "duration_ms": 0
    },
    {
      "batch_id": false,
      "duration_ms": null
    },
    {
      "batch_id": 0,
      "duration_ms": 5
    }
  ],
  "rules": [
    {
      "id": "typed-id",
      "field": "batch_id",
      "check": "unique",
      "max_failures": 1
    },
    {
      "id": "duration",
      "field": "duration_ms",
      "check": "nonnegative_integer",
      "max_failures": 0
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "passed": true,
  "rules": [
    {
      "id": "typed-id",
      "failing_row_indices": [
        2
      ],
      "failure_count": 1,
      "passed": true
    },
    {
      "id": "duration",
      "failing_row_indices": [],
      "failure_count": 0,
      "passed": true
    }
  ]
}
```

## Da discutere al colloquio

Spiega come scegliere tolleranze diverse per duplicati e valori assenti in base all'impatto sul report.
