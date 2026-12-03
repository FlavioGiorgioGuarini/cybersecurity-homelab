# 030 · Duration Aware Test Shards

Assegna i test agli shard usando le durate storiche e mostra il carico stimato e i test senza misure.

**Ruolo** CI Engineer · [Implementazione Python](../packs/release/evidence.py#L179) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 30
python3 lab.py run 30 --edge
python3 lab.py sample 30 > esempio.json
python3 lab.py run 30 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "shards": 3,
  "fallback_ms": 2500,
  "tests": [
    {
      "test": "playwright.checkout",
      "duration_ms": 9100
    },
    {
      "test": "playwright.catalog",
      "duration_ms": 7800
    },
    {
      "test": "playwright.search",
      "duration_ms": 5000
    },
    {
      "test": "playwright.refund",
      "duration_ms": 4300
    },
    {
      "test": "playwright.profile",
      "duration_ms": 2800
    },
    {
      "test": "playwright.saved-address"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "shards": [
    {
      "id": 1,
      "estimated_ms": 11600,
      "tests": [
        "playwright.checkout",
        "playwright.saved-address"
      ]
    },
    {
      "id": 2,
      "estimated_ms": 10600,
      "tests": [
        "playwright.catalog",
        "playwright.profile"
      ]
    },
    {
      "id": 3,
      "estimated_ms": 9300,
      "tests": [
        "playwright.search",
        "playwright.refund"
      ]
    }
  ],
  "makespan_ms": 11600,
  "fallback_tests": [
    "playwright.saved-address"
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "shards": 3,
  "fallback_ms": 700,
  "tests": [
    {
      "test": "address.country"
    },
    {
      "test": "address.city",
      "duration_ms": 700
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "shards": [
    {
      "id": 1,
      "estimated_ms": 700,
      "tests": [
        "address.city"
      ]
    },
    {
      "id": 2,
      "estimated_ms": 700,
      "tests": [
        "address.country"
      ]
    },
    {
      "id": 3,
      "estimated_ms": 0,
      "tests": []
    }
  ],
  "makespan_ms": 700,
  "fallback_tests": [
    "address.country"
  ]
}
```

## Da discutere al colloquio

L'assegnazione greedy è riproducibile, ma l'ordine ottimo può cambiare quando dominano i costi di avvio dei runner.
