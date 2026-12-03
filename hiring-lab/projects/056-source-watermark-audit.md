# 056 · Source Watermark Audit

Misura il ritardo di ogni fonte dal suo ultimo timestamp e indica se il report può partire.

**Ruolo** Data Operations Analyst · [Implementazione Python](../packs/operations/data.py#L52) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 56
python3 lab.py run 56 --edge
python3 lab.py sample 56 > esempio.json
python3 lab.py run 56 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "as_of": "2026-05-01T06:30:00Z",
  "sources": {
    "orders": {
      "latest_at": "2026-05-01T05:45:00Z",
      "max_lag_minutes": 30
    },
    "billing": {
      "latest_at": "2026-05-01T06:10:00Z",
      "max_lag_minutes": 20
    }
  }
}
```

</details>

**Risultato atteso**

```json
{
  "sources": [
    {
      "source": "billing",
      "lag_seconds": 1200,
      "status": "fresh"
    },
    {
      "source": "orders",
      "lag_seconds": 2700,
      "status": "stale"
    }
  ],
  "ready": false
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "as_of": "2026-05-01T06:30:00Z",
  "sources": {
    "catalog": {
      "latest_at": null,
      "max_lag_minutes": 60
    },
    "fulfilment": {
      "latest_at": "2026-05-01T06:30:30Z",
      "max_lag_minutes": 15
    }
  }
}
```

</details>

**Risultato atteso**

```json
{
  "sources": [
    {
      "source": "catalog",
      "lag_seconds": null,
      "status": "missing"
    },
    {
      "source": "fulfilment",
      "lag_seconds": -30,
      "status": "future"
    }
  ],
  "ready": false
}
```

## Da discutere al colloquio

Spiega come separi un ritardo reale da un watermark futuro prodotto da un errore di orologio.
