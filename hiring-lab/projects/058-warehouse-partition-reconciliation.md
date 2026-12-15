# 058 · Warehouse Partition Reconciliation

Confronta il numero di righe tra fonte e destinazione per partizione e segnala scostamenti o assenze.

**Ruolo** Data Quality Analyst · [Implementazione Python](../packs/operations/data.py#L98) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 58
python3 lab.py run 58 --edge
python3 lab.py sample 58 > esempio.json
python3 lab.py run 58 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "source_counts": {
    "2026-05-01": 1000,
    "2026-05-02": 600,
    "2026-05-03": 740
  },
  "target_counts": {
    "2026-05-01": 998,
    "2026-05-02": 580
  },
  "tolerance_rows": 2
}
```

</details>

**Risultato atteso**

```json
{
  "partitions": [
    {
      "partition": "2026-05-01",
      "source_rows": 1000,
      "target_rows": 998,
      "delta_rows": -2,
      "status": "in_sync"
    },
    {
      "partition": "2026-05-02",
      "source_rows": 600,
      "target_rows": 580,
      "delta_rows": -20,
      "status": "mismatch"
    },
    {
      "partition": "2026-05-03",
      "source_rows": 740,
      "target_rows": null,
      "delta_rows": null,
      "status": "source_only"
    }
  ],
  "reconciled": false
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "source_counts": {
    "2026-05-08": 0
  },
  "target_counts": {
    "2026-05-08": 0,
    "2026-05-09": 0
  },
  "tolerance_rows": 0
}
```

</details>

**Risultato atteso**

```json
{
  "partitions": [
    {
      "partition": "2026-05-08",
      "source_rows": 0,
      "target_rows": 0,
      "delta_rows": 0,
      "status": "in_sync"
    },
    {
      "partition": "2026-05-09",
      "source_rows": null,
      "target_rows": 0,
      "delta_rows": null,
      "status": "target_only"
    }
  ],
  "reconciled": false
}
```

## Da discutere al colloquio

Spiega quale difetto può sfuggire alla riconciliazione se fonte e destinazione hanno lo stesso conteggio.
