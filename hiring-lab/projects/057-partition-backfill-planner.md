# 057 · Partition Backfill Planner

Pianifica intervalli di rielaborazione giornaliera partendo da date richieste e partizioni già concluse.

**Ruolo** Data Engineer · [Implementazione Python](../packs/operations/data.py#L70) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 57
python3 lab.py run 57 --edge
python3 lab.py sample 57 > esempio.json
python3 lab.py run 57 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "from_date": "2024-02-27",
  "until_date": "2024-03-07",
  "max_chunk_days": 2,
  "completed_dates": [
    "2024-02-29",
    "2024-03-03",
    "2024-03-03",
    "2024-03-07"
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "chunks": [
    {
      "from_date": "2024-02-27",
      "until_date": "2024-02-29",
      "days": 2
    },
    {
      "from_date": "2024-03-01",
      "until_date": "2024-03-03",
      "days": 2
    },
    {
      "from_date": "2024-03-04",
      "until_date": "2024-03-06",
      "days": 2
    },
    {
      "from_date": "2024-03-06",
      "until_date": "2024-03-07",
      "days": 1
    }
  ],
  "days_to_process": 7,
  "days_already_complete": 2
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "from_date": "2026-05-01",
  "until_date": "2026-05-03",
  "max_chunk_days": 2,
  "completed_dates": [
    "2026-05-01",
    "2026-05-02"
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "chunks": [],
  "days_to_process": 0,
  "days_already_complete": 2
}
```

## Da discutere al colloquio

Spiega come la dimensione dei blocchi bilancia costo del riavvio e capacità disponibile.
