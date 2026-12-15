# 054 · Ingestion Deduplication

Raggruppa le righe ingerite per chiave e restituisce per ciascuna la versione vincente.

**Ruolo** Data Engineer · [Implementazione Python](../packs/operations/data.py#L8) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 54
python3 lab.py run 54 --edge
python3 lab.py sample 54 > esempio.json
python3 lab.py run 54 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "rows": [
    {
      "key": "ord-908",
      "updated_at": "2026-05-07T08:00:00Z",
      "ingest_seq": 25,
      "status": "pending"
    },
    {
      "key": "ord-908",
      "updated_at": "2026-05-07T09:00:00Z",
      "ingest_seq": 11,
      "status": "paid"
    },
    {
      "key": "ord-908",
      "updated_at": "2026-05-07T09:00:00Z",
      "ingest_seq": 12,
      "status": "shipped"
    },
    {
      "key": "ord-912",
      "updated_at": "2026-05-07T09:15:00Z",
      "ingest_seq": 13,
      "status": "paid"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "rows": [
    {
      "key": "ord-908",
      "updated_at": "2026-05-07T09:00:00Z",
      "ingest_seq": 12,
      "status": "shipped"
    },
    {
      "key": "ord-912",
      "updated_at": "2026-05-07T09:15:00Z",
      "ingest_seq": 13,
      "status": "paid"
    }
  ],
  "duplicates_removed": 2
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "rows": [
    {
      "key": "ord-950",
      "updated_at": "2026-05-07T10:00:00Z",
      "ingest_seq": 29,
      "status": "cancelled"
    },
    {
      "key": "ord-950",
      "updated_at": "2026-05-07T10:00:00Z",
      "ingest_seq": 29,
      "status": "cancelled"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "rows": [
    {
      "key": "ord-950",
      "updated_at": "2026-05-07T10:00:00Z",
      "ingest_seq": 29,
      "status": "cancelled"
    }
  ],
  "duplicates_removed": 1
}
```

## Da discutere al colloquio

Spiega perché a parità di timestamp serve una sequenza affidabile dalla fonte o dal processo di ingestione.
