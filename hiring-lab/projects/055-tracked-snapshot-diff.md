# 055 · Tracked Snapshot Diff

Confronta due snapshot e restituisce chiavi aggiunte, rimosse e modificate nei campi monitorati.

**Ruolo** Analytics Engineer · [Implementazione Python](../packs/operations/data.py#L25) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 55
python3 lab.py run 55 --edge
python3 lab.py sample 55 > esempio.json
python3 lab.py run 55 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "tracked_fields": [
    "status",
    "price_cents"
  ],
  "before": [
    {
      "id": "A20",
      "status": "live",
      "price_cents": 1299
    },
    {
      "id": "A21",
      "status": "live",
      "price_cents": 499
    },
    {
      "id": "A22",
      "status": "live",
      "price_cents": 900
    }
  ],
  "after": [
    {
      "id": "A20",
      "status": "retired",
      "price_cents": 999
    },
    {
      "id": "A21",
      "status": "live",
      "price_cents": 499
    },
    {
      "id": "A23",
      "status": "live",
      "price_cents": 792
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "added": [
    "A23"
  ],
  "removed": [
    "A22"
  ],
  "changed": [
    {
      "id": "A20",
      "fields": [
        "price_cents",
        "status"
      ]
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "tracked_fields": [
    "warehouse"
  ],
  "before": [
    {
      "id": "A20",
      "price_cents": 900
    },
    {
      "id": "A21",
      "warehouse": null,
      "price_cents": 900
    }
  ],
  "after": [
    {
      "id": "A20",
      "warehouse": null,
      "price_cents": 850
    },
    {
      "id": "A21",
      "warehouse": null,
      "price_cents": 750
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "added": [],
  "removed": [],
  "changed": [
    {
      "id": "A20",
      "fields": [
        "warehouse"
      ]
    }
  ]
}
```

## Da discutere al colloquio

Valuta quando un campo assente e un valore nullo rappresentano due stati di business diversi.
