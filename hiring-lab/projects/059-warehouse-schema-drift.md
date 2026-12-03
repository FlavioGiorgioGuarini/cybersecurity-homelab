# 059 · Warehouse Schema Drift Check

Confronta due schemi di tabella e classifica le modifiche a campi, tipi e valori nulli.

**Ruolo** Data Platform Engineer · [Implementazione Python](../packs/operations/data.py#L125) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 59
python3 lab.py run 59 --edge
python3 lab.py sample 59 > esempio.json
python3 lab.py run 59 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "baseline": {
    "customer_id": {
      "type": "int32",
      "nullable": false
    },
    "legacy_region": {
      "type": "text",
      "nullable": true
    },
    "total_cents": {
      "type": "int64",
      "nullable": false
    }
  },
  "proposed": {
    "customer_id": {
      "type": "int64",
      "nullable": false
    },
    "notes": {
      "type": "text",
      "nullable": true
    },
    "total_cents": {
      "type": "int64",
      "nullable": true
    }
  }
}
```

</details>

**Risultato atteso**

```json
{
  "changes": [
    {
      "field": "customer_id",
      "change": "type",
      "from": "int32",
      "to": "int64",
      "breaking": false
    },
    {
      "field": "legacy_region",
      "change": "removed",
      "breaking": true
    },
    {
      "field": "notes",
      "change": "added",
      "breaking": false
    },
    {
      "field": "total_cents",
      "change": "nullable",
      "from": false,
      "to": true,
      "breaking": true
    }
  ],
  "compatible": false
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "baseline": {
    "units": {
      "type": "int64",
      "nullable": true
    }
  },
  "proposed": {
    "units": {
      "type": "decimal",
      "nullable": false
    }
  }
}
```

</details>

**Risultato atteso**

```json
{
  "changes": [
    {
      "field": "units",
      "change": "type",
      "from": "int64",
      "to": "decimal",
      "breaking": false
    },
    {
      "field": "units",
      "change": "nullable",
      "from": true,
      "to": false,
      "breaking": false
    }
  ],
  "compatible": true
}
```

## Da discutere al colloquio

Difendi le conversioni ammesse verificando precisione, motore e contratti dei consumatori.
