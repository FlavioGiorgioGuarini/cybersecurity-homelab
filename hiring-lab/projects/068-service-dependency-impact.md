# 068 · Service Dependency Impact

Attraversa le dipendenze dichiarate per elencare i servizi a valle di un guasto e la loro distanza minima.

**Ruolo** Service Operations Engineer · [Implementazione Python](../packs/operations/reliability.py#L60) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 68
python3 lab.py run 68 --edge
python3 lab.py sample 68 > esempio.json
python3 lab.py run 68 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "failed_service": "orders-db",
  "dependencies": [
    {
      "service": "orders",
      "depends_on": "orders-db"
    },
    {
      "service": "report-worker",
      "depends_on": "orders-db"
    },
    {
      "service": "checkout",
      "depends_on": "orders"
    },
    {
      "service": "notifications",
      "depends_on": "checkout"
    },
    {
      "service": "notifications",
      "depends_on": "orders"
    },
    {
      "service": "inventory",
      "depends_on": "stock-db"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "failed_service": "orders-db",
  "downstream": [
    {
      "service": "orders",
      "distance": 1
    },
    {
      "service": "report-worker",
      "distance": 1
    },
    {
      "service": "checkout",
      "distance": 2
    },
    {
      "service": "notifications",
      "distance": 2
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "failed_service": "db",
  "dependencies": [
    {
      "service": "db",
      "depends_on": "worker"
    },
    {
      "service": "api",
      "depends_on": "db"
    },
    {
      "service": "worker",
      "depends_on": "api"
    },
    {
      "service": "api",
      "depends_on": "db"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "failed_service": "db",
  "downstream": [
    {
      "service": "api",
      "distance": 1
    },
    {
      "service": "worker",
      "distance": 2
    }
  ]
}
```

## Da discutere al colloquio

Spiega come dipendenze opzionali e fallback attivi possono cambiare l'impatto previsto dal grafo.
