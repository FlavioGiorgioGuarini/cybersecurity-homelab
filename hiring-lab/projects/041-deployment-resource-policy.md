# 041 · Deployment Resource Policy

Verifica richieste e limiti dei container e calcola le risorse dichiarate da tutte le repliche rispetto al budget.

**Ruolo** Platform Engineer · [Implementazione Python](../packs/release/platform.py#L208) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 41
python3 lab.py run 41 --edge
python3 lab.py sample 41 > esempio.json
python3 lab.py run 41 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "replicas": 3,
  "allocation_budget": {
    "cpu_m": 1200,
    "memory_mib": 1024
  },
  "containers": [
    {
      "container": "checkout",
      "request": {
        "cpu_m": 300,
        "memory_mib": 256
      },
      "limit": {
        "cpu_m": 600,
        "memory_mib": 512
      }
    },
    {
      "container": "proxy",
      "request": {
        "cpu_m": 100,
        "memory_mib": 64
      },
      "limit": {
        "cpu_m": 200,
        "memory_mib": 128
      }
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "PASS",
  "total_declared_request": {
    "cpu_m": 1200,
    "memory_mib": 960
  },
  "over_budget": [],
  "violations": []
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "replicas": 2,
  "allocation_budget": {
    "cpu_m": 900,
    "memory_mib": 1024
  },
  "containers": [
    {
      "container": "checkout",
      "request": {
        "cpu_m": 500
      },
      "limit": {
        "cpu_m": 450,
        "memory_mib": 512
      }
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "BLOCK",
  "total_declared_request": {
    "cpu_m": 1000,
    "memory_mib": 0
  },
  "over_budget": [
    "cpu_m"
  ],
  "violations": [
    {
      "container": "checkout",
      "resource": "cpu_m",
      "cause": "limit_below_request"
    },
    {
      "container": "checkout",
      "resource": "memory_mib",
      "cause": "request_missing"
    }
  ]
}
```

## Da discutere al colloquio

Il budget riguarda le richieste dichiarate e non predice la memoria effettiva sotto carico.
