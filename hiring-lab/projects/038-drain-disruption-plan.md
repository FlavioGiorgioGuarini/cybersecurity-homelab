# 038 · Drain Disruption Plan

Confronta le repliche pronte coinvolte in un drain simultaneo con le interruzioni autorizzate per workload.

**Ruolo** Platform Engineer · [Implementazione Python](../packs/release/platform.py#L104) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 38
python3 lab.py run 38 --edge
python3 lab.py sample 38 > esempio.json
python3 lab.py run 38 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "drain_nodes": [
    "worker-a",
    "worker-b"
  ],
  "budgets": [
    {
      "workload": "checkout",
      "disruptions_allowed": 1
    },
    {
      "workload": "catalog",
      "disruptions_allowed": 1
    }
  ],
  "pods": [
    {
      "pod": "checkout-a",
      "workload": "checkout",
      "node": "worker-a",
      "ready": true
    },
    {
      "pod": "checkout-b",
      "workload": "checkout",
      "node": "worker-b",
      "ready": true
    },
    {
      "pod": "checkout-c",
      "workload": "checkout",
      "node": "worker-c",
      "ready": true
    },
    {
      "pod": "catalog-b",
      "workload": "catalog",
      "node": "worker-b",
      "ready": true
    },
    {
      "pod": "catalog-a",
      "workload": "catalog",
      "node": "worker-a",
      "ready": false
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "BLOCK",
  "disruptions_by_workload": {
    "catalog": 1,
    "checkout": 2
  },
  "unready_pods_on_drain_nodes": [
    "catalog-a"
  ],
  "blockers": [
    {
      "workload": "checkout",
      "additional_disruptions": 2,
      "allowed": 1
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "drain_nodes": [
    "worker-b"
  ],
  "budgets": [],
  "pods": [
    {
      "pod": "catalog-b",
      "workload": "catalog",
      "node": "worker-b",
      "ready": true
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "BLOCK",
  "disruptions_by_workload": {
    "catalog": 1
  },
  "unready_pods_on_drain_nodes": [],
  "blockers": [
    {
      "workload": "catalog",
      "additional_disruptions": 1,
      "allowed": null
    }
  ]
}
```

## Da discutere al colloquio

Le interruzioni autorizzate derivano da uno snapshot e possono cambiare prima del drain effettivo.
