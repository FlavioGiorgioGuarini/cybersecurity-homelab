# 037 · Surge Capacity Audit

Calcola quante repliche aggiuntive entrano sui nodi eleggibili a partire da CPU e memoria residue per nodo.

**Ruolo** Platform Engineer · [Implementazione Python](../packs/release/platform.py#L79) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 37
python3 lab.py run 37 --edge
python3 lab.py sample 37 > esempio.json
python3 lab.py run 37 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "pod_request": {
    "cpu_m": 600,
    "memory_mib": 512
  },
  "required_surge_replicas": 3,
  "nodes": [
    {
      "node": "worker-a",
      "eligible": true,
      "free_cpu_m": 1800,
      "free_memory_mib": 1100
    },
    {
      "node": "worker-b",
      "eligible": true,
      "free_cpu_m": 1000,
      "free_memory_mib": 3000
    },
    {
      "node": "worker-c",
      "eligible": false,
      "free_cpu_m": 6000,
      "free_memory_mib": 10000
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "PASS",
  "replica_slots": 3,
  "shortfall": 0,
  "slots_by_node": {
    "worker-a": 2,
    "worker-b": 1
  },
  "ineligible_nodes": [
    "worker-c"
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "pod_request": {
    "cpu_m": 600,
    "memory_mib": 512
  },
  "required_surge_replicas": 1,
  "nodes": [
    {
      "node": "worker-a",
      "eligible": true,
      "free_cpu_m": 1000,
      "free_memory_mib": 256
    },
    {
      "node": "worker-b",
      "eligible": true,
      "free_cpu_m": 400,
      "free_memory_mib": 1900
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "BLOCK",
  "replica_slots": 0,
  "shortfall": 1,
  "slots_by_node": {
    "worker-a": 0,
    "worker-b": 0
  },
  "ineligible_nodes": []
}
```

## Da discutere al colloquio

La stima tratta le repliche come identiche e richiede che gli altri vincoli di scheduling siano già inclusi nell'eleggibilità dei nodi.
