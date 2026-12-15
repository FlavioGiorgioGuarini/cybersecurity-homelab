# 036 · OpenShift Rollout Triage

Legge repliche, generazione osservata e motivi dei pod di uno snapshot OpenShift per classificare lo stato del rollout.

**Ruolo** Platform Engineer · [Implementazione Python](../packs/release/platform.py#L49) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 36
python3 lab.py run 36 --edge
python3 lab.py sample 36 > esempio.json
python3 lab.py run 36 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "deployment": {
    "desired_replicas": 4,
    "updated_replicas": 4,
    "available_replicas": 2,
    "generation": 27,
    "observed_generation": 27,
    "progress_deadline_exceeded": false,
    "replicas": 4
  },
  "candidate_pods": [
    {
      "pod": "catalog-q2h4g",
      "reason": "ImagePullBackOff"
    },
    {
      "pod": "catalog-df924",
      "reason": "Unschedulable"
    },
    {
      "pod": "catalog-hrt60",
      "reason": "Running"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "status": "INVESTIGATE_PODS",
  "missing_updated_replicas": 0,
  "missing_available_replicas": 2,
  "pod_reason_counts": {
    "ImagePullBackOff": 1,
    "Unschedulable": 1
  }
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "deployment": {
    "desired_replicas": 4,
    "updated_replicas": 4,
    "available_replicas": 4,
    "generation": 27,
    "observed_generation": 26,
    "progress_deadline_exceeded": false,
    "replicas": 4
  },
  "candidate_pods": []
}
```

</details>

**Risultato atteso**

```json
{
  "status": "AWAITING_CONTROLLER",
  "missing_updated_replicas": 0,
  "missing_available_replicas": 0,
  "pod_reason_counts": {}
}
```

## Da discutere al colloquio

I motivi aggregati dei pod restringono la diagnosi, mentre la causa completa richiede gli eventi e i log originali.
