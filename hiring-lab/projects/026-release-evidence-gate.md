# 026 · Release Evidence Gate

Collega build Jenkins, risultati JUnit, rollout OpenShift e misure canary allo stesso digest per decidere se promuoverlo.

**Ruolo** Release Engineer · [Implementazione Python](../packs/release/evidence.py#L20) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 26
python3 lab.py run 26 --edge
python3 lab.py sample 26 > esempio.json
python3 lab.py run 26 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "candidate_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f",
  "policy": {
    "namespace": "checkout-preprod",
    "min_tests": 120,
    "min_canary_requests": 1000,
    "max_canary_error_bps": 50,
    "max_canary_p95_ms": 250
  },
  "jenkins": {
    "build_id": "checkout-main-842",
    "result": "SUCCESS",
    "artifact_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f"
  },
  "junit": {
    "build_id": "checkout-main-842",
    "artifact_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f",
    "tests": 128,
    "failures": 0,
    "errors": 0,
    "skipped": 4
  },
  "rollout": {
    "namespace": "checkout-preprod",
    "artifact_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f",
    "generation": 19,
    "observed_generation": 19,
    "desired_replicas": 3,
    "updated_replicas": 3,
    "available_replicas": 3,
    "condition": "AVAILABLE"
  },
  "canary": {
    "artifact_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f",
    "requests": 1600,
    "errors": 4,
    "p95_ms": 211
  }
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "PASS",
  "candidate_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f",
  "blockers": []
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "candidate_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f",
  "policy": {
    "namespace": "checkout-preprod",
    "min_tests": 120,
    "min_canary_requests": 1000,
    "max_canary_error_bps": 50,
    "max_canary_p95_ms": 250
  },
  "jenkins": {
    "build_id": "checkout-main-842",
    "result": "SUCCESS",
    "artifact_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f"
  },
  "junit": {
    "build_id": "checkout-main-841",
    "artifact_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f",
    "tests": 128,
    "failures": 0,
    "errors": 0,
    "skipped": 4
  },
  "rollout": {
    "namespace": "checkout-preprod",
    "artifact_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f",
    "generation": 19,
    "observed_generation": 18,
    "desired_replicas": 3,
    "updated_replicas": 3,
    "available_replicas": 3,
    "condition": "AVAILABLE"
  }
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "BLOCK",
  "candidate_digest": "sha256:a8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41fa8c9d41f",
  "blockers": [
    "junit_build_unverified",
    "rollout_generation_unobserved",
    "canary_missing"
  ]
}
```

## Da discutere al colloquio

Il digest lega gli output allo stesso artefatto, mentre la fiducia nella provenienza delle evidenze dipende dai sistemi che le raccolgono.
