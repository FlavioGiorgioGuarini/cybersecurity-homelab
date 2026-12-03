# 034 · Blue Green Traffic Rehearsal

Simula i pesi di traffico tra versione stabile e candidata e segnala salti, pesi incoerenti e backend non pronti.

**Ruolo** Platform Engineer · [Implementazione Python](../packs/release/evidence.py#L286) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 34
python3 lab.py run 34 --edge
python3 lab.py sample 34 > esempio.json
python3 lab.py run 34 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "max_step_pct": 25,
  "ready_backends": [
    "stable",
    "candidate"
  ],
  "stages": [
    {
      "name": "pilot",
      "stable_pct": 75,
      "candidate_pct": 25
    },
    {
      "name": "half",
      "stable_pct": 50,
      "candidate_pct": 50
    },
    {
      "name": "regional",
      "stable_pct": 25,
      "candidate_pct": 75
    },
    {
      "name": "full",
      "stable_pct": 0,
      "candidate_pct": 100
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "PASS",
  "violations": [],
  "final_candidate_pct": 100
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "max_step_pct": 25,
  "ready_backends": [
    "stable"
  ],
  "stages": [
    {
      "name": "pilot",
      "stable_pct": 80,
      "candidate_pct": 20
    },
    {
      "name": "regional",
      "stable_pct": 30,
      "candidate_pct": 80
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "BLOCK",
  "violations": [
    {
      "stage": "pilot",
      "reason": "candidate_backend_not_ready"
    },
    {
      "stage": "regional",
      "reason": "weights_must_sum_to_100"
    },
    {
      "stage": "regional",
      "reason": "candidate_step_too_large"
    },
    {
      "stage": "regional",
      "reason": "candidate_backend_not_ready"
    },
    {
      "stage": "regional",
      "reason": "candidate_share_must_finish_at_100"
    }
  ],
  "final_candidate_pct": 80
}
```

## Da discutere al colloquio

La simulazione usa uno snapshot di readiness e va rieseguita con dati freschi prima del cambio di traffico.
