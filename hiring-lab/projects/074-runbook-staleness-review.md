# 074 · Runbook Staleness Review

Individua le procedure operative da riesaminare usando l'età dell'ultima prova e soglie commisurate alla criticità.

**Ruolo** IT Operations Analyst · [Implementazione Python](../packs/operations/operations.py#L212) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 74
python3 lab.py run 74 --edge
python3 lab.py sample 74 > esempio.json
python3 lab.py run 74 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "as_of": "2026-06-30",
  "max_test_age_days": {
    "critical": 30,
    "standard": 90
  },
  "runbooks": [
    {
      "id": "rate-limit",
      "owner_team": "platform",
      "criticality": "critical",
      "last_tested": "2026-06-01"
    },
    {
      "id": "export-repair",
      "owner_team": "data-ops",
      "criticality": "standard",
      "last_tested": null
    },
    {
      "id": "payments-failover",
      "owner_team": "payments",
      "criticality": "critical",
      "last_tested": "2026-05-29"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "runbooks": [
    {
      "id": "export-repair",
      "owner_team": "data-ops",
      "age_days": null,
      "max_age_days": 90,
      "status": "untested"
    },
    {
      "id": "payments-failover",
      "owner_team": "payments",
      "age_days": 32,
      "max_age_days": 30,
      "status": "stale"
    },
    {
      "id": "rate-limit",
      "owner_team": "platform",
      "age_days": 29,
      "max_age_days": 30,
      "status": "current"
    }
  ],
  "needs_review": 2
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "as_of": "2026-06-30",
  "max_test_age_days": {
    "critical": 7
  },
  "runbooks": [
    {
      "id": "switch-over",
      "owner_team": "network",
      "criticality": "critical",
      "last_tested": "2026-07-01"
    },
    {
      "id": "account-recovery",
      "owner_team": "service-desk",
      "criticality": "critical",
      "last_tested": "2026-06-23"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "runbooks": [
    {
      "id": "account-recovery",
      "owner_team": "service-desk",
      "age_days": 7,
      "max_age_days": 7,
      "status": "current"
    },
    {
      "id": "switch-over",
      "owner_team": "network",
      "age_days": -1,
      "max_age_days": 7,
      "status": "future_test"
    }
  ],
  "needs_review": 1
}
```

## Da discutere al colloquio

Spiega quando una modifica al servizio dovrebbe anticipare una nuova prova rispetto alla scadenza.
