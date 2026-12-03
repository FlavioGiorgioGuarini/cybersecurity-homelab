# 022 · Restore Drill Freshness

Legge gli esiti delle prove di ripristino e restituisce l’ultimo esito e la validità temporale dell’ultimo successo per dataset.

**Ruolo** Security Resilience Analyst · [Implementazione Python](../packs/soc/projects.py#L591) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 22
python3 lab.py run 22 --edge
python3 lab.py sample 22 > esempio.json
python3 lab.py run 22 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "as_of": "2026-03-10T10:00:00Z",
  "max_age_hours": 168,
  "datasets": [
    "audit-trail",
    "ticket-archive",
    "app-catalog"
  ],
  "drills": [
    {
      "dataset": "ticket-archive",
      "time": "2026-03-01T10:00:00Z",
      "outcome": "success"
    },
    {
      "dataset": "audit-trail",
      "time": "2026-03-03T10:00:00Z",
      "outcome": "success"
    },
    {
      "dataset": "audit-trail",
      "time": "2026-03-09T10:00:00Z",
      "outcome": "failure"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "datasets": [
    {
      "dataset": "app-catalog",
      "state": "no_success_recorded",
      "last_success": null,
      "latest_outcome": null
    },
    {
      "dataset": "audit-trail",
      "state": "recent_success",
      "last_success": "2026-03-03T10:00:00Z",
      "latest_outcome": "failure"
    },
    {
      "dataset": "ticket-archive",
      "state": "stale_success",
      "last_success": "2026-03-01T10:00:00Z",
      "latest_outcome": "success"
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "as_of": "2026-03-10T10:00:00Z",
  "max_age_hours": 24,
  "datasets": [
    "audit-trail"
  ],
  "drills": [
    {
      "dataset": "audit-trail",
      "time": "2026-03-10T11:00:00Z",
      "outcome": "success"
    },
    {
      "dataset": "audit-trail",
      "time": "2026-03-10T09:00:00Z",
      "outcome": "failure"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "datasets": [
    {
      "dataset": "audit-trail",
      "state": "no_success_recorded",
      "last_success": null,
      "latest_outcome": "failure"
    }
  ]
}
```

## Da discutere al colloquio

Una prova riuscita resta un segnale parziale finché non si misura anche il recupero dei dati e dei servizi dipendenti.
