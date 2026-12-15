# 001 · Authentication Incident Timeline

Correla gli esiti di autenticazione in una finestra configurabile e restituisce una cronologia con il numero di sorgenti e account distinti.

**Ruolo** SOC Analyst · [Implementazione Python](../packs/soc/projects.py#L43) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 1
python3 lab.py run 1 --edge
python3 lab.py sample 1 > esempio.json
python3 lab.py run 1 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "window_seconds": 300,
  "min_failures": 3,
  "events": [
    {
      "id": "A05",
      "time": "2026-03-10T09:05:00Z",
      "account": "lab.alfa",
      "source": "192.0.2.21",
      "outcome": "success"
    },
    {
      "id": "A03",
      "time": "2026-03-10T09:03:00Z",
      "account": "lab.beta",
      "source": "192.0.2.21",
      "outcome": "failure"
    },
    {
      "id": "A02",
      "time": "2026-03-10T09:02:00Z",
      "account": "lab.alfa",
      "source": "198.51.100.10",
      "outcome": "failure"
    },
    {
      "id": "A01",
      "time": "2026-03-10T09:00:00Z",
      "account": "lab.alfa",
      "source": "192.0.2.21",
      "outcome": "failure"
    },
    {
      "id": "A04",
      "time": "2026-03-10T09:04:00Z",
      "account": "lab.gamma",
      "source": "203.0.113.8",
      "outcome": "failure"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "window_seconds": 300,
  "min_failures": 3,
  "successes_reviewed": 1,
  "correlations": [
    {
      "success_id": "A05",
      "success_time": "2026-03-10T09:05:00Z",
      "account": "lab.alfa",
      "source": "192.0.2.21",
      "first_failure_time": "2026-03-10T09:00:00Z",
      "failure_ids": [
        "A01",
        "A02",
        "A03"
      ],
      "distinct_failure_sources": 2,
      "distinct_failure_accounts": 2
    }
  ],
  "observed": "preceding_failures_share_account_or_source",
  "compromise_assessment": "undetermined_from_authentication_events"
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "window_seconds": 60,
  "min_failures": 2,
  "events": [
    {
      "id": "B03",
      "time": "2026-03-10T09:06:00Z",
      "account": "lab.alfa",
      "source": "192.0.2.21",
      "outcome": "success"
    },
    {
      "id": "B01",
      "time": "2026-03-10T09:04:59Z",
      "account": "lab.alfa",
      "source": "192.0.2.21",
      "outcome": "failure"
    },
    {
      "id": "B02",
      "time": "2026-03-10T09:05:00Z",
      "account": "lab.alfa",
      "source": "192.0.2.21",
      "outcome": "failure"
    },
    {
      "id": "B04",
      "time": "2026-03-10T09:06:00Z",
      "account": "lab.alfa",
      "source": "192.0.2.21",
      "outcome": "failure"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "window_seconds": 60,
  "min_failures": 2,
  "successes_reviewed": 1,
  "correlations": [],
  "observed": "no_success_met_threshold",
  "compromise_assessment": "undetermined_from_authentication_events"
}
```

## Da discutere al colloquio

Una sorgente condivisa da più utenti può generare correlazioni legittime e la stessa marca temporale non permette di stabilire quale evento sia avvenuto per primo.
