# 060 · Batch Deadline Planner

Trasforma durate e dipendenze di attività batch in un calendario, un percorso critico e un margine sulla scadenza.

**Ruolo** Data Platform Engineer · [Implementazione Python](../packs/operations/data.py#L155) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 60
python3 lab.py run 60 --edge
python3 lab.py sample 60 > esempio.json
python3 lab.py run 60 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "deadline_minute": 45,
  "jobs": [
    {
      "id": "publish",
      "duration_minutes": 5,
      "depends_on": [
        "validate",
        "aggregate"
      ]
    },
    {
      "id": "aggregate",
      "duration_minutes": 24,
      "depends_on": [
        "extract"
      ]
    },
    {
      "id": "extract",
      "duration_minutes": 12,
      "depends_on": []
    },
    {
      "id": "validate",
      "duration_minutes": 8,
      "depends_on": [
        "extract"
      ]
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "schedule": [
    {
      "id": "extract",
      "start_minute": 0,
      "finish_minute": 12
    },
    {
      "id": "aggregate",
      "start_minute": 12,
      "finish_minute": 36
    },
    {
      "id": "validate",
      "start_minute": 12,
      "finish_minute": 20
    },
    {
      "id": "publish",
      "start_minute": 36,
      "finish_minute": 41
    }
  ],
  "critical_path": [
    "extract",
    "aggregate",
    "publish"
  ],
  "finish_minute": 41,
  "deadline_slack_minutes": 4,
  "blocked": []
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "deadline_minute": 45,
  "jobs": [
    {
      "id": "source",
      "duration_minutes": 6,
      "depends_on": [
        "validate"
      ]
    },
    {
      "id": "validate",
      "duration_minutes": 3,
      "depends_on": [
        "source"
      ]
    },
    {
      "id": "publish",
      "duration_minutes": 4,
      "depends_on": [
        "validate"
      ]
    },
    {
      "id": "audit",
      "release_minute": 10,
      "duration_minutes": 5,
      "depends_on": []
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "schedule": [
    {
      "id": "audit",
      "start_minute": 10,
      "finish_minute": 15
    }
  ],
  "critical_path": [],
  "finish_minute": null,
  "deadline_slack_minutes": null,
  "blocked": [
    "publish",
    "source",
    "validate"
  ]
}
```

## Da discutere al colloquio

Spiega come un limite di worker può spostare la fine rispetto al piano a parallelismo illimitato.
