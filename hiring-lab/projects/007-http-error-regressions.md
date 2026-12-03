# 007 · HTTP Error Regressions

Confronta le proporzioni di risposte HTTP 5xx in due finestre e restituisce le rotte peggiorate e quelle con pochi dati.

**Ruolo** Security Monitoring Analyst · [Implementazione Python](../packs/soc/projects.py#L231) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 7
python3 lab.py run 7 --edge
python3 lab.py sample 7 > esempio.json
python3 lab.py run 7 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "min_requests": 3,
  "increase_percentage_points": 30,
  "baseline": [
    {
      "route": "/reports",
      "status": 200
    },
    {
      "route": "/reports",
      "status": 200
    },
    {
      "route": "/reports",
      "status": 200
    },
    {
      "route": "/reports",
      "status": 503
    }
  ],
  "current": [
    {
      "route": "/reports",
      "status": 200
    },
    {
      "route": "/reports",
      "status": 500
    },
    {
      "route": "/reports",
      "status": 503
    },
    {
      "route": "/reports",
      "status": 502
    },
    {
      "route": "/new-reports",
      "status": 503
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "findings": [
    {
      "route": "/reports",
      "baseline_5xx_percent": 25.0,
      "current_5xx_percent": 75.0,
      "increase_percentage_points": 50.0
    }
  ],
  "insufficient_routes": [
    "/new-reports"
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "min_requests": 2,
  "increase_percentage_points": 25,
  "baseline": [
    {
      "route": "/status",
      "status": 200
    },
    {
      "route": "/status",
      "status": 204
    },
    {
      "route": "/status",
      "status": 500
    },
    {
      "route": "/status",
      "status": 502
    }
  ],
  "current": [
    {
      "route": "/status",
      "status": 400
    },
    {
      "route": "/status",
      "status": 404
    },
    {
      "route": "/status",
      "status": 429
    },
    {
      "route": "/status",
      "status": 503
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "findings": [],
  "insufficient_routes": []
}
```

## Da discutere al colloquio

Una regressione nei 5xx segnala un problema da verificare e l’analista deve controllare se distribuzione del traffico o rilascio sono cambiati tra le finestre.
