# 070 · Request Latency Rollup

Aggrega durate e codici HTTP per rotta e restituisce percentili, richieste lente ed errori del server.

**Ruolo** Observability Engineer · [Implementazione Python](../packs/operations/reliability.py#L83) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 70
python3 lab.py run 70 --edge
python3 lab.py sample 70 > esempio.json
python3 lab.py run 70 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "slow_ms": 150,
  "requests": [
    {
      "route": "/orders",
      "duration_ms": 920,
      "status": 503
    },
    {
      "route": "/health",
      "duration_ms": 5,
      "status": 200
    },
    {
      "route": "/orders",
      "duration_ms": 22,
      "status": 201
    },
    {
      "route": "/orders",
      "duration_ms": 150,
      "status": 200
    },
    {
      "route": "/orders",
      "duration_ms": 14,
      "status": 400
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "routes": [
    {
      "route": "/health",
      "requests": 1,
      "p50_ms": 5,
      "p95_ms": 5,
      "over_threshold": 0,
      "http_5xx": 0
    },
    {
      "route": "/orders",
      "requests": 4,
      "p50_ms": 22,
      "p95_ms": 920,
      "over_threshold": 1,
      "http_5xx": 1
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "slow_ms": 250,
  "requests": [
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 20,
      "status": 200
    },
    {
      "route": "/reports",
      "duration_ms": 1800,
      "status": 504
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "routes": [
    {
      "route": "/reports",
      "requests": 20,
      "p50_ms": 20,
      "p95_ms": 20,
      "over_threshold": 1,
      "http_5xx": 1
    }
  ]
}
```

## Da discutere al colloquio

Spiega perché la media dei percentili calcolati per nodo non ricostruisce il percentile globale.
