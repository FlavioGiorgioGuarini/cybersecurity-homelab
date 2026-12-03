# 008 · Host Heartbeat Coverage

Confronta l’ultimo segnale per host con l’inventario atteso e restituisce gli stati di copertura e i timestamp futuri.

**Ruolo** Security Monitoring Analyst · [Implementazione Python](../packs/soc/projects.py#L264) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 8
python3 lab.py run 8 --edge
python3 lab.py sample 8 > esempio.json
python3 lab.py run 8 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "as_of": "2026-03-10T09:30:00Z",
  "max_gap_seconds": 300,
  "expected_hosts": [
    "lab-gateway",
    "lab-data",
    "lab-jump"
  ],
  "heartbeats": [
    {
      "host": "lab-gateway",
      "time": "2026-03-10T10:27:00+01:00"
    },
    {
      "host": "lab-data",
      "time": "2026-03-10T09:22:00Z"
    },
    {
      "host": "decommissioned-lab",
      "time": "2026-03-10T09:25:00Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "hosts": [
    {
      "host": "lab-data",
      "state": "stale",
      "age_seconds": 480.0
    },
    {
      "host": "lab-gateway",
      "state": "current",
      "age_seconds": 180.0
    },
    {
      "host": "lab-jump",
      "state": "missing",
      "age_seconds": null
    }
  ],
  "future_heartbeat_hosts": []
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "as_of": "2026-03-10T09:30:00Z",
  "max_gap_seconds": 300,
  "expected_hosts": [
    "lab-gateway"
  ],
  "heartbeats": [
    {
      "host": "lab-gateway",
      "time": "2026-03-10T09:34:00Z"
    },
    {
      "host": "lab-gateway",
      "time": "2026-03-10T09:25:00Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "hosts": [
    {
      "host": "lab-gateway",
      "state": "current",
      "age_seconds": 300.0
    }
  ],
  "future_heartbeat_hosts": [
    "lab-gateway"
  ]
}
```

## Da discutere al colloquio

La soglia dipende dalla frequenza attesa degli agenti e gli orologi fuori sincronia possono simulare ritardi di telemetria.
