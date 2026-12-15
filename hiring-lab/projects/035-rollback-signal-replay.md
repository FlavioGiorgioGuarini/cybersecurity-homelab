# 035 · Rollback Signal Replay

Rigioca la serie di errori e latenza per individuare il primo istante in cui una regola di rollback sarebbe scattata.

**Ruolo** Site Reliability Engineer · [Implementazione Python](../packs/release/platform.py#L10) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 35
python3 lab.py run 35 --edge
python3 lab.py sample 35 > esempio.json
python3 lab.py run 35 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "consecutive_breaches": 2,
  "min_requests": 100,
  "max_gap_seconds": 85,
  "max_error_bps": 100,
  "max_p95_ms": 250,
  "samples": [
    {
      "at": "2026-12-03T10:03:00Z",
      "requests": 1000,
      "errors": 3,
      "p95_ms": 210
    },
    {
      "at": "2026-12-03T10:02:00Z",
      "requests": 1000,
      "errors": 8,
      "p95_ms": 260
    },
    {
      "at": "2026-12-03T10:01:00Z",
      "requests": 1000,
      "errors": 18,
      "p95_ms": 210
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "ROLLBACK",
  "triggered_at": "2026-12-03T10:02:00Z",
  "evaluated_samples": 3,
  "current_breach_streak": 0
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "consecutive_breaches": 2,
  "min_requests": 100,
  "max_gap_seconds": 85,
  "max_error_bps": 100,
  "max_p95_ms": 250,
  "samples": [
    {
      "at": "2026-12-03T10:01:00Z",
      "requests": 100,
      "errors": 2,
      "p95_ms": 210
    },
    {
      "at": "2026-12-03T10:02:00Z",
      "requests": 10,
      "errors": 2,
      "p95_ms": 810
    },
    {
      "at": "2026-12-03T10:03:00Z",
      "requests": 100,
      "errors": 1,
      "p95_ms": 270
    },
    {
      "at": "2026-12-03T10:05:00Z",
      "requests": 100,
      "errors": 1,
      "p95_ms": 270
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "MONITOR",
  "triggered_at": null,
  "evaluated_samples": 3,
  "current_breach_streak": 1
}
```

## Da discutere al colloquio

Richiedere più campioni anomali riduce la sensibilità ai picchi brevi e ritarda il rilevamento delle regressioni persistenti.
