# 050 · Incident Timeline Reconstruction

Ordina gli eventi di un incidente e calcola durata d'impatto, tempo di rilevamento e tempo di presa in carico.

**Ruolo** Site Reliability Engineer · [Implementazione Python](../packs/release/readiness.py#L218) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 50
python3 lab.py run 50 --edge
python3 lab.py sample 50 > esempio.json
python3 lab.py run 50 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "as_of": "2026-12-03T10:30:00Z",
  "events": [
    {
      "event": "recovered",
      "at": "2026-12-03T11:20:00+01:00"
    },
    {
      "event": "detected",
      "at": "2026-12-03T10:02:30Z"
    },
    {
      "event": "impact_started",
      "at": "2026-12-03T11:00:00+01:00"
    },
    {
      "event": "acknowledged",
      "at": "2026-12-03T10:03:15Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "status": "RECOVERED",
  "impact_seconds": 1200.0,
  "detection_offset_seconds": 150.0,
  "acknowledgement_seconds": 45.0,
  "timeline": [
    {
      "event": "impact_started",
      "at": "2026-12-03T10:00:00Z"
    },
    {
      "event": "detected",
      "at": "2026-12-03T10:02:30Z"
    },
    {
      "event": "acknowledged",
      "at": "2026-12-03T10:03:15Z"
    },
    {
      "event": "recovered",
      "at": "2026-12-03T10:20:00Z"
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "as_of": "2026-12-03T10:06:00Z",
  "events": [
    {
      "event": "impact_started",
      "at": "2026-12-03T10:00:00Z"
    },
    {
      "event": "detected",
      "at": "2026-12-03T09:59:30Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "status": "ONGOING",
  "impact_seconds": 360.0,
  "detection_offset_seconds": -30.0,
  "acknowledgement_seconds": null,
  "timeline": [
    {
      "event": "detected",
      "at": "2026-12-03T09:59:30Z"
    },
    {
      "event": "impact_started",
      "at": "2026-12-03T10:00:00Z"
    }
  ]
}
```

## Da discutere al colloquio

Una rilevazione anticipata produce uno scarto negativo rispetto all'inizio dell'impatto, utile per riconoscere gli alert preventivi.
