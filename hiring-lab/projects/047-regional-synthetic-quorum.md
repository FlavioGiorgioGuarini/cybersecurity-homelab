# 047 · Regional Synthetic Quorum

Verifica che il numero richiesto di regioni abbia una sonda sintetica positiva entro la finestra di freschezza.

**Ruolo** Site Reliability Engineer · [Implementazione Python](../packs/release/readiness.py#L95) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 47
python3 lab.py run 47 --edge
python3 lab.py sample 47 > esempio.json
python3 lab.py run 47 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "as_of": "2026-12-03T10:12:00Z",
  "freshness_seconds": 120,
  "regions": [
    "eu-south",
    "us-east",
    "ap-northeast"
  ],
  "min_healthy_regions": 2,
  "probes": [
    {
      "region": "eu-south",
      "at": "2026-12-03T11:11:00+01:00",
      "result": "PASS"
    },
    {
      "region": "ap-northeast",
      "at": "2026-12-03T10:10:00Z",
      "result": "PASS"
    },
    {
      "region": "us-east",
      "at": "2026-12-03T10:10:35Z",
      "result": "PASS"
    },
    {
      "region": "us-east",
      "at": "2026-12-03T10:11:05Z",
      "result": "FAIL"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "PASS",
  "healthy_regions": [
    "ap-northeast",
    "eu-south"
  ],
  "regions": {
    "ap-northeast": "PASS",
    "eu-south": "PASS",
    "us-east": "FAIL"
  }
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "as_of": "2026-12-03T10:12:00Z",
  "freshness_seconds": 120,
  "regions": [
    "eu-south",
    "us-east",
    "ap-northeast"
  ],
  "min_healthy_regions": 2,
  "probes": [
    {
      "region": "eu-south",
      "at": "2026-12-03T10:12:01Z",
      "result": "PASS"
    },
    {
      "region": "us-east",
      "at": "2026-12-03T10:09:59Z",
      "result": "PASS"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "BLOCK",
  "healthy_regions": [],
  "regions": {
    "ap-northeast": "MISSING",
    "eu-south": "FUTURE",
    "us-east": "STALE"
  }
}
```

## Da discutere al colloquio

Un quorum tollera un guasto regionale, mentre un servizio con requisiti locali può richiedere successo in ogni regione.
