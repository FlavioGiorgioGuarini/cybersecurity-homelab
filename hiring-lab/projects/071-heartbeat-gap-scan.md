# 071 · Heartbeat Gap Scan

Confronta gli heartbeat registrati con la cadenza attesa e restituisce intervalli mancanti ed eventi fuori griglia.

**Ruolo** Systems Operations Engineer · [Implementazione Python](../packs/operations/reliability.py#L102) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 71
python3 lab.py run 71 --edge
python3 lab.py sample 71 > esempio.json
python3 lab.py run 71 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "from": "2026-03-10T00:00:00Z",
  "until": "2026-03-10T00:30:00Z",
  "interval_seconds": 300,
  "observed": [
    "2026-03-10T00:20:00Z",
    "2026-03-10T00:00:00Z",
    "2026-03-10T00:05:00Z",
    "2026-03-10T00:05:00Z",
    "2026-03-10T00:07:45Z",
    "2026-03-10T00:25:00Z",
    "2026-03-10T00:30:00Z"
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "expected": 6,
  "observed": 4,
  "off_schedule": 1,
  "gaps": [
    {
      "from": "2026-03-10T00:10:00Z",
      "until": "2026-03-10T00:20:00Z",
      "missed": 2
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "from": "2026-03-10T04:30:00Z",
  "until": "2026-03-10T04:45:00Z",
  "interval_seconds": 300,
  "observed": [
    "2026-03-10T04:29:00Z"
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "expected": 3,
  "observed": 0,
  "off_schedule": 0,
  "gaps": [
    {
      "from": "2026-03-10T04:30:00Z",
      "until": "2026-03-10T04:45:00Z",
      "missed": 3
    }
  ]
}
```

## Da discutere al colloquio

Spiega quando una tolleranza intorno all'istante atteso assorbirebbe il jitter senza coprire un'interruzione.
