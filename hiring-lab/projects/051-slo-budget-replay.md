# 051 · SLO Budget Replay

Ricalcola disponibilità e budget degli errori da contatori di richieste e da una finestra temporale con obiettivo esplicito.

**Ruolo** Site Reliability Engineer · [Implementazione Python](../packs/operations/reliability.py#L7) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 51
python3 lab.py run 51 --edge
python3 lab.py sample 51 > esempio.json
python3 lab.py run 51 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "from": "2026-03-10T00:00:00Z",
  "until": "2026-03-10T00:30:00Z",
  "target_bps": 9990,
  "buckets": [
    {
      "at": "2026-03-09T23:59:00Z",
      "requests": 10,
      "errors": 10
    },
    {
      "at": "2026-03-10T00:00:00Z",
      "requests": 100000,
      "errors": 20
    },
    {
      "at": "2026-03-10T00:05:00Z",
      "requests": 3,
      "errors": 2
    },
    {
      "at": "2026-03-10T00:10:00Z",
      "requests": 0,
      "errors": 0
    },
    {
      "at": "2026-03-10T00:20:00Z",
      "requests": 10000,
      "errors": 80
    },
    {
      "at": "2026-03-10T00:30:00Z",
      "requests": 12,
      "errors": 12
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "from": "2026-03-10T00:00:00Z",
  "until": "2026-03-10T00:30:00Z",
  "target_bps": 9990,
  "buckets_in_window": 4,
  "zero_traffic_buckets": 1,
  "requests": 110003,
  "errors": 102,
  "available_bps": 9991,
  "allowed_errors": 110,
  "remaining_errors": 8,
  "meets_target": true
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "from": "2026-03-10T06:00:00+01:00",
  "until": "2026-03-10T06:30:00+01:00",
  "target_bps": 9990,
  "buckets": [
    {
      "at": "2026-03-10T05:05:00Z",
      "requests": 0,
      "errors": 0
    },
    {
      "at": "2026-03-10T05:30:00Z",
      "requests": 5,
      "errors": 5
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "from": "2026-03-10T05:00:00Z",
  "until": "2026-03-10T05:30:00Z",
  "target_bps": 9990,
  "buckets_in_window": 1,
  "zero_traffic_buckets": 1,
  "requests": 0,
  "errors": 0,
  "available_bps": null,
  "allowed_errors": 0,
  "remaining_errors": 0,
  "meets_target": null
}
```

## Da discutere al colloquio

Discuti come la ponderazione per traffico, il limite finale escluso e l'arrotondamento del budget incidono sul risultato.
