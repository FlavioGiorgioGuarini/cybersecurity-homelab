# 062 · Consumer Backlog Forecast

Stima il tempo necessario per raggiungere la soglia di arretrato usando il ritmo di arrivo ed elaborazione.

**Ruolo** Data Platform Engineer · [Implementazione Python](../packs/operations/operations.py#L71) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 62
python3 lab.py run 62 --edge
python3 lab.py sample 62 > esempio.json
python3 lab.py run 62 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "target_records": 100,
  "consumers": [
    {
      "name": "event-index",
      "backlog_records": 1240,
      "processed_per_minute": 260,
      "arriving_per_minute": 150
    },
    {
      "name": "mail-queue",
      "backlog_records": 800,
      "processed_per_minute": 40,
      "arriving_per_minute": 50
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "consumers": [
    {
      "name": "event-index",
      "net_drain_per_minute": 110,
      "minutes_to_target": 11,
      "status": "draining"
    },
    {
      "name": "mail-queue",
      "net_drain_per_minute": -10,
      "minutes_to_target": null,
      "status": "growing"
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "target_records": 100,
  "consumers": [
    {
      "name": "ingest",
      "backlog_records": 499,
      "processed_per_minute": 80,
      "arriving_per_minute": 80
    },
    {
      "name": "audit",
      "backlog_records": 100,
      "processed_per_minute": 60,
      "arriving_per_minute": 70
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "consumers": [
    {
      "name": "audit",
      "net_drain_per_minute": -10,
      "minutes_to_target": 0,
      "status": "at_target"
    },
    {
      "name": "ingest",
      "net_drain_per_minute": 0,
      "minutes_to_target": null,
      "status": "stalled"
    }
  ]
}
```

## Da discutere al colloquio

Spiega quando le velocità medie diventano inaffidabili a causa di picchi o cambi di capacità.
