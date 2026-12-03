# 018 · Repeat Alert Grouping

Raggruppa gli alert che condividono regola ed entità entro un intervallo configurabile e conserva gli identificativi originali.

**Ruolo** SOC Analyst · [Implementazione Python](../packs/soc/projects.py#L485) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 18
python3 lab.py run 18 --edge
python3 lab.py sample 18 > esempio.json
python3 lab.py run 18 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "gap_seconds": 60,
  "alerts": [
    {
      "id": "AL-3",
      "rule": "heartbeat-timeout",
      "entity": "lab-auth",
      "time": "2026-03-10T09:03:00Z"
    },
    {
      "id": "AL-2",
      "rule": "heartbeat-timeout",
      "entity": "lab-auth",
      "time": "2026-03-10T09:01:00Z"
    },
    {
      "id": "AL-1",
      "rule": "heartbeat-timeout",
      "entity": "lab-auth",
      "time": "2026-03-10T09:00:00Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "input_count": 3,
  "group_count": 2,
  "groups": [
    {
      "rule": "heartbeat-timeout",
      "entity": "lab-auth",
      "first_seen": "2026-03-10T09:00:00Z",
      "last_seen": "2026-03-10T09:01:00Z",
      "alert_ids": [
        "AL-1",
        "AL-2"
      ]
    },
    {
      "rule": "heartbeat-timeout",
      "entity": "lab-auth",
      "first_seen": "2026-03-10T09:03:00Z",
      "last_seen": "2026-03-10T09:03:00Z",
      "alert_ids": [
        "AL-3"
      ]
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "gap_seconds": 60,
  "alerts": [
    {
      "id": "AL-4",
      "rule": "heartbeat-timeout",
      "entity": "lab-auth",
      "time": "2026-03-10T09:00:00Z"
    },
    {
      "id": "AL-5",
      "rule": "heartbeat-timeout",
      "entity": "lab-mail",
      "time": "2026-03-10T09:00:01Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "input_count": 2,
  "group_count": 2,
  "groups": [
    {
      "rule": "heartbeat-timeout",
      "entity": "lab-auth",
      "first_seen": "2026-03-10T09:00:00Z",
      "last_seen": "2026-03-10T09:00:00Z",
      "alert_ids": [
        "AL-4"
      ]
    },
    {
      "rule": "heartbeat-timeout",
      "entity": "lab-mail",
      "first_seen": "2026-03-10T09:00:01Z",
      "last_seen": "2026-03-10T09:00:01Z",
      "alert_ids": [
        "AL-5"
      ]
    }
  ]
}
```

## Da discutere al colloquio

Una finestra mobile riduce gli alert ripetuti, ma può tenere aperto a lungo un gruppo se il segnale continua.
