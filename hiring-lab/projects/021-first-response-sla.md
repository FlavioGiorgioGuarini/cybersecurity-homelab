# 021 · First Response SLA

Confronta l’apertura e la prima risposta dei ticket con le scadenze per priorità e restituisce lo stato al momento del report.

**Ruolo** SOC Operations Analyst · [Implementazione Python](../packs/soc/projects.py#L572) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 21
python3 lab.py run 21 --edge
python3 lab.py sample 21 > esempio.json
python3 lab.py run 21 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "as_of": "2026-03-10T10:00:00Z",
  "targets_minutes": {
    "P1": 15,
    "P2": 60
  },
  "tickets": [
    {
      "id": "SOC-04",
      "priority": "P2",
      "opened_at": "2026-03-10T09:45:00Z"
    },
    {
      "id": "SOC-03",
      "priority": "P1",
      "opened_at": "2026-03-10T09:42:00Z"
    },
    {
      "id": "SOC-02",
      "priority": "P1",
      "opened_at": "2026-03-10T09:20:00Z",
      "responded_at": "2026-03-10T09:37:00Z"
    },
    {
      "id": "SOC-01",
      "priority": "P1",
      "opened_at": "2026-03-10T09:00:00Z",
      "responded_at": "2026-03-10T09:15:00Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "tickets": [
    {
      "id": "SOC-01",
      "deadline": "2026-03-10T09:15:00Z",
      "state": "responded_on_time"
    },
    {
      "id": "SOC-02",
      "deadline": "2026-03-10T09:35:00Z",
      "state": "responded_late"
    },
    {
      "id": "SOC-03",
      "deadline": "2026-03-10T09:57:00Z",
      "state": "breached"
    },
    {
      "id": "SOC-04",
      "deadline": "2026-03-10T10:45:00Z",
      "state": "pending"
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "as_of": "2026-03-10T10:00:00Z",
  "targets_minutes": {
    "P1": 15
  },
  "tickets": [
    {
      "id": "SOC-05",
      "priority": "P1",
      "opened_at": "2026-03-10T10:45:00+01:00",
      "responded_at": "2026-03-10T09:44:00Z"
    },
    {
      "id": "SOC-06",
      "priority": "P1",
      "opened_at": "2026-03-10T09:45:00Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "tickets": [
    {
      "id": "SOC-05",
      "deadline": "2026-03-10T10:00:00Z",
      "state": "invalid_timeline"
    },
    {
      "id": "SOC-06",
      "deadline": "2026-03-10T10:00:00Z",
      "state": "pending"
    }
  ]
}
```

## Da discutere al colloquio

Il calcolo usa minuti consecutivi perché una politica con orari di servizio e pause richiederebbe un calendario esplicito.
