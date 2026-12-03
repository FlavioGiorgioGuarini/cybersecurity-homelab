# 069 · Software License Seat Review

Confronta licenze acquistate e assegnate e individua le postazioni inattive candidabili al recupero.

**Ruolo** IT Asset Analyst · [Implementazione Python](../packs/operations/operations.py#L301) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 69
python3 lab.py run 69 --edge
python3 lab.py sample 69 > esempio.json
python3 lab.py run 69 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "as_of": "2026-08-31",
  "idle_days": 30,
  "products": [
    {
      "name": "diagramming",
      "entitled_seats": 2,
      "assignments": [
        {
          "seat_id": "SEAT-03",
          "assigned_on": "2026-05-01",
          "last_used_on": "2026-08-01",
          "protected": true
        },
        {
          "seat_id": "SEAT-02",
          "assigned_on": "2026-06-01",
          "last_used_on": null
        },
        {
          "seat_id": "SEAT-01",
          "assigned_on": "2026-07-01",
          "last_used_on": "2026-08-15"
        }
      ]
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "products": [
    {
      "name": "diagramming",
      "entitled_seats": 2,
      "assigned_seats": 3,
      "available_seats": 0,
      "overage_seats": 1,
      "reclaimable_seats": [
        "SEAT-02"
      ],
      "protected_idle_seats": [
        "SEAT-03"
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
  "as_of": "2026-08-31",
  "idle_days": 30,
  "products": [
    {
      "name": "remote-support",
      "entitled_seats": 0,
      "assignments": [
        {
          "seat_id": "SEAT-14",
          "assigned_on": "2026-08-30",
          "last_used_on": null
        }
      ]
    },
    {
      "name": "deployment",
      "entitled_seats": 5,
      "assignments": []
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "products": [
    {
      "name": "deployment",
      "entitled_seats": 5,
      "assigned_seats": 0,
      "available_seats": 5,
      "overage_seats": 0,
      "reclaimable_seats": [],
      "protected_idle_seats": []
    },
    {
      "name": "remote-support",
      "entitled_seats": 0,
      "assigned_seats": 1,
      "available_seats": 0,
      "overage_seats": 1,
      "reclaimable_seats": [],
      "protected_idle_seats": []
    }
  ]
}
```

## Da discutere al colloquio

Valuta come un'eccezione per postazioni di servizio bilancia risparmio e continuità operativa.
