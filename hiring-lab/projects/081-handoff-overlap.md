# 081 · Handoff Overlap

Incrocia turni espressi nei fusi IANA e restituisce gli slot UTC interamente coperti da tutti i team.

**Ruolo** Technical Operations Analyst · [Implementazione Python](../packs/studio/knowledge.py#L166) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 81
python3 lab.py run 81 --edge
python3 lab.py sample 81 > esempio.json
python3 lab.py run 81 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "start": "2026-03-16T12:00:00+00:00",
  "end": "2026-03-16T15:00:00+00:00",
  "minutes": 60,
  "teams": [
    {
      "zone": "Europe/Rome",
      "weekdays": [
        0
      ],
      "opens": "09:00",
      "closes": "16:00"
    },
    {
      "zone": "America/New_York",
      "weekdays": [
        0
      ],
      "opens": "09:00",
      "closes": "17:00"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "available_utc": [
    "2026-03-16T13:00+00:00",
    "2026-03-16T14:00+00:00"
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "start": "2026-03-29T00:00:00Z",
  "end": "2026-03-29T02:00:00Z",
  "minutes": 60,
  "teams": [
    {
      "zone": "Europe/Rome",
      "weekdays": [
        6
      ],
      "opens": "02:00",
      "closes": "03:00"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "available_utc": []
}
```

## Da discutere al colloquio

Il cambio di ora locale può spostare la sovrapposizione. I turni che attraversano la mezzanotte vanno divisi per giorno.
