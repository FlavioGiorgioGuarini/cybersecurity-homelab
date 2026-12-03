# 088 · Sprite Shelf Planner

Colloca sprite in un atlante a ripiani e restituisce coordinate, area utile e richieste rimaste fuori.

**Ruolo** Game Tools Developer · [Implementazione Python](../packs/studio/games.py#L46) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 88
python3 lab.py run 88 --edge
python3 lab.py sample 88 > esempio.json
python3 lab.py run 88 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "width": 8,
  "height": 8,
  "sprites": [
    {
      "id": "hero",
      "w": 5,
      "h": 3
    },
    {
      "id": "gem",
      "w": 3,
      "h": 2
    },
    {
      "id": "tile",
      "w": 6,
      "h": 4
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "placements": [
    {
      "id": "hero",
      "x": 0,
      "y": 0
    },
    {
      "id": "gem",
      "x": 5,
      "y": 0
    },
    {
      "id": "tile",
      "x": 0,
      "y": 3
    }
  ],
  "rejected": [],
  "used_pixels": 45
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "width": 5,
  "height": 4,
  "sprites": [
    {
      "id": "a",
      "w": 4,
      "h": 4
    },
    {
      "id": "b",
      "w": 2,
      "h": 2
    },
    {
      "id": "c",
      "w": 1,
      "h": 4
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "placements": [
    {
      "id": "a",
      "x": 0,
      "y": 0
    },
    {
      "id": "c",
      "x": 4,
      "y": 0
    }
  ],
  "rejected": [
    "b"
  ],
  "used_pixels": 20
}
```

## Da discutere al colloquio

Il posizionamento conserva l’ordine e l’orientamento degli sprite. Cambiare l’ordine può recuperare spazio.
