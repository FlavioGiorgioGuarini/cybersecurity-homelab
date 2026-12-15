# 098 · Cut List Conform

Converte tagli sorgente in un montaggio sequenziale con posizioni di timeline e durata totale in frame.

**Ruolo** Media Tools Developer · [Implementazione Python](../packs/studio/media.py#L116) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 98
python3 lab.py run 98 --edge
python3 lab.py sample 98 > esempio.json
python3 lab.py run 98 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "lengths": {
    "a": 100,
    "b": 50
  },
  "timeline_start": 1000,
  "cuts": [
    {
      "clip": "a",
      "in": 10,
      "out": 22
    },
    {
      "clip": "b",
      "in": 48,
      "out": 50
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "duration_frames": 14,
  "events": [
    {
      "clip": "a",
      "source": [
        10,
        22
      ],
      "record": [
        1000,
        1012
      ]
    },
    {
      "clip": "b",
      "source": [
        48,
        50
      ],
      "record": [
        1012,
        1014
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
  "lengths": {
    "a": 1
  },
  "cuts": [
    {
      "clip": "a",
      "in": 0,
      "out": 1
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "duration_frames": 1,
  "events": [
    {
      "clip": "a",
      "source": [
        0,
        1
      ],
      "record": [
        0,
        1
      ]
    }
  ]
}
```

## Da discutere al colloquio

Gli estremi finali sono esclusi. Le clip devono condividere il frame rate e il montaggio accetta tagli netti.
