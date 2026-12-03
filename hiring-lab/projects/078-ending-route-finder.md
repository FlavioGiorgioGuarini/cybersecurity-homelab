# 078 · Ending Route Finder

Esplora scene e flag di un gioco narrativo e restituisce la sequenza di scelte più corta per ogni finale raggiungibile.

**Ruolo** Game QA Engineer · [Implementazione Python](../packs/studio/games.py#L7) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 78
python3 lab.py run 78 --edge
python3 lab.py sample 78 > esempio.json
python3 lab.py run 78 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "start": "hub",
  "endings": [
    "escape",
    "stay",
    "secret"
  ],
  "routes": [
    {
      "from": "hub",
      "to": "hub",
      "choice": "take key",
      "sets": [
        "key"
      ]
    },
    {
      "from": "hub",
      "to": "escape",
      "choice": "unlock",
      "requires": [
        "key"
      ]
    },
    {
      "from": "hub",
      "to": "stay",
      "choice": "wait"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "shortest_choices": {
    "stay": [
      "wait"
    ],
    "escape": [
      "take key",
      "unlock"
    ]
  },
  "unreachable_endings": [
    "secret"
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "start": "home",
  "endings": [
    "home",
    "away"
  ],
  "routes": [
    {
      "from": "home",
      "to": "away",
      "choice": "leave"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "shortest_choices": {
    "home": []
  },
  "unreachable_endings": [
    "away"
  ]
}
```

## Da discutere al colloquio

La stessa scena può richiedere più visite con flag diversi. Il grafo usa scelte di uguale costo e tratta i finali come stati terminali.
