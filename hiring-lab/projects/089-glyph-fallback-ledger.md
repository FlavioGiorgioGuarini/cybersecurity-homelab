# 089 · Glyph Fallback Ledger

Incrocia testo Unicode e intervalli dei font e mostra quale font copre ciascun carattere e quali caratteri mancano.

**Ruolo** Localization QA Engineer · [Implementazione Python](../packs/studio/games.py#L69) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 89
python3 lab.py run 89 --edge
python3 lab.py sample 89 > esempio.json
python3 lab.py run 89 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "text": "Hi 猫🙂",
  "fonts": [
    {
      "name": "Latin",
      "ranges": [
        [
          32,
          126
        ]
      ]
    },
    {
      "name": "CJK",
      "ranges": [
        [
          19968,
          40959
        ]
      ]
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "by_font": {
    "Latin": [
      "H",
      "i"
    ],
    "CJK": [
      "猫"
    ]
  },
  "missing": [
    "🙂"
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "text": "é é",
  "fonts": [
    {
      "name": "LatinPlus",
      "ranges": [
        [
          233,
          233
        ]
      ]
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "by_font": {
    "LatinPlus": [
      "é"
    ]
  },
  "missing": []
}
```

## Da discutere al colloquio

La copertura di un punto di codice è verificabile senza rendering. Legature e composizione di script complessi richiedono una prova visiva.
