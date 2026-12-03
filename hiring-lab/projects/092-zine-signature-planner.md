# 092 · Zine Signature Planner

Trasforma il numero di pagine in un piano di stampa fronte e retro per un fascicolo piegato a sella.

**Ruolo** Production Tools Developer · [Implementazione Python](../packs/studio/media.py#L85) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 92
python3 lab.py run 92 --edge
python3 lab.py sample 92 > esempio.json
python3 lab.py run 92 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "pages": 6
}
```

</details>

**Risultato atteso**

```json
{
  "blanks": 2,
  "sheets_outside_first": [
    {
      "front": [
        null,
        1
      ],
      "back": [
        2,
        null
      ]
    },
    {
      "front": [
        6,
        3
      ],
      "back": [
        4,
        5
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
  "pages": 1
}
```

</details>

**Risultato atteso**

```json
{
  "blanks": 3,
  "sheets_outside_first": [
    {
      "front": [
        null,
        1
      ],
      "back": [
        null,
        null
      ]
    }
  ]
}
```

## Da discutere al colloquio

Il piano assume un unico fascicolo con lettura da sinistra a destra. Margini e orientamento del duplex dipendono dalla stampante.
