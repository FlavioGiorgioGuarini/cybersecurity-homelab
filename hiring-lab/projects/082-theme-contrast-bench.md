# 082 · Theme Contrast Bench

Calcola il contrasto di coppie di colori RGB e verifica ogni risultato rispetto a una soglia configurabile.

**Ruolo** Accessibility QA Engineer · [Implementazione Python](../packs/studio/web.py#L7) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 82
python3 lab.py run 82 --edge
python3 lab.py sample 82 > esempio.json
python3 lab.py run 82 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "target": 4.5,
  "pairs": [
    {
      "id": "body",
      "foreground": "#000000",
      "background": "#ffffff"
    },
    {
      "id": "caption",
      "foreground": "#777777",
      "background": "#ffffff"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "pairs": [
    {
      "id": "body",
      "ratio": 21.0,
      "meets_target": true
    },
    {
      "id": "caption",
      "ratio": 4.478,
      "meets_target": false
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "target": 1,
  "pairs": [
    {
      "id": "same",
      "foreground": "#abcabc",
      "background": "#abcabc"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "pairs": [
    {
      "id": "same",
      "ratio": 1.0,
      "meets_target": true
    }
  ]
}
```

## Da discutere al colloquio

La decisione usa il valore prima dell’arrotondamento. Il modello accetta solo colori opachi e uniformi.
