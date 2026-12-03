# 093 · Asset Credit Roll

Ricostruisce i crediti dal sottoinsieme degli asset effettivamente usati e segnala le schede di provenienza incomplete.

**Ruolo** Release QA Engineer · [Implementazione Python](../packs/studio/games.py#L85) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 93
python3 lab.py run 93 --edge
python3 lab.py sample 93 > esempio.json
python3 lab.py run 93 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "used": [
    "rain",
    "wind",
    "other"
  ],
  "assets": {
    "rain": {
      "creator": "Lab",
      "license": "CC0",
      "source": "synthetic:ambience"
    },
    "wind": {
      "creator": "Lab",
      "license": "CC0",
      "source": "synthetic:ambience"
    }
  }
}
```

</details>

**Risultato atteso**

```json
{
  "credits": [
    {
      "creator": "Lab",
      "license": "CC0",
      "source": "synthetic:ambience",
      "assets": [
        "rain",
        "wind"
      ]
    }
  ],
  "incomplete": [
    {
      "asset": "other",
      "missing": [
        "record"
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
  "used": [
    "icon",
    "icon"
  ],
  "assets": {
    "icon": {
      "creator": "",
      "source": "synthetic:icon"
    }
  }
}
```

</details>

**Risultato atteso**

```json
{
  "credits": [],
  "incomplete": [
    {
      "asset": "icon",
      "missing": [
        "creator",
        "license"
      ]
    }
  ]
}
```

## Da discutere al colloquio

Il manifest verifica la presenza dei campi dichiarati. La verifica dei diritti richiede di leggere le licenze originali.
