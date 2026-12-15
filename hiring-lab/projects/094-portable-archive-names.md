# 094 · Portable Archive Names

Confronta i percorsi di un pacchetto e trova nomi che possono collidere dopo normalizzazione Unicode e confronto senza distinzione tra maiuscole e minuscole.

**Ruolo** Desktop QA Engineer · [Implementazione Python](../packs/studio/games.py#L102) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 94
python3 lab.py run 94 --edge
python3 lab.py sample 94 > esempio.json
python3 lab.py run 94 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "paths": [
    "Art/Icon.png",
    "art/icon.PNG",
    "docs/guide.md"
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "collisions": [
    {
      "key": "art/icon.png",
      "paths": [
        "Art/Icon.png",
        "art/icon.PNG"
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
  "paths": [
    "café.txt",
    "café.txt",
    "readme",
    "readme"
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "collisions": [
    {
      "key": "café.txt",
      "paths": [
        "café.txt",
        "café.txt"
      ]
    }
  ]
}
```

## Da discutere al colloquio

La politica simula i conflitti frequenti tra piattaforme. Le regole esatte dipendono dal file system e dalle opzioni del volume.
