# 095 · Savegame Migration Desk

Migra tre versioni di un salvataggio convertendo inventario e checkpoint e mantenendo i campi aggiuntivi.

**Ruolo** Game Tools Developer · [Implementazione Python](../packs/studio/games.py#L113) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 95
python3 lab.py run 95 --edge
python3 lab.py sample 95 > esempio.json
python3 lab.py run 95 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "save": {
    "version": 1,
    "level": "pier",
    "items": [
      "key",
      "coin",
      "coin"
    ],
    "music": true
  }
}
```

</details>

**Risultato atteso**

```json
{
  "migrations": 2,
  "save": {
    "version": 3,
    "checkpoint": {
      "scene": "pier"
    },
    "inventory": {
      "coin": 2,
      "key": 1
    },
    "music": true
  }
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "save": {
    "version": 3,
    "checkpoint": {
      "scene": "bay"
    },
    "inventory": {},
    "extra": "mod"
  }
}
```

</details>

**Risultato atteso**

```json
{
  "migrations": 0,
  "save": {
    "version": 3,
    "checkpoint": {
      "scene": "bay"
    },
    "inventory": {},
    "extra": "mod"
  }
}
```

## Da discutere al colloquio

Ogni migrazione ha una direzione. Una versione già aggiornata deve conservare anche i campi che l’editor non conosce.
