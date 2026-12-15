# 085 · Binding Collision Desk

Confronta combinazioni di tasti per contesto e trova azioni diverse assegnate allo stesso input.

**Ruolo** Game QA Engineer · [Implementazione Python](../packs/studio/games.py#L36) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 85
python3 lab.py run 85 --edge
python3 lab.py sample 85 > esempio.json
python3 lab.py run 85 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "bindings": [
    {
      "context": "game",
      "chord": "Shift+F",
      "action": "flash"
    },
    {
      "context": "game",
      "chord": "f+shift",
      "action": "focus"
    },
    {
      "context": "menu",
      "chord": "F+SHIFT",
      "action": "find"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "conflicts": [
    {
      "context": "game",
      "chord": "f+shift",
      "actions": [
        "flash",
        "focus"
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
  "bindings": [
    {
      "context": "game",
      "chord": "X",
      "action": "jump"
    },
    {
      "context": "game",
      "chord": "x",
      "action": "jump"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "conflicts": []
}
```

## Da discutere al colloquio

La normalizzazione considera irrilevante l’ordine dei tasti. La simulazione copre un contesto alla volta.
