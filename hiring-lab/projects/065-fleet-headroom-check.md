# 065 · Fleet Headroom Check

Calcola la capacità residua di ogni gruppo dopo la perdita del nodo attivo più capiente.

**Ruolo** Infrastructure Engineer · [Implementazione Python](../packs/operations/reliability.py#L43) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 65
python3 lab.py run 65 --edge
python3 lab.py sample 65 > esempio.json
python3 lab.py run 65 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "fleets": [
    {
      "name": "payments",
      "active_node_units": [
        90,
        110,
        100
      ],
      "reserved_units": 185
    },
    {
      "name": "legacy",
      "active_node_units": [
        60,
        40
      ],
      "reserved_units": 50
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "fleets": [
    {
      "name": "legacy",
      "capacity_units": 100,
      "after_largest_node_loss_units": 40,
      "headroom_units": -10,
      "can_lose_one_node": false
    },
    {
      "name": "payments",
      "capacity_units": 300,
      "after_largest_node_loss_units": 190,
      "headroom_units": 5,
      "can_lose_one_node": true
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "fleets": [
    {
      "name": "empty",
      "active_node_units": [],
      "reserved_units": 0
    },
    {
      "name": "singleton",
      "active_node_units": [
        25
      ],
      "reserved_units": 5
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "fleets": [
    {
      "name": "empty",
      "capacity_units": 0,
      "after_largest_node_loss_units": 0,
      "headroom_units": 0,
      "can_lose_one_node": false
    },
    {
      "name": "singleton",
      "capacity_units": 25,
      "after_largest_node_loss_units": 0,
      "headroom_units": -5,
      "can_lose_one_node": false
    }
  ]
}
```

## Da discutere al colloquio

Spiega come la distribuzione del carico e i guasti correlati possono rendere insufficiente il margine aggregato.
