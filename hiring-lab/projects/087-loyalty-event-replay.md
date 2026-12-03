# 087 · Loyalty Event Replay

Ricalcola saldo e premi da eventi di accredito e riscatto, riconoscendo gli eventi ripetuti.

**Ruolo** Commerce QA Engineer · [Implementazione Python](../packs/studio/web.py#L72) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 87
python3 lab.py run 87 --edge
python3 lab.py sample 87 > esempio.json
python3 lab.py run 87 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "threshold": 9,
  "events": [
    {
      "id": "1",
      "kind": "earn",
      "qty": 10
    },
    {
      "id": "1",
      "kind": "earn",
      "qty": 10
    },
    {
      "id": "2",
      "kind": "redeem",
      "qty": 1
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "stamps": 1,
  "available_rewards": 0,
  "redeemed": 1,
  "rejected": []
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "threshold": 9,
  "events": [
    {
      "id": "a",
      "kind": "redeem",
      "qty": 1
    },
    {
      "id": "b",
      "kind": "earn",
      "qty": 9
    },
    {
      "id": "a",
      "kind": "redeem",
      "qty": 1
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "stamps": 9,
  "available_rewards": 1,
  "redeemed": 0,
  "rejected": [
    "a"
  ]
}
```

## Da discutere al colloquio

L’ordine del registro decide se un riscatto è coperto. Una ripetizione con lo stesso identificatore deve mantenere quantità e tipo.
