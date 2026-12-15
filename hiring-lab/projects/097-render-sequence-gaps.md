# 097 · Render Sequence Gaps

Ricostruisce gli intervalli di frame mancanti in un render e identifica duplicati o frame fuori intervallo.

**Ruolo** Media Tools Developer · [Implementazione Python](../packs/studio/media.py#L97) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 97
python3 lab.py run 97 --edge
python3 lab.py sample 97 > esempio.json
python3 lab.py run 97 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "first": 1001,
  "last": 1008,
  "frames": [
    1001,
    1002,
    1002,
    1005,
    1008,
    1010
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "missing_ranges": [
    [
      1003,
      1004
    ],
    [
      1006,
      1007
    ]
  ],
  "duplicates": [
    1002
  ],
  "outside": [
    1010
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "first": 1,
  "last": 1000000,
  "frames": []
}
```

</details>

**Risultato atteso**

```json
{
  "missing_ranges": [
    [
      1,
      1000000
    ]
  ],
  "duplicates": [],
  "outside": []
}
```

## Da discutere al colloquio

La complessità dipende dai frame effettivamente osservati. Un buco molto grande viene rappresentato da una sola coppia di estremi.
