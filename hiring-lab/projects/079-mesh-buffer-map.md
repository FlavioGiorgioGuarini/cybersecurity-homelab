# 079 · Mesh Buffer Map

Controlla byteOffset e byteLength di viste buffer glTF e misura byte coperti, condivisi o non referenziati.

**Ruolo** Graphics Tools Developer · [Implementazione Python](../packs/studio/media.py#L7) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 79
python3 lab.py run 79 --edge
python3 lab.py sample 79 > esempio.json
python3 lab.py run 79 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "buffers": [
    32
  ],
  "views": [
    {
      "id": "pos",
      "buffer": 0,
      "byteLength": 16
    },
    {
      "id": "aux",
      "buffer": 0,
      "byteOffset": 12,
      "byteLength": 12
    },
    {
      "id": "bad",
      "buffer": 0,
      "byteOffset": 30,
      "byteLength": 4
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "outside_buffer": [
    "bad"
  ],
  "covered_bytes": [
    24
  ],
  "shared_reference_bytes": [
    4
  ],
  "unreferenced_bytes": [
    8
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "buffers": [
    8,
    4
  ],
  "views": [
    {
      "id": "x",
      "buffer": 2,
      "byteLength": 1
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "outside_buffer": [
    "x"
  ],
  "covered_bytes": [
    0,
    0
  ],
  "shared_reference_bytes": [
    0,
    0
  ],
  "unreferenced_bytes": [
    8,
    4
  ]
}
```

## Da discutere al colloquio

Ogni byte condiviso conta una sola volta e può esserlo intenzionalmente, perciò allineamento e contenuto binario richiedono controlli separati.
