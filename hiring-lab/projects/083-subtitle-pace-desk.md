# 083 · Subtitle Pace Desk

Ordina sottotitoli con timecode e segnala sovrapposizioni temporali e righe che superano la velocità di lettura scelta.

**Ruolo** Media Tools Developer · [Implementazione Python](../packs/studio/media.py#L54) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 83
python3 lab.py run 83 --edge
python3 lab.py sample 83 > esempio.json
python3 lab.py run 83 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "max_chars_s": 10,
  "cues": [
    {
      "id": "b",
      "start_ms": 900,
      "end_ms": 1500,
      "text": "Read this now"
    },
    {
      "id": "a",
      "start_ms": 0,
      "end_ms": 1000,
      "text": "Hi"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "overlapping_cues": [
    "b"
  ],
  "above_reading_rate": [
    "b"
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "max_chars_s": 2,
  "cues": [
    {
      "id": "a",
      "start_ms": 0,
      "end_ms": 1000,
      "text": "OK"
    },
    {
      "id": "b",
      "start_ms": 1000,
      "end_ms": 2000,
      "text": "OK"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "overlapping_cues": [],
  "above_reading_rate": []
}
```

## Da discutere al colloquio

La misura conta i punti di codice dopo la normalizzazione degli spazi. I gruppi grafici e le convenzioni di ogni lingua possono cambiare la lettura.
