# 091 · Stereo Peak Report

Misura il picco per canale e localizza i campioni che raggiungono o superano il fondo scala.

**Ruolo** Media Tools Developer · [Implementazione Python](../packs/studio/media.py#L70) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 91
python3 lab.py run 91 --edge
python3 lab.py sample 91 > esempio.json
python3 lab.py run 91 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "channels": {
    "left": [
      0,
      -1,
      0.5
    ],
    "right": [
      0,
      0.5,
      -0.2
    ]
  }
}
```

</details>

**Risultato atteso**

```json
{
  "channels": {
    "left": {
      "peak_dbfs": 0.0,
      "at_full_scale": [
        1
      ]
    },
    "right": {
      "peak_dbfs": -6.02,
      "at_full_scale": []
    }
  }
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "channels": {
    "mono": [
      0,
      0
    ]
  }
}
```

</details>

**Risultato atteso**

```json
{
  "channels": {
    "mono": {
      "peak_dbfs": null,
      "at_full_scale": []
    }
  }
}
```

## Da discutere al colloquio

Il picco dei campioni non misura loudness integrato o picchi tra campioni. Il silenzio produce un valore nullo in dBFS.
