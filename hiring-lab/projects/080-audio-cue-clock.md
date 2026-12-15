# 080 · Audio Cue Clock

Converte indici frame in posizioni campione e riporta l’errore di arrotondamento come frazione esatta.

**Ruolo** Media Tools Developer · [Implementazione Python](../packs/studio/media.py#L39) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 80
python3 lab.py run 80 --edge
python3 lab.py sample 80 > esempio.json
python3 lab.py run 80 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "fps": "30000/1001",
  "sample_rate": 48000,
  "cues": [
    {
      "id": "hit",
      "frame": 1
    },
    {
      "id": "tail",
      "frame": 5
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "cues": [
    {
      "id": "hit",
      "sample": 1602,
      "rounding_samples": "2/5"
    },
    {
      "id": "tail",
      "sample": 8008,
      "rounding_samples": "0"
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "fps": "2",
  "sample_rate": 3,
  "cues": [
    {
      "id": "half",
      "frame": 1
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "cues": [
    {
      "id": "half",
      "sample": 2,
      "rounding_samples": "1/2"
    }
  ]
}
```

## Da discutere al colloquio

Un frame a frequenza frazionaria può cadere tra due campioni. La regola arrotonda i mezzi verso il campione successivo.
