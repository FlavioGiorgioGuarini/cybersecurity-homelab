# 027 · Jenkins Critical Path

Usa durate e dipendenze degli stage Jenkins per stimare il percorso critico e confrontarlo con la durata seriale.

**Ruolo** CI Engineer · [Implementazione Python](../packs/release/evidence.py#L95) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 27
python3 lab.py run 27 --edge
python3 lab.py sample 27 > esempio.json
python3 lab.py run 27 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "stages": [
    {
      "stage": "publish-image",
      "seconds": 10,
      "depends_on": [
        "unit",
        "integration"
      ]
    },
    {
      "stage": "integration",
      "seconds": 110,
      "depends_on": [
        "build"
      ]
    },
    {
      "stage": "checkout",
      "seconds": 12,
      "depends_on": []
    },
    {
      "stage": "unit",
      "seconds": 51,
      "depends_on": [
        "build"
      ]
    },
    {
      "stage": "build",
      "seconds": 48,
      "depends_on": [
        "checkout"
      ]
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "critical_path": [
    "checkout",
    "build",
    "integration",
    "publish-image"
  ],
  "critical_seconds": 180,
  "serial_seconds": 231
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "stages": [
    {
      "stage": "lint",
      "seconds": 10,
      "depends_on": []
    },
    {
      "stage": "unit",
      "seconds": 10,
      "depends_on": []
    },
    {
      "stage": "bundle",
      "seconds": 5,
      "depends_on": [
        "lint",
        "unit"
      ]
    },
    {
      "stage": "reference-docs",
      "seconds": 15,
      "depends_on": []
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "critical_path": [
    "lint",
    "bundle"
  ],
  "critical_seconds": 15,
  "serial_seconds": 40
}
```

## Da discutere al colloquio

Il percorso è una stima basata sulle dipendenze e trascura l'attesa per gli executor.
