# 016 · Component Inventory Diff

Confronta due esportazioni dei componenti software e restituisce le versioni aggiunte o rimosse per pacchetto ed ecosistema.

**Ruolo** Software Supply Chain Analyst · [Implementazione Python](../packs/soc/projects.py#L433) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 16
python3 lab.py run 16 --edge
python3 lab.py sample 16 > esempio.json
python3 lab.py run 16 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "before": [
    {
      "ecosystem": "pypi",
      "package": "lab-parser",
      "version": "2.1.0"
    },
    {
      "ecosystem": "npm",
      "package": "lab-ui",
      "version": "1.0.0"
    }
  ],
  "after": [
    {
      "ecosystem": "pypi",
      "package": "lab-parser",
      "version": "2.1.1"
    },
    {
      "ecosystem": "pypi",
      "package": "lab-audit",
      "version": "0.4.0"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "changes": [
    {
      "ecosystem": "npm",
      "package": "lab-ui",
      "added_versions": [],
      "removed_versions": [
        "1.0.0"
      ]
    },
    {
      "ecosystem": "pypi",
      "package": "lab-audit",
      "added_versions": [
        "0.4.0"
      ],
      "removed_versions": []
    },
    {
      "ecosystem": "pypi",
      "package": "lab-parser",
      "added_versions": [
        "2.1.1"
      ],
      "removed_versions": [
        "2.1.0"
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
  "before": [
    {
      "ecosystem": "npm",
      "package": "lab-parser",
      "version": "1.0.0"
    },
    {
      "ecosystem": "npm",
      "package": "lab-parser",
      "version": "2.0.0"
    }
  ],
  "after": [
    {
      "ecosystem": "npm",
      "package": "lab-parser",
      "version": "1.0.0"
    },
    {
      "ecosystem": "npm",
      "package": "lab-parser",
      "version": "1.0.0"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "changes": [
    {
      "ecosystem": "npm",
      "package": "lab-parser",
      "added_versions": [],
      "removed_versions": [
        "2.0.0"
      ]
    }
  ]
}
```

## Da discutere al colloquio

Esportazioni generate da strumenti diversi possono cambiare la rappresentazione delle versioni e causare differenze apparenti.
