# 099 · Glossary Concordance

Indicizza un insieme di documenti e trova i termini di glossario presenti come parole o frasi complete.

**Ruolo** Technical Writer · [Implementazione Python](../packs/studio/knowledge.py#L211) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 99
python3 lab.py run 99 --edge
python3 lab.py sample 99 > esempio.json
python3 lab.py run 99 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "terms": [
    "release gate",
    "log",
    "rollback"
  ],
  "documents": {
    "A": "Release gate. Catalog available.",
    "B": "LOG. Check release gate first."
  }
}
```

</details>

**Risultato atteso**

```json
{
  "coverage": {
    "release gate": [
      "A",
      "B"
    ],
    "log": [
      "B"
    ],
    "rollback": []
  },
  "unused": [
    "rollback"
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "terms": [
    "café"
  ],
  "documents": {
    "C": "CAFÉ!",
    "D": "cafeteria"
  }
}
```

</details>

**Risultato atteso**

```json
{
  "coverage": {
    "café": [
      "C"
    ]
  },
  "unused": []
}
```

## Da discutere al colloquio

La corrispondenza normalizza maiuscole e Unicode. Sinonimi e flessioni richiedono termini espliciti.
