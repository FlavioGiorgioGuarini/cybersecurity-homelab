# 076 · Runbook Map

Parte da una nota Markdown e individua procedure irraggiungibili, collegamenti interrotti e nomi ambigui.

**Ruolo** Technical Operations Analyst · [Implementazione Python](../packs/studio/knowledge.py#L102) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 76
python3 lab.py run 76 --edge
python3 lab.py sample 76 > esempio.json
python3 lab.py run 76 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "start": "Index.md",
  "notes": {
    "Index.md": "[[ops/Restore|restore]] e [[Checklist]]",
    "ops/Restore.md": "[[Index#Top]] e [[Escalation]]",
    "ops/Checklist.md": "",
    "db/Checklist.md": ""
  }
}
```

</details>

**Risultato atteso**

```json
{
  "reachable": [
    "Index.md",
    "ops/Restore.md"
  ],
  "unreachable": [
    "db/Checklist.md",
    "ops/Checklist.md"
  ],
  "missing": [
    {
      "from": "ops/Restore.md",
      "target": "Escalation"
    }
  ],
  "ambiguous": [
    {
      "from": "Index.md",
      "target": "Checklist",
      "candidates": [
        "db/Checklist.md",
        "ops/Checklist.md"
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
  "start": "A.md",
  "notes": {
    "A.md": "~~~md\n[[Example]]\n~~~\n[[B]]",
    "B.md": "[[A]]",
    "Retired.md": ""
  }
}
```

</details>

**Risultato atteso**

```json
{
  "reachable": [
    "A.md",
    "B.md"
  ],
  "unreachable": [
    "Retired.md"
  ],
  "missing": [],
  "ambiguous": []
}
```

## Da discutere al colloquio

Un collegamento con cartella parte dalla radice del vault, mentre un nome senza cartella resta ambiguo se compare in più note.
