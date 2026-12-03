# 100 · Decision Record Lineage

Segue i rinvii tra decisioni architetturali e identifica la decisione vigente, i riferimenti pendenti e gli eventuali cicli.

**Ruolo** Developer Experience Engineer · [Implementazione Python](../packs/studio/knowledge.py#L226) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 100
python3 lab.py run 100 --edge
python3 lab.py sample 100 > esempio.json
python3 lab.py run 100 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "superseded_by": {
    "ADR1": "ADR2",
    "ADR2": "ADR4",
    "ADR4": null,
    "ADR3": "ADR5"
  }
}
```

</details>

**Risultato atteso**

```json
{
  "current": {
    "ADR1": "ADR4",
    "ADR2": "ADR4",
    "ADR4": "ADR4"
  },
  "dangling_successor": {
    "ADR3": "ADR5"
  },
  "cycle": {}
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "superseded_by": {
    "a": "b",
    "b": "c",
    "c": "b",
    "d": null
  }
}
```

</details>

**Risultato atteso**

```json
{
  "current": {
    "d": "d"
  },
  "dangling_successor": {},
  "cycle": {
    "a": [
      "b",
      "c"
    ],
    "b": [
      "b",
      "c"
    ],
    "c": [
      "b",
      "c"
    ]
  }
}
```

## Da discutere al colloquio

La catena registra una sola decisione sostitutiva per documento. Una decisione divisa in due richiede un modello con più successori.
