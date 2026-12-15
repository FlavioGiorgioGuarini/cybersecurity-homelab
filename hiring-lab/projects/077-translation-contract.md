# 077 · Translation Contract

Confronta due dizionari di traduzione e localizza chiavi o segnaposto persi nella lingua di arrivo.

**Ruolo** QA Engineer · [Implementazione Python](../packs/studio/knowledge.py#L143) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 77
python3 lab.py run 77 --edge
python3 lab.py sample 77 > esempio.json
python3 lab.py run 77 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "base": {
    "hello": "Hi {name}",
    "cart": "{n} items",
    "done": "OK"
  },
  "target": {
    "hello": "Ciao {user}",
    "cart": "{n} articoli",
    "other": "Altro"
  }
}
```

</details>

**Risultato atteso**

```json
{
  "missing_keys": [
    "done"
  ],
  "extra_keys": [
    "other"
  ],
  "field_changes": [
    {
      "key": "hello",
      "missing": [
        "name"
      ],
      "extra": [
        "user"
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
  "base": {
    "hint": "{{x}} {a} {a}"
  },
  "target": {
    "hint": "{a} {{x}}"
  }
}
```

</details>

**Risultato atteso**

```json
{
  "missing_keys": [],
  "extra_keys": [],
  "field_changes": [
    {
      "key": "hint",
      "missing": [
        "a"
      ],
      "extra": []
    }
  ]
}
```

## Da discutere al colloquio

Il confronto conserva anche i campi annidati e ripetuti della sintassi format di Python, mentre la qualità linguistica richiede una revisione a parte.
