# 014 · Role Grant Drift

Confronta i permessi registrati con la baseline dei ruoli e restituisce le concessioni aggiunte e rimosse.

**Ruolo** IAM Analyst · [Implementazione Python](../packs/soc/projects.py#L392) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 14
python3 lab.py run 14 --edge
python3 lab.py sample 14 > esempio.json
python3 lab.py run 14 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "expected_grants": [
    {
      "role": "report-reader",
      "resource": "reports",
      "action": "read"
    },
    {
      "role": "report-reader",
      "resource": "archive",
      "action": "read"
    }
  ],
  "observed_grants": [
    {
      "role": "report-reader",
      "resource": "reports",
      "action": "read"
    },
    {
      "role": "report-reader",
      "resource": "reports",
      "action": "write"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "added": [
    {
      "role": "report-reader",
      "resource": "reports",
      "action": "write"
    }
  ],
  "removed": [
    {
      "role": "report-reader",
      "resource": "archive",
      "action": "read"
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "expected_grants": [
    {
      "role": "triage",
      "resource": "tickets",
      "action": "read"
    }
  ],
  "observed_grants": [
    {
      "role": "triage",
      "resource": "tickets",
      "action": "read"
    },
    {
      "role": "triage",
      "resource": "tickets",
      "action": "read"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "added": [],
  "removed": []
}
```

## Da discutere al colloquio

Il confronto delle concessioni esplicite richiede un controllo separato per gruppi annidati e accessi ereditati.
