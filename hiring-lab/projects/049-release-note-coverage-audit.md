# 049 · Release Note Coverage Audit

Collega i commit di prodotto ai ticket e controlla che ciascuno abbia una nota di release e una verifica QA.

**Ruolo** Release Coordinator · [Implementazione Python](../packs/release/readiness.py#L179) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 49
python3 lab.py run 49 --edge
python3 lab.py sample 49 > esempio.json
python3 lab.py run 49 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "commits": [
    {
      "sha": "d410a4c",
      "scope": "product",
      "issue": "PAY-842"
    },
    {
      "sha": "3881bc0",
      "scope": "product",
      "issue": "PAY-842"
    },
    {
      "sha": "86b61c8",
      "scope": "internal"
    }
  ],
  "issues": [
    {
      "id": "PAY-842",
      "release_note": "Saved cards work for returning customers.",
      "qa_result": "PASS"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "PASS",
  "issues": [
    {
      "issue": "PAY-842",
      "commits": [
        "3881bc0",
        "d410a4c"
      ],
      "gaps": []
    }
  ],
  "unlinked_product_commits": [],
  "internal_commits": [
    "86b61c8"
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "commits": [
    {
      "sha": "81ac02b",
      "scope": "product",
      "issue": "SHIP-123"
    },
    {
      "sha": "5c321df",
      "scope": "product",
      "issue": "CAT-903"
    },
    {
      "sha": "5aa82cf",
      "scope": "product"
    }
  ],
  "issues": [
    {
      "id": "CAT-903",
      "release_note": " ",
      "qa_result": "WAITING"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "BLOCK",
  "issues": [
    {
      "issue": "CAT-903",
      "commits": [
        "5c321df"
      ],
      "gaps": [
        "release_note_missing",
        "qa_evidence_missing"
      ]
    },
    {
      "issue": "SHIP-123",
      "commits": [
        "81ac02b"
      ],
      "gaps": [
        "issue_record_missing"
      ]
    }
  ],
  "unlinked_product_commits": [
    "5aa82cf"
  ],
  "internal_commits": []
}
```

## Da discutere al colloquio

La copertura si basa sulla classificazione dei commit e dipende dall'accuratezza dei riferimenti ai ticket.
