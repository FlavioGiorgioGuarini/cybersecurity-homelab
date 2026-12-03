# 042 · Feature Flag Promotion Audit

Controlla che un aumento di esposizione di un flag rispetti il passo massimo e abbia responsabile, approvazioni regionali e verifica QA.

**Ruolo** Release Engineer · [Implementazione Python](../packs/release/platform.py#L239) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 42
python3 lab.py run 42 --edge
python3 lab.py sample 42 > esempio.json
python3 lab.py run 42 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "max_step_pct": 20,
  "flags": [
    {
      "flag": "saved_cards",
      "owner": "payments",
      "current_pct": 5,
      "target_pct": 25,
      "qa_verified": true,
      "target_regions": [
        "eu-south"
      ],
      "approved_regions": [
        "eu-south",
        "eu-west"
      ]
    },
    {
      "flag": "legacy_tax",
      "current_pct": 20,
      "target_pct": 0,
      "qa_verified": false,
      "target_regions": [],
      "approved_regions": []
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "PASS",
  "flags": [
    {
      "flag": "legacy_tax",
      "change_pct_points": -20,
      "blockers": []
    },
    {
      "flag": "saved_cards",
      "change_pct_points": 20,
      "blockers": []
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "max_step_pct": 20,
  "flags": [
    {
      "flag": "saved_cards",
      "owner": "",
      "current_pct": 5,
      "target_pct": 50,
      "qa_verified": false,
      "target_regions": [
        "eu-south",
        "ap-northeast"
      ],
      "approved_regions": [
        "eu-south",
        "eu-west"
      ]
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "BLOCK",
  "flags": [
    {
      "flag": "saved_cards",
      "change_pct_points": 45,
      "blockers": [
        "owner_missing",
        "qa_evidence_missing",
        "step_limit_exceeded",
        "regions_unapproved"
      ]
    }
  ]
}
```

## Da discutere al colloquio

La percentuale è riferita alle regioni dichiarate, quindi il controllo richiede una corrispondenza affidabile tra regioni e segmenti del sistema dei flag.
