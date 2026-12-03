# 045 · Database Migration Order Gate

Controlla l'ordine di una migrazione e impedisce la rimozione dello schema precedente finché mancano le verifiche di rollout.

**Ruolo** Release Engineer · [Implementazione Python](../packs/release/readiness.py#L39) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 45
python3 lab.py run 45 --edge
python3 lab.py sample 45 > esempio.json
python3 lab.py run 45 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "applied_migrations": [
    "001_add_order_state"
  ],
  "rollout_evidence": {
    "backfill_verified": true,
    "old_app_retired": true,
    "rollback_window_closed": true
  },
  "planned": [
    {
      "migration": "001_add_order_state",
      "phase": "expand",
      "depends_on": []
    },
    {
      "migration": "002_backfill_order_state",
      "phase": "backfill",
      "depends_on": [
        "001_add_order_state"
      ]
    },
    {
      "migration": "003_drop_legacy_status",
      "phase": "contract",
      "depends_on": [
        "002_backfill_order_state"
      ]
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "PASS",
  "executable_in_order": [
    "002_backfill_order_state",
    "003_drop_legacy_status"
  ],
  "already_applied": [
    "001_add_order_state"
  ],
  "blockers": []
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "applied_migrations": [],
  "rollout_evidence": {
    "backfill_verified": true,
    "old_app_retired": false,
    "rollback_window_closed": false
  },
  "planned": [
    {
      "migration": "003_drop_legacy_status",
      "phase": "contract",
      "depends_on": [
        "002_backfill_order_state"
      ]
    },
    {
      "migration": "001_add_order_state",
      "phase": "expand",
      "depends_on": []
    },
    {
      "migration": "002_backfill_order_state",
      "phase": "backfill",
      "depends_on": [
        "001_add_order_state"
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
  "executable_in_order": [
    "001_add_order_state",
    "002_backfill_order_state"
  ],
  "already_applied": [],
  "blockers": [
    {
      "migration": "003_drop_legacy_status",
      "missing_dependencies": [
        "002_backfill_order_state"
      ],
      "missing_rollout_evidence": [
        "old_app_retired",
        "rollback_window_closed"
      ]
    }
  ]
}
```

## Da discutere al colloquio

Il controllo usa evidenze esplicite sulle fasi e non deduce gli effetti di una migrazione leggendo il codice SQL.
