# 023 · Change Window Reconciliation

Incrocia gli eventi di modifica con le approvazioni per oggetto, azione e orario e restituisce gli abbinamenti trovati.

**Ruolo** Security Operations Analyst · [Implementazione Python](../packs/soc/projects.py#L628) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 23
python3 lab.py run 23 --edge
python3 lab.py sample 23 > esempio.json
python3 lab.py run 23 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "approvals": [
    {
      "id": "CAB-2",
      "target": "lab-gateway",
      "action": "cert-rotation",
      "start": "2026-03-10T09:00:00Z",
      "end": "2026-03-10T10:00:00Z"
    }
  ],
  "changes": [
    {
      "id": "EV-1",
      "target": "lab-gateway",
      "action": "cert-rotation",
      "time": "2026-03-10T09:00:00Z"
    },
    {
      "id": "EV-2",
      "target": "lab-gateway",
      "action": "cert-rotation",
      "time": "2026-03-10T10:00:00Z"
    },
    {
      "id": "EV-3",
      "target": "lab-gateway",
      "action": "config-update",
      "time": "2026-03-10T09:15:00Z"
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
      "id": "EV-1",
      "state": "within_approved_window",
      "approval_ids": [
        "CAB-2"
      ]
    },
    {
      "id": "EV-2",
      "state": "outside_approved_window",
      "approval_ids": []
    },
    {
      "id": "EV-3",
      "state": "no_approval_recorded",
      "approval_ids": []
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "approvals": [
    {
      "id": "CAB-5",
      "target": "lab-gateway",
      "action": "cert-rotation",
      "start": "2026-03-10T09:00:00Z",
      "end": "2026-03-10T11:00:00Z"
    },
    {
      "id": "CAB-4",
      "target": "lab-gateway",
      "action": "cert-rotation",
      "start": "2026-03-10T09:30:00Z",
      "end": "2026-03-10T10:30:00Z"
    }
  ],
  "changes": [
    {
      "id": "EV-4",
      "target": "lab-gateway",
      "action": "cert-rotation",
      "time": "2026-03-10T11:00:00+01:00"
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
      "id": "EV-4",
      "state": "within_approved_window",
      "approval_ids": [
        "CAB-4",
        "CAB-5"
      ]
    }
  ]
}
```

## Da discutere al colloquio

Una corrispondenza oraria aiuta il triage, ma serve anche l’identità dell’esecutore per verificare chi ha applicato la modifica.
