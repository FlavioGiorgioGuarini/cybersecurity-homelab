# 002 · Dormant Account Review

Confronta l’ultima attività degli account abilitati con una soglia e restituisce le identità da verificare.

**Ruolo** IAM Analyst · [Implementazione Python](../packs/soc/projects.py#L107) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 2
python3 lab.py run 2 --edge
python3 lab.py sample 2 > esempio.json
python3 lab.py run 2 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "as_of": "2026-03-10",
  "inactive_days": 30,
  "accounts": [
    {
      "account": "service-export",
      "enabled": true,
      "last_seen": "2026-02-08"
    },
    {
      "account": "ephemeral-build",
      "enabled": true,
      "last_seen": "2026-03-08"
    },
    {
      "account": "legacy-test",
      "enabled": false,
      "last_seen": "2025-12-01"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "as_of": "2026-03-10",
  "inactive_days": 30,
  "review": [
    {
      "account": "service-export",
      "age_days": 30,
      "reason": "inactivity_threshold_met"
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "as_of": "2026-03-10",
  "inactive_days": 30,
  "accounts": [
    {
      "account": "service-new",
      "enabled": true
    },
    {
      "account": "service-import",
      "enabled": true,
      "last_seen": "2026-03-11"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "as_of": "2026-03-10",
  "inactive_days": 30,
  "review": [
    {
      "account": "service-import",
      "age_days": -1,
      "reason": "future_activity_date"
    },
    {
      "account": "service-new",
      "age_days": null,
      "reason": "activity_unknown"
    }
  ]
}
```

## Da discutere al colloquio

Per motivare una disattivazione serve copertura sulle autenticazioni della sorgente, soprattutto per gli account di servizio usati a intervalli irregolari.
