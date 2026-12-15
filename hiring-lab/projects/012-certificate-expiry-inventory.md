# 012 · Certificate Expiry Inventory

Legge le date di scadenza di un inventario e restituisce per ogni endpoint i giorni rimanenti e lo stato.

**Ruolo** Security Operations Analyst · [Implementazione Python](../packs/soc/projects.py#L347) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 12
python3 lab.py run 12 --edge
python3 lab.py sample 12 > esempio.json
python3 lab.py run 12 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "as_of": "2026-03-10",
  "due_within_days": 14,
  "certificates": [
    {
      "endpoint": "auth.example.test:443",
      "not_after": "2026-03-24"
    },
    {
      "endpoint": "reports.example.test:443",
      "not_after": "2026-05-01"
    },
    {
      "endpoint": "archive.example.test:443",
      "not_after": "2026-03-09"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "as_of": "2026-03-10",
  "certificates": [
    {
      "endpoint": "archive.example.test:443",
      "days_remaining": -1,
      "state": "expired"
    },
    {
      "endpoint": "auth.example.test:443",
      "days_remaining": 14,
      "state": "due"
    },
    {
      "endpoint": "reports.example.test:443",
      "days_remaining": 52,
      "state": "current"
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
  "due_within_days": 7,
  "certificates": [
    {
      "endpoint": "forms.example.test:443"
    },
    {
      "endpoint": "auth.example.test:443",
      "not_after": "2026-03-10"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "as_of": "2026-03-10",
  "certificates": [
    {
      "endpoint": "auth.example.test:443",
      "days_remaining": 0,
      "state": "due"
    },
    {
      "endpoint": "forms.example.test:443",
      "days_remaining": null,
      "state": "unknown"
    }
  ]
}
```

## Da discutere al colloquio

Una data senza orario è adatta alla pianificazione dei rinnovi, mentre la scadenza esatta richiede l’ora presente nel certificato.
