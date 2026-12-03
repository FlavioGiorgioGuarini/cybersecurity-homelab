# 029 · Quarantine Expiry Audit

Confronta scadenze e responsabili della quarantena dei test con una data di riferimento e segnala le voci da rivedere.

**Ruolo** QA Automation Engineer · [Implementazione Python](../packs/release/evidence.py#L160) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 29
python3 lab.py run 29 --edge
python3 lab.py sample 29 > esempio.json
python3 lab.py run 29 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "as_of": "2026-12-03",
  "notice_days": 7,
  "entries": [
    {
      "case": "PaymentTest.wallet",
      "expires_on": "2026-12-02",
      "owner": "payments-qa"
    },
    {
      "case": "StockTest.reserve",
      "expires_on": "2026-12-10",
      "owner": ""
    },
    {
      "case": "RatesTest.holiday",
      "expires_on": "2026-12-11",
      "owner": "shipping-qa"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "expired": [
    "PaymentTest.wallet"
  ],
  "due_soon": [
    "StockTest.reserve"
  ],
  "unowned": [
    "StockTest.reserve"
  ],
  "requires_review": true
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "as_of": "2026-12-03",
  "notice_days": 0,
  "entries": [
    {
      "case": "CatalogTest.slug",
      "expires_on": "2026-12-03",
      "owner": "catalog-qa"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "expired": [],
  "due_soon": [
    "CatalogTest.slug"
  ],
  "unowned": [],
  "requires_review": false
}
```

## Da discutere al colloquio

Il giorno di scadenza è compreso nel periodo di validità, una scelta da allineare al calendario del team.
