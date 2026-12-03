# 028 · JUnit Retry Classifier

Raggruppa le sequenze di esiti JUnit per identificare successi, fallimenti e casi passati solo dopo un retry.

**Ruolo** QA Automation Engineer · [Implementazione Python](../packs/release/evidence.py#L139) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 28
python3 lab.py run 28 --edge
python3 lab.py sample 28 > esempio.json
python3 lab.py run 28 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "cases": [
    {
      "case": "CartTest.emptyCart",
      "attempts": [
        "pass"
      ]
    },
    {
      "case": "CheckoutTest.savedCard",
      "attempts": [
        "error",
        "pass"
      ]
    },
    {
      "case": "RefundTest.partialRefund",
      "attempts": [
        "fail",
        "fail"
      ]
    },
    {
      "case": "ShippingTest.islandRates",
      "attempts": [
        "skip"
      ]
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "passed": [
    "CartTest.emptyCart"
  ],
  "recovered": [
    "CheckoutTest.savedCard"
  ],
  "failed": [
    "RefundTest.partialRefund"
  ],
  "skipped": [
    "ShippingTest.islandRates"
  ],
  "inconclusive": [],
  "retry_attempts": 2
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "cases": [
    {
      "case": "InvoiceTest.pdfTax",
      "attempts": [
        "fail",
        "skip"
      ]
    },
    {
      "case": "InvoiceTest.companyName",
      "attempts": [
        "skip",
        "pass"
      ]
    },
    {
      "case": "InvoiceTest.currency",
      "attempts": [
        "error"
      ]
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "passed": [
    "InvoiceTest.companyName"
  ],
  "recovered": [],
  "failed": [
    "InvoiceTest.currency"
  ],
  "skipped": [],
  "inconclusive": [
    "InvoiceTest.pdfTax"
  ],
  "retry_attempts": 2
}
```

## Da discutere al colloquio

Un test recuperato dopo un retry segnala variabilità, ma serve confrontare più esecuzioni per attribuirla.
