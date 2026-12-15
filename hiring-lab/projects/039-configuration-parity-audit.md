# 039 · Configuration Parity Audit

Confronta due configurazioni e restituisce i percorsi divergenti, applicando le eccezioni approvate senza esporre i valori.

**Ruolo** Release Engineer · [Implementazione Python](../packs/release/platform.py#L135) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 39
python3 lab.py run 39 --edge
python3 lab.py sample 39 > esempio.json
python3 lab.py run 39 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "reference": {
    "upstream": "checkout.internal",
    "timeouts": {
      "read_ms": 200,
      "connect_ms": 40
    },
    "workers": 3
  },
  "candidate": {
    "upstream": "checkout.preprod.internal",
    "timeouts": {
      "read_ms": 320,
      "connect_ms": 40
    },
    "workers": 3
  },
  "allowed_difference_paths": [
    "/upstream"
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "BLOCK",
  "differences": [
    {
      "path": "/timeouts/read_ms",
      "kind": "changed"
    }
  ],
  "approved_differences": [
    {
      "path": "/upstream",
      "kind": "changed"
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "reference": {
    "limits": {
      "cache/reads~daily": [
        1,
        2
      ]
    },
    "produce": true
  },
  "candidate": {
    "limits": {
      "cache/reads~daily": [
        2,
        1
      ]
    },
    "produce": 1,
    "region": "eu-south"
  },
  "allowed_difference_paths": [
    "/limits/cache~1reads~0daily",
    "/region"
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "BLOCK",
  "differences": [
    {
      "path": "/produce",
      "kind": "changed"
    }
  ],
  "approved_differences": [
    {
      "path": "/limits/cache~1reads~0daily",
      "kind": "changed"
    },
    {
      "path": "/region",
      "kind": "added"
    }
  ]
}
```

## Da discutere al colloquio

Gli array sono confrontati come valori interi, quindi il riordino di una lista equivalente per l'applicazione appare come deriva.
