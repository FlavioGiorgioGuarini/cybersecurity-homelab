# 072 · Onboarding Kit Readiness

Calcola quanti kit di onboarding possono essere assemblati per sede dalle scorte e dalla distinta dei componenti.

**Ruolo** IT Operations Technician · [Implementazione Python](../packs/operations/operations.py#L166) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 72
python3 lab.py run 72 --edge
python3 lab.py sample 72 > esempio.json
python3 lab.py run 72 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "recipe": {
    "dock": 1,
    "power-adapter": 1,
    "usb-c-cable": 2
  },
  "stock_by_location": {
    "EMEA": {
      "dock": 3,
      "power-adapter": 2,
      "usb-c-cable": 4
    },
    "APAC": {
      "dock": 4,
      "power-adapter": 5,
      "usb-c-cable": 5
    }
  },
  "requested_kits": 5
}
```

</details>

**Risultato atteso**

```json
{
  "locations": [
    {
      "location": "APAC",
      "ready_kits": 2,
      "bottlenecks": [
        "usb-c-cable"
      ]
    },
    {
      "location": "EMEA",
      "ready_kits": 2,
      "bottlenecks": [
        "power-adapter",
        "usb-c-cable"
      ]
    }
  ],
  "ready_kits": 4,
  "kit_shortfall": 1
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "recipe": {
    "dock": 1,
    "power-adapter": 1,
    "usb-c-cable": 2
  },
  "stock_by_location": {
    "APAC": {
      "dock": 10,
      "power-adapter": 10
    },
    "EMEA": {
      "dock": 5,
      "usb-c-cable": 12
    }
  },
  "requested_kits": 1
}
```

</details>

**Risultato atteso**

```json
{
  "locations": [
    {
      "location": "APAC",
      "ready_kits": 0,
      "bottlenecks": [
        "usb-c-cable"
      ]
    },
    {
      "location": "EMEA",
      "ready_kits": 0,
      "bottlenecks": [
        "power-adapter"
      ]
    }
  ],
  "ready_kits": 0,
  "kit_shortfall": 1
}
```

## Da discutere al colloquio

Spiega quando trasferire componenti tra sedi per colmare una carenza e quale costo o ritardo confrontare.
