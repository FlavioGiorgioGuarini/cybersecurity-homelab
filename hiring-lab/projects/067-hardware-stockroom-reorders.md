# 067 · Hardware Stockroom Reorder Planner

Calcola il riordino per articolo da scorte, riserve, domanda attesa, tempi di consegna e confezioni.

**Ruolo** IT Asset Analyst · [Implementazione Python](../packs/operations/operations.py#L141) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 67
python3 lab.py run 67 --edge
python3 lab.py sample 67 > esempio.json
python3 lab.py run 67 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "as_of": "2026-08-03",
  "parts": [
    {
      "sku": "SSD-960",
      "on_hand": 18,
      "reserved": 3,
      "lead_days": 5,
      "daily_demand": 2,
      "safety_stock": 12,
      "pack_size": 5,
      "inbound": [
        {
          "units": 4,
          "eta": "2026-08-08"
        },
        {
          "units": 20,
          "eta": "2026-08-09"
        }
      ]
    },
    {
      "sku": "CABLE-C",
      "on_hand": 20,
      "reserved": 2,
      "lead_days": 3,
      "daily_demand": 1,
      "safety_stock": 5,
      "pack_size": 10,
      "inbound": []
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "items": [
    {
      "sku": "CABLE-C",
      "inbound_in_time": 0,
      "projected_units": 15,
      "reorder_units": 0
    },
    {
      "sku": "SSD-960",
      "inbound_in_time": 4,
      "projected_units": 9,
      "reorder_units": 5
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "as_of": "2026-08-03",
  "parts": [
    {
      "sku": "PSU-450",
      "on_hand": 3,
      "reserved": 4,
      "lead_days": 2,
      "daily_demand": 1,
      "safety_stock": 3,
      "pack_size": 4,
      "inbound": [
        {
          "units": 8,
          "eta": "2026-08-02"
        },
        {
          "units": 2,
          "eta": "2026-08-03"
        }
      ]
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "items": [
    {
      "sku": "PSU-450",
      "inbound_in_time": 2,
      "projected_units": -1,
      "reorder_units": 4
    }
  ]
}
```

## Da discutere al colloquio

Spiega come rivedresti scorta di sicurezza e arrivi confermati se i tempi di consegna fossero instabili.
