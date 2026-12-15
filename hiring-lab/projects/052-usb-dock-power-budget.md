# 052 · USB Dock Power Budget

Calcola il margine di potenza di una dock USB dal limite di ingresso, dalle riserve e dai consumi delle periferiche.

**Ruolo** IT Support Analyst · [Implementazione Python](../packs/operations/operations.py#L8) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 52
python3 lab.py run 52 --edge
python3 lab.py sample 52 > esempio.json
python3 lab.py run 52 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "charger_mw": 100000,
  "dock_input_limit_mw": 90000,
  "dock_reserve_mw": 10000,
  "laptop_reserve_mw": 65000,
  "peripherals_mw": {
    "keyboard": 500,
    "webcam": 2500,
    "external_ssd": 7000
  }
}
```

</details>

**Risultato atteso**

```json
{
  "usable_input_mw": 90000,
  "reserved_mw": 75000,
  "peripheral_budget_mw": 15000,
  "peripheral_draw_mw": 10000,
  "remaining_mw": 5000,
  "decision": "PASS"
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "charger_mw": 65000,
  "dock_input_limit_mw": 90000,
  "dock_reserve_mw": 15000,
  "laptop_reserve_mw": 45000,
  "peripherals_mw": {
    "webcam": 2500,
    "external_ssd": 3500
  }
}
```

</details>

**Risultato atteso**

```json
{
  "usable_input_mw": 65000,
  "reserved_mw": 60000,
  "peripheral_budget_mw": 5000,
  "peripheral_draw_mw": 6000,
  "remaining_mw": -1000,
  "decision": "OVER_LIMIT"
}
```

## Da discutere al colloquio

Spiega come il profilo di ricarica negoziato e i picchi di assorbimento possono cambiare il margine osservato.
