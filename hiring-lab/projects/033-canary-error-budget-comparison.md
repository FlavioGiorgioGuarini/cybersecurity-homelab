# 033 · Canary Error Budget Comparison

Confronta gli errori canary con quelli della baseline e decide se promuovere, bloccare o raccogliere più richieste.

**Ruolo** Site Reliability Engineer · [Implementazione Python](../packs/release/evidence.py#L258) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 33
python3 lab.py run 33 --edge
python3 lab.py sample 33 > esempio.json
python3 lab.py run 33 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "min_requests_each": 2000,
  "max_increase_bps": 15,
  "max_canary_bps": 50,
  "baseline": {
    "requests": 5000,
    "errors": 10
  },
  "canary": {
    "requests": 4000,
    "errors": 16
  }
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "BLOCK",
  "low_volume": [],
  "breaches": [
    "baseline_regression"
  ],
  "rates_bps_ceil": {
    "baseline": 20,
    "canary": 40
  },
  "increase_bps_ceil": 20
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "min_requests_each": 2000,
  "max_increase_bps": 15,
  "max_canary_bps": 50,
  "baseline": {
    "requests": 3000,
    "errors": 3
  },
  "canary": {
    "requests": 0,
    "errors": 0
  }
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "HOLD",
  "low_volume": [
    "canary"
  ],
  "breaches": [],
  "rates_bps_ceil": {
    "baseline": 10,
    "canary": null
  },
  "increase_bps_ceil": null
}
```

## Da discutere al colloquio

La numerosità minima è una soglia operativa e non stima l'incertezza statistica della differenza osservata.
