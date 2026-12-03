# 046 · Cache Origin Headroom

Stima il carico all'origine con cache calda e fredda usando traffico e tasso di hit per route.

**Ruolo** Site Reliability Engineer · [Implementazione Python](../packs/release/readiness.py#L71) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 46
python3 lab.py run 46 --edge
python3 lab.py sample 46 > esempio.json
python3 lab.py run 46 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "origin_budget_rps": 850,
  "routes": [
    {
      "route": "/catalog",
      "traffic_rps": 4000,
      "hit_rate_bps": 9500
    },
    {
      "route": "/checkout",
      "traffic_rps": 330,
      "hit_rate_bps": 0
    },
    {
      "route": "/search",
      "traffic_rps": 900,
      "hit_rate_bps": 8000
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "steady_origin_rps_ceil": 710,
  "steady_headroom_rps_floor": 140,
  "cold_origin_rps": 5230,
  "steady_over_budget": false,
  "cold_over_budget": true,
  "origin_rps_by_route_ceil": {
    "/catalog": 200,
    "/checkout": 330,
    "/search": 180
  }
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "origin_budget_rps": 3,
  "routes": [
    {
      "route": "/deals",
      "traffic_rps": 3,
      "hit_rate_bps": 3333
    },
    {
      "route": "/offers",
      "traffic_rps": 3,
      "hit_rate_bps": 6667
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "steady_origin_rps_ceil": 3,
  "steady_headroom_rps_floor": 0,
  "cold_origin_rps": 6,
  "steady_over_budget": false,
  "cold_over_budget": true,
  "origin_rps_by_route_ceil": {
    "/deals": 3,
    "/offers": 1
  }
}
```

## Da discutere al colloquio

Un profilo di traffico stazionario è utile per il dimensionamento iniziale e va completato con misure dei picchi.
