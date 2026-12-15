# 064 · Cloud Invoice Variance

Confronta due fatture per servizio e mostra variazioni, voci nuove o rimosse e scostamenti oltre soglia.

**Ruolo** FinOps Analyst · [Implementazione Python](../packs/operations/operations.py#L115) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 64
python3 lab.py run 64 --edge
python3 lab.py sample 64 > esempio.json
python3 lab.py run 64 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "previous_cents": {
    "compute": 220000,
    "database": 50000,
    "logging": 7500
  },
  "current_cents": {
    "compute": 237500,
    "logging": 7500,
    "queue": 3000
  },
  "threshold_cents": 5000
}
```

</details>

**Risultato atteso**

```json
{
  "services": [
    {
      "service": "compute",
      "previous_cents": 220000,
      "current_cents": 237500,
      "delta_cents": 17500,
      "status": "increase",
      "flagged": true
    },
    {
      "service": "database",
      "previous_cents": 50000,
      "current_cents": 0,
      "delta_cents": -50000,
      "status": "removed",
      "flagged": true
    },
    {
      "service": "logging",
      "previous_cents": 7500,
      "current_cents": 7500,
      "delta_cents": 0,
      "status": "unchanged",
      "flagged": false
    },
    {
      "service": "queue",
      "previous_cents": 0,
      "current_cents": 3000,
      "delta_cents": 3000,
      "status": "new",
      "flagged": false
    }
  ],
  "total_delta_cents": -29500
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "previous_cents": {
    "transfer": 12000,
    "cache": 9000
  },
  "current_cents": {
    "transfer": 7000,
    "cache": 4000
  },
  "threshold_cents": 5000
}
```

</details>

**Risultato atteso**

```json
{
  "services": [
    {
      "service": "cache",
      "previous_cents": 9000,
      "current_cents": 4000,
      "delta_cents": -5000,
      "status": "decrease",
      "flagged": false
    },
    {
      "service": "transfer",
      "previous_cents": 12000,
      "current_cents": 7000,
      "delta_cents": -5000,
      "status": "decrease",
      "flagged": false
    }
  ],
  "total_delta_cents": -10000
}
```

## Da discutere al colloquio

Spiega quando una soglia assoluta in centesimi va affiancata a una soglia percentuale.
