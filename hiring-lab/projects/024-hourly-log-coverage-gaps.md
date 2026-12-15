# 024 · Hourly Log Coverage Gaps

Distribuisce gli eventi ricevuti in fasce orarie e restituisce le fasce senza eventi per ogni sorgente attesa.

**Ruolo** SIEM Analyst · [Implementazione Python](../packs/soc/projects.py#L651) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 24
python3 lab.py run 24 --edge
python3 lab.py sample 24 > esempio.json
python3 lab.py run 24 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "start": "2026-03-10T08:00:00Z",
  "hours": 3,
  "sources": [
    "gateway",
    "vault"
  ],
  "events": [
    {
      "source": "gateway",
      "time": "2026-03-10T08:05:00Z"
    },
    {
      "source": "gateway",
      "time": "2026-03-10T10:00:00Z"
    },
    {
      "source": "vault",
      "time": "2026-03-10T09:00:00Z"
    },
    {
      "source": "vault",
      "time": "2026-03-10T11:00:00Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "start": "2026-03-10T08:00:00Z",
  "hours": 3,
  "sources": [
    {
      "source": "gateway",
      "observed_hours": 2,
      "missing_hours": [
        "2026-03-10T09:00:00Z"
      ]
    },
    {
      "source": "vault",
      "observed_hours": 1,
      "missing_hours": [
        "2026-03-10T08:00:00Z",
        "2026-03-10T10:00:00Z"
      ]
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "start": "2026-03-10T09:30:00+01:00",
  "hours": 1,
  "sources": [
    "gateway"
  ],
  "events": [
    {
      "source": "gateway",
      "time": "2026-03-10T08:29:59Z"
    },
    {
      "source": "gateway",
      "time": "2026-03-10T09:29:59Z"
    },
    {
      "source": "unregistered",
      "time": "2026-03-10T08:30:00Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "start": "2026-03-10T08:30:00Z",
  "hours": 1,
  "sources": [
    {
      "source": "gateway",
      "observed_hours": 1,
      "missing_hours": []
    }
  ]
}
```

## Da discutere al colloquio

Un’ora senza eventi può essere normale per sorgenti usate di rado e un singolo evento non certifica la completezza della fascia.
