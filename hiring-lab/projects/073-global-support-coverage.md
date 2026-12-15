# 073 · Global Support Coverage

Unisce turni di supporto con fusi orari diversi e indica i periodi senza copertura nella finestra richiesta.

**Ruolo** Service Desk Lead · [Implementazione Python](../packs/operations/operations.py#L189) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 73
python3 lab.py run 73 --edge
python3 lab.py sample 73 > esempio.json
python3 lab.py run 73 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "from": "2026-01-12T00:00:00Z",
  "until": "2026-01-13T00:00:00Z",
  "shifts": [
    {
      "team": "APAC",
      "from": "2026-01-12T09:00:00+09:00",
      "until": "2026-01-12T18:00:00+09:00"
    },
    {
      "team": "EMEA",
      "from": "2026-01-12T09:30:00+01:00",
      "until": "2026-01-12T18:00:00+01:00"
    },
    {
      "team": "Americas",
      "from": "2026-01-12T12:30:00-05:00",
      "until": "2026-01-12T19:00:00-05:00"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "required_seconds": 86400,
  "covered_seconds": 84600,
  "gaps": [
    {
      "from": "2026-01-12T17:00:00Z",
      "until": "2026-01-12T17:30:00Z",
      "seconds": 1800
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "from": "2026-01-12T08:00:00Z",
  "until": "2026-01-12T12:00:00Z",
  "shifts": [
    {
      "team": "APAC",
      "from": "2026-01-12T06:00:00Z",
      "until": "2026-01-12T09:00:00Z"
    },
    {
      "team": "EMEA",
      "from": "2026-01-12T09:00:00Z",
      "until": "2026-01-12T13:00:00Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "required_seconds": 14400,
  "covered_seconds": 14400,
  "gaps": []
}
```

## Da discutere al colloquio

Spiega perché gli offset espliciti permettono il confronto dei turni ma non generano ricorrenze con l'ora legale.
