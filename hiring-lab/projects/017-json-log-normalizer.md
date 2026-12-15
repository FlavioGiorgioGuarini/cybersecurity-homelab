# 017 · JSON Log Normalizer

Legge righe JSON di un’esportazione, uniforma ora e livello e restituisce gli eventi validi e le righe scartate con motivo.

**Ruolo** SIEM Analyst · [Implementazione Python](../packs/soc/projects.py#L455) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 17
python3 lab.py run 17 --edge
python3 lab.py sample 17 > esempio.json
python3 lab.py run 17 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "lines": [
    "{\"time\":\"2026-03-10T10:00:00+01:00\",\"level\":\"WARN\",\"service\":\"lab-auth\",\"event\":\"retry\"}",
    "",
    "{\"time\":\"2026-03-10T09:00:20Z\",\"level\":\"info\",\"service\":\"lab-auth\",\"event\":\"ready\"}",
    "{broken"
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "events": [
    {
      "timestamp": "2026-03-10T09:00:00Z",
      "severity": "warning",
      "service": "lab-auth",
      "event": "retry"
    },
    {
      "timestamp": "2026-03-10T09:00:20Z",
      "severity": "info",
      "service": "lab-auth",
      "event": "ready"
    }
  ],
  "rejected": [
    {
      "line": 4,
      "reason": "invalid_json"
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "lines": [
    "{\"time\":\"2026-03-10T09:00:00\",\"level\":\"info\",\"service\":\"lab-auth\",\"event\":\"ready\"}",
    "{\"time\":\"2026-03-10T09:00:00Z\",\"level\":\"critical\",\"service\":\"lab-auth\",\"event\":\"ready\"}",
    "[]"
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "events": [],
  "rejected": [
    {
      "line": 1,
      "reason": "invalid_timestamp"
    },
    {
      "line": 2,
      "reason": "unknown_level"
    },
    {
      "line": 3,
      "reason": "missing_or_invalid_field"
    }
  ]
}
```

## Da discutere al colloquio

Rifiutare i timestamp senza offset evita conversioni arbitrarie, ma richiede una correzione a monte prima dell’ingestione.
