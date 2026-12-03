# 020 · Detection Quality Metrics

Confronta gli esiti di una regola con le etichette attese e restituisce la matrice di confusione, la precisione e il richiamo.

**Ruolo** Detection Engineer · [Implementazione Python](../packs/soc/projects.py#L552) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 20
python3 lab.py run 20 --edge
python3 lab.py sample 20 > esempio.json
python3 lab.py run 20 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "observations": [
    {
      "actual_positive": true,
      "alert_fired": true
    },
    {
      "actual_positive": true,
      "alert_fired": true
    },
    {
      "actual_positive": true,
      "alert_fired": false
    },
    {
      "actual_positive": false,
      "alert_fired": true
    },
    {
      "actual_positive": false,
      "alert_fired": false
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "true_positive": 2,
  "false_positive": 1,
  "true_negative": 1,
  "false_negative": 1,
  "precision": 0.6667,
  "recall": 0.6667
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "observations": [
    {
      "actual_positive": true,
      "alert_fired": false
    },
    {
      "actual_positive": false,
      "alert_fired": false
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "true_positive": 0,
  "false_positive": 0,
  "true_negative": 1,
  "false_negative": 1,
  "precision": null,
  "recall": 0.0
}
```

## Da discutere al colloquio

Precisione e richiamo dipendono dalla qualità delle etichette e vanno interpretati tenendo conto della frequenza degli eventi positivi nel campione.
