# 010 · Inventory Hash Matcher

Confronta gli hash degli artefatti inventariati con gli indicatori forniti e restituisce i file concordanti e i record non validi.

**Ruolo** Threat Intelligence Analyst · [Implementazione Python](../packs/soc/projects.py#L308) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 10
python3 lab.py run 10 --edge
python3 lab.py sample 10 > esempio.json
python3 lab.py run 10 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "indicators": [
    {
      "sha256": "abababababababababababababababababababababababababababababababab",
      "label": "lab watchlist"
    },
    {
      "sha256": "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB",
      "label": "review queue"
    }
  ],
  "inventory": [
    {
      "host": "lab-archive",
      "path": "/var/lab/import/record.dat",
      "sha256": "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
    },
    {
      "host": "lab-archive",
      "path": "/var/lab/import/corrupt.dat",
      "sha256": "unknown"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "matches": [
    {
      "host": "lab-archive",
      "path": "/var/lab/import/record.dat",
      "sha256": "abababababababababababababababababababababababababababababababab",
      "labels": [
        "lab watchlist",
        "review queue"
      ]
    }
  ],
  "invalid_inventory": [
    {
      "host": "lab-archive",
      "path": "/var/lab/import/corrupt.dat"
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "indicators": [
    {
      "sha256": "abababababababababababababababababababababababababababababababab",
      "label": "lab watchlist"
    }
  ],
  "inventory": [
    {
      "host": "lab-archive",
      "path": "/var/lab/import/new.dat",
      "sha256": "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "matches": [],
  "invalid_inventory": []
}
```

## Da discutere al colloquio

Un hash esatto fornisce un risultato preciso per il file originario, ma perde la corrispondenza appena il contenuto cambia.
