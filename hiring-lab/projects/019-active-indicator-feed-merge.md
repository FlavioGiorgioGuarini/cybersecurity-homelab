# 019 · Active Indicator Feed Merge

Unisce gli indicatori ancora validi in più feed locali e restituisce i valori normalizzati con scadenza e provenienza attiva.

**Ruolo** Threat Intelligence Analyst · [Implementazione Python](../packs/soc/projects.py#L511) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 19
python3 lab.py run 19 --edge
python3 lab.py sample 19 > esempio.json
python3 lab.py run 19 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "as_of": "2026-03-10",
  "entries": [
    {
      "kind": "domain",
      "value": "OLD.example.test.",
      "source": "feed-a",
      "expires": "2026-03-10"
    },
    {
      "kind": "domain",
      "value": "old.example.test",
      "source": "feed-b",
      "expires": "2026-03-21"
    },
    {
      "kind": "domain",
      "value": "old.example.test",
      "source": "feed-retired",
      "expires": "2026-03-09"
    },
    {
      "kind": "ip",
      "value": "192.0.2.99",
      "source": "feed-a",
      "expires": "2026-03-17"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "indicators": [
    {
      "kind": "domain",
      "value": "old.example.test",
      "expires": "2026-03-21",
      "sources": [
        "feed-a",
        "feed-b"
      ]
    },
    {
      "kind": "ip",
      "value": "192.0.2.99",
      "expires": "2026-03-17",
      "sources": [
        "feed-a"
      ]
    }
  ],
  "expired_entries": 1,
  "invalid_entries": 0
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "as_of": "2026-03-10",
  "entries": [
    {
      "kind": "ip",
      "value": "192.0.2.999",
      "source": "feed-a",
      "expires": "2026-03-17"
    },
    {
      "kind": "sha256",
      "value": "ab12",
      "source": "feed-b",
      "expires": "2026-03-21"
    },
    {
      "kind": "domain",
      "value": " ",
      "source": "feed-b",
      "expires": "2026-03-21"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "indicators": [],
  "expired_entries": 0,
  "invalid_entries": 3
}
```

## Da discutere al colloquio

La scadenza più lontana conserva gli indicatori finché almeno una fonte li mantiene attivi e va interpretata insieme alla fiducia in quella fonte.
