# 005 · DNS Error Summary

Raggruppa le risposte DNS per client e restituisce i client che superano le soglie di volume e frequenza NXDOMAIN.

**Ruolo** Network Security Analyst · [Implementazione Python](../packs/soc/projects.py#L182) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 5
python3 lab.py run 5 --edge
python3 lab.py sample 5 > esempio.json
python3 lab.py run 5 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "min_queries": 3,
  "nxdomain_percent": 50,
  "queries": [
    {
      "client": "192.0.2.17",
      "name": "old-cache.example.test",
      "rcode": "NXDOMAIN"
    },
    {
      "client": "192.0.2.17",
      "name": "OLD-CACHE.example.test.",
      "rcode": "NXDOMAIN"
    },
    {
      "client": "192.0.2.17",
      "name": "api.example.test",
      "rcode": "NOERROR"
    },
    {
      "client": "192.0.2.19",
      "name": "old-cache.example.test",
      "rcode": "NXDOMAIN"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "clients_reviewed": 2,
  "findings": [
    {
      "client": "192.0.2.17",
      "queries": 3,
      "nxdomain": 2,
      "nxdomain_percent": 66.67,
      "distinct_failed_names": 1
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "min_queries": 2,
  "nxdomain_percent": 50,
  "queries": [
    {
      "client": "192.0.2.17",
      "name": "renamed.example.test",
      "rcode": "nxdomain"
    },
    {
      "client": "192.0.2.17",
      "name": "api.example.test",
      "rcode": "SERVFAIL"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "clients_reviewed": 1,
  "findings": [
    {
      "client": "192.0.2.17",
      "queries": 2,
      "nxdomain": 1,
      "nxdomain_percent": 50.0,
      "distinct_failed_names": 1
    }
  ]
}
```

## Da discutere al colloquio

Un errore di configurazione può produrre molti NXDOMAIN e il numero di nomi distinti aiuta a decidere quali client approfondire.
