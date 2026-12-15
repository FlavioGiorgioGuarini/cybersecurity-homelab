# 006 · Outbound Flow Volume

Somma i byte inviati dalle reti interne verso destinazioni esterne e restituisce le sorgenti che raggiungono la soglia.

**Ruolo** Network Security Analyst · [Implementazione Python](../packs/soc/projects.py#L209) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 6
python3 lab.py run 6 --edge
python3 lab.py sample 6 > esempio.json
python3 lab.py run 6 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "internal_networks": [
    "10.30.0.0/16"
  ],
  "byte_threshold": 750000000,
  "flows": [
    {
      "source": "10.30.4.8",
      "destination": "203.0.113.11",
      "bytes": 480000000
    },
    {
      "source": "10.30.4.8",
      "destination": "198.51.100.31",
      "bytes": 300000000
    },
    {
      "source": "10.30.4.8",
      "destination": "10.30.8.9",
      "bytes": 640000000
    },
    {
      "source": "198.51.100.31",
      "destination": "10.30.4.8",
      "bytes": 980000000
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "byte_threshold": 750000000,
  "findings": [
    {
      "source": "10.30.4.8",
      "outbound_bytes": 780000000,
      "distinct_destinations": 2
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "internal_networks": [
    "2001:db8:20::/48"
  ],
  "byte_threshold": 800,
  "flows": [
    {
      "source": "2001:db8:20::f",
      "destination": "2001:db8:30::1",
      "bytes": 350
    },
    {
      "source": "2001:db8:20::f",
      "destination": "2001:db8:30:0:0:0:0:1",
      "bytes": 450
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "byte_threshold": 800,
  "findings": [
    {
      "source": "2001:db8:20::f",
      "outbound_bytes": 800,
      "distinct_destinations": 1
    }
  ]
}
```

## Da discutere al colloquio

Il confronto è sensato solo tra esportazioni con finestre equivalenti e senza duplicati introdotti da più collettori.
