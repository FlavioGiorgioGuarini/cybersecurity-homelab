# 011 · Network Range Classification

Confronta gli indirizzi con i CIDR configurati e restituisce l’etichetta dell’intervallo più specifico.

**Ruolo** Network Security Analyst · [Implementazione Python](../packs/soc/projects.py#L327) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 11
python3 lab.py run 11 --edge
python3 lab.py sample 11 > esempio.json
python3 lab.py run 11 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "ranges": [
    {
      "cidr": "10.40.0.0/16",
      "label": "workstations"
    },
    {
      "cidr": "10.40.9.0/24",
      "label": "restricted"
    }
  ],
  "addresses": [
    "10.40.9.14",
    "10.40.5.14",
    "192.0.2.40"
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "addresses": [
    {
      "address": "10.40.9.14",
      "range": "10.40.9.0/24",
      "label": "restricted"
    },
    {
      "address": "10.40.5.14",
      "range": "10.40.0.0/16",
      "label": "workstations"
    },
    {
      "address": "192.0.2.40",
      "range": null,
      "label": "unclassified"
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "ranges": [
    {
      "cidr": "0.0.0.0/0",
      "label": "default-v4"
    },
    {
      "cidr": "2001:db8::/32",
      "label": "documentation-v6"
    }
  ],
  "addresses": [
    "2001:0db8:0000::0002",
    "198.51.100.7",
    "fd00::7"
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "addresses": [
    {
      "address": "2001:db8::2",
      "range": "2001:db8::/32",
      "label": "documentation-v6"
    },
    {
      "address": "198.51.100.7",
      "range": "0.0.0.0/0",
      "label": "default-v4"
    },
    {
      "address": "fd00::7",
      "range": null,
      "label": "unclassified"
    }
  ]
}
```

## Da discutere al colloquio

La scelta del prefisso più lungo risolve le sovrapposizioni, mentre un inventario CIDR incompleto lascia parte del traffico senza contesto.
