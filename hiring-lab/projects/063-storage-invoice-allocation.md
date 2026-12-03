# 063 · Storage Invoice Allocation

Ripartisce tra i team una fattura di archiviazione in centesimi usando i byte attribuiti a ciascuno.

**Ruolo** FinOps Analyst · [Implementazione Python](../packs/operations/operations.py#L91) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 63
python3 lab.py run 63 --edge
python3 lab.py sample 63 > esempio.json
python3 lab.py run 63 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "invoice_cents": 1001,
  "usage_bytes": {
    "ingest": 300000000000,
    "observability": 100000000000,
    "reporting": 600000000000
  }
}
```

</details>

**Risultato atteso**

```json
{
  "allocated_cents": {
    "ingest": 300,
    "observability": 100,
    "reporting": 601
  },
  "unallocated_cents": 0
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "invoice_cents": 1,
  "usage_bytes": {
    "team-b": 1000000000,
    "team-a": 1000000000,
    "team-c": 0
  }
}
```

</details>

**Risultato atteso**

```json
{
  "allocated_cents": {
    "team-a": 1,
    "team-b": 0,
    "team-c": 0
  },
  "unallocated_cents": 0
}
```

## Da discutere al colloquio

Confronta il criterio dei resti maggiori con il costo di misurare separatamente byte, richieste e trasferimenti.
