# 053 · Support QA Sample Allocation

Distribuisce il campione di revisione tra le code usando volumi, capienza e obiettivi minimi di rappresentazione.

**Ruolo** Support Quality Analyst · [Implementazione Python](../packs/operations/operations.py#L239) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 53
python3 lab.py run 53 --edge
python3 lab.py sample 53 > esempio.json
python3 lab.py run 53 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "sample_size": 12,
  "min_per_queue": 2,
  "queue_volumes": {
    "authentication": 35,
    "billing": 15,
    "onboarding": 2
  }
}
```

</details>

**Risultato atteso**

```json
{
  "sample_by_queue": {
    "authentication": 6,
    "billing": 4,
    "onboarding": 2
  },
  "sampled_tickets": 12,
  "unfilled_sample_slots": 0,
  "meets_queue_minima": true
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "sample_size": 2,
  "min_per_queue": 1,
  "queue_volumes": {
    "billing": 4,
    "devices": 2,
    "network": 2
  }
}
```

</details>

**Risultato atteso**

```json
{
  "sample_by_queue": {
    "billing": 1,
    "devices": 1,
    "network": 0
  },
  "sampled_tickets": 2,
  "unfilled_sample_slots": 0,
  "meets_queue_minima": false
}
```

## Da discutere al colloquio

Spiega come scegliere tra rappresentatività proporzionale e quote minime quando il campione è piccolo.
