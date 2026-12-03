# 086 · Basket Penny Split

Ripartisce uno sconto in centesimi sulle righe del carrello e riconcilia esattamente il totale.

**Ruolo** Commerce QA Engineer · [Implementazione Python](../packs/studio/web.py#L57) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 86
python3 lab.py run 86 --edge
python3 lab.py sample 86 > esempio.json
python3 lab.py run 86 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "lines": {
    "A": 100,
    "B": 100,
    "C": 100
  },
  "discount_cents": 10
}
```

</details>

**Risultato atteso**

```json
{
  "discount_by_line": {
    "A": 4,
    "B": 3,
    "C": 3
  },
  "net_cents": 290
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "lines": {
    "gift": 0
  },
  "discount_cents": 0
}
```

</details>

**Risultato atteso**

```json
{
  "discount_by_line": {
    "gift": 0
  },
  "net_cents": 0
}
```

## Da discutere al colloquio

Il metodo dei resti maggiori assegna l’ultimo centesimo in base al resto e usa l’identificatore di riga per sciogliere le parità.
