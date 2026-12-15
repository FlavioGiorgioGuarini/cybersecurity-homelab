# 084 · Form Label Ledger

Esamina un frammento HTML e restituisce i controlli senza etichetta esplicita, implicita o aria-label rilevata.

**Ruolo** Accessibility QA Engineer · [Implementazione Python](../packs/studio/web.py#L22) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 84
python3 lab.py run 84 --edge
python3 lab.py sample 84 > esempio.json
python3 lab.py run 84 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "html": "<label for=\"mail\">Mail</label><input id=\"mail\"><textarea id=\"bio\"></textarea><input type=\"hidden\" id=\"token\">"
}
```

</details>

**Risultato atteso**

```json
{
  "inspected": 2,
  "needs_label_review": [
    "bio"
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "html": "<label>Nome <input></label><input aria-label=\"Search\"><input placeholder=\"Phone\">"
}
```

</details>

**Risultato atteso**

```json
{
  "inspected": 3,
  "needs_label_review": [
    "control-3"
  ]
}
```

## Da discutere al colloquio

Un controllo segnalato può usare aria-labelledby o ricevere un nome a runtime. Il risultato orienta una verifica nel browser.
