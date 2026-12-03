# 090 · Locale Fallback Trace

Applica preferenze linguistiche ordinate a un set di traduzioni disponibili e identifica la preferenza soddisfatta.

**Ruolo** Localization Engineer · [Implementazione Python](../packs/studio/knowledge.py#L197) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 90
python3 lab.py run 90 --edge
python3 lab.py sample 90 > esempio.json
python3 lab.py run 90 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "available": [
    "en",
    "zh-Hans",
    "it"
  ],
  "preferences": [
    "ru",
    "zh-Hans-CN",
    "it"
  ],
  "default": "en"
}
```

</details>

**Risultato atteso**

```json
{
  "locale": "zh-Hans",
  "matched": "zh-Hans-CN"
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "available": [
    "it",
    "en"
  ],
  "preferences": [
    "pt-BR"
  ],
  "default": "it"
}
```

</details>

**Risultato atteso**

```json
{
  "locale": "it",
  "matched": null
}
```

## Da discutere al colloquio

La politica riduce progressivamente i sottotag. Le preferenze devono arrivare già ordinate e il valore predefinito deve essere pubblicato.
