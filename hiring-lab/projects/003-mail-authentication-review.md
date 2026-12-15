# 003 · Mail Authentication Review

Confronta i risultati di autenticazione registrati dal gateway con il dominio mittente e restituisce l’esito dell’allineamento esatto.

**Ruolo** Email Security Analyst · [Implementazione Python](../packs/soc/projects.py#L127) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 3
python3 lab.py run 3 --edge
python3 lab.py sample 3 > esempio.json
python3 lab.py run 3 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "from_domain": "Billing.Example.Test.",
  "spf": {
    "result": "pass",
    "domain": "bounce.example.test"
  },
  "dkim": {
    "result": "pass",
    "domain": "billing.example.test"
  },
  "dmarc": "pass"
}
```

</details>

**Risultato atteso**

```json
{
  "from_domain": "billing.example.test",
  "spf": "unaligned_pass",
  "dkim": "aligned_pass",
  "gateway_dmarc": "pass",
  "review": "aligned_authentication_observed"
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "from_domain": "office.example.test",
  "spf": {
    "result": "fail",
    "domain": "office.example.test"
  },
  "dmarc": "fail"
}
```

</details>

**Risultato atteso**

```json
{
  "from_domain": "office.example.test",
  "spf": "no_pass_recorded",
  "dkim": "unknown",
  "gateway_dmarc": "fail",
  "review": "incomplete_authentication_evidence"
}
```

## Da discutere al colloquio

Il controllo usa un solo esito DKIM e l’allineamento esatto, quindi i gateway con modalità rilassata possono produrre risultati diversi.
