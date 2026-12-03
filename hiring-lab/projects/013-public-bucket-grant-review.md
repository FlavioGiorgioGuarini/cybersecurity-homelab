# 013 · Public Bucket Grant Review

Legge i permessi di un inventario di bucket e restituisce le concessioni ampie e lo stato del blocco configurato.

**Ruolo** Cloud Security Analyst · [Implementazione Python](../packs/soc/projects.py#L367) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 13
python3 lab.py run 13 --edge
python3 lab.py sample 13 > esempio.json
python3 lab.py run 13 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "buckets": [
    {
      "name": "lab-evidence",
      "public_access_block": false,
      "grants": [
        {
          "principal": "authenticated_users",
          "permission": "READ"
        },
        {
          "principal": "svc-archive",
          "permission": "WRITE"
        }
      ]
    },
    {
      "name": "lab-internal",
      "public_access_block": true,
      "grants": [
        {
          "principal": "team-lab",
          "permission": "READ"
        }
      ]
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "findings": [
    {
      "bucket": "lab-evidence",
      "state": "no_block_recorded",
      "grants": [
        {
          "principal": "authenticated_users",
          "permission": "READ"
        }
      ]
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "buckets": [
    {
      "name": "lab-published",
      "public_access_block": true,
      "grants": [
        {
          "principal": "all_users",
          "permission": "READ"
        },
        {
          "principal": "all_users",
          "permission": "READ"
        }
      ]
    },
    {
      "name": "lab-unknown",
      "grants": [
        {
          "principal": "all_users",
          "permission": "READ"
        }
      ]
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "findings": [
    {
      "bucket": "lab-published",
      "state": "block_recorded",
      "grants": [
        {
          "principal": "all_users",
          "permission": "READ"
        }
      ]
    },
    {
      "bucket": "lab-unknown",
      "state": "block_status_unknown",
      "grants": [
        {
          "principal": "all_users",
          "permission": "READ"
        }
      ]
    }
  ]
}
```

## Da discutere al colloquio

La raggiungibilità effettiva dipende anche dalle policy ereditate e dai controlli del fornitore assenti dall’esportazione.
