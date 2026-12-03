# 009 · Scheduled Task Drift

Confronta due inventari di attività pianificate e restituisce aggiunte, rimozioni e campi modificati.

**Ruolo** Endpoint Security Analyst · [Implementazione Python](../packs/soc/projects.py#L290) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 9
python3 lab.py run 9 --edge
python3 lab.py sample 9 > esempio.json
python3 lab.py run 9 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "baseline": [
    {
      "host": "desk-lab-11",
      "name": "ArchiveLogs",
      "executable": "archive.exe",
      "principal": "svc-archive",
      "trigger": "daily"
    },
    {
      "host": "desk-lab-11",
      "name": "OldExport",
      "executable": "export.exe",
      "principal": "svc-export",
      "trigger": "weekly"
    }
  ],
  "observed": [
    {
      "host": "desk-lab-11",
      "name": "ArchiveLogs",
      "executable": "archive.exe",
      "principal": "svc-report",
      "trigger": "hourly"
    },
    {
      "host": "desk-lab-11",
      "name": "VerifyArchives",
      "executable": "verify.exe",
      "principal": "svc-archive",
      "trigger": "daily"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "changes": [
    {
      "host": "desk-lab-11",
      "name": "ArchiveLogs",
      "change": "modified",
      "fields": [
        "principal",
        "trigger"
      ]
    },
    {
      "host": "desk-lab-11",
      "name": "OldExport",
      "change": "removed"
    },
    {
      "host": "desk-lab-11",
      "name": "VerifyArchives",
      "change": "added"
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "baseline": [
    {
      "host": "desk-lab-11",
      "name": "ArchiveLogs",
      "executable": "archive.exe",
      "principal": "svc-archive",
      "trigger": "daily"
    }
  ],
  "observed": [
    {
      "host": "desk-lab-11",
      "name": "ArchiveLogs",
      "executable": "archive.exe",
      "principal": "svc-archive",
      "trigger": "daily"
    },
    {
      "host": "desk-lab-12",
      "name": "ArchiveLogs",
      "executable": "archive.exe",
      "principal": "svc-archive",
      "trigger": "daily"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "changes": [
    {
      "host": "desk-lab-12",
      "name": "ArchiveLogs",
      "change": "added"
    }
  ]
}
```

## Da discutere al colloquio

La baseline deve essere recente e approvata, perché le normali attività di manutenzione possono modificare i task.
