# 004 · Process Lineage Review

Confronta le immagini dei processi padre e figlio con le coppie sotto osservazione e restituisce corrispondenze e riferimenti mancanti.

**Ruolo** Endpoint Detection Analyst · [Implementazione Python](../packs/soc/projects.py#L157) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 4
python3 lab.py run 4 --edge
python3 lab.py sample 4 > esempio.json
python3 lab.py run 4 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "rules": [
    {
      "id": "PROC-01",
      "parent": "office-viewer.exe",
      "child": "console.exe"
    }
  ],
  "processes": [
    {
      "host": "desk-lab-02",
      "pid": 320,
      "parent_pid": 245,
      "image": "C:\\Lab\\Console.exe"
    },
    {
      "host": "desk-lab-02",
      "pid": 245,
      "parent_pid": 0,
      "image": "C:\\Lab\\Office-Viewer.exe"
    },
    {
      "host": "desk-lab-02",
      "pid": 330,
      "parent_pid": 245,
      "image": "C:\\Lab\\Preview.exe"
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
      "rule_id": "PROC-01",
      "host": "desk-lab-02",
      "parent_pid": 245,
      "pid": 320,
      "parent_image": "office-viewer.exe",
      "child_image": "console.exe"
    }
  ],
  "unresolved_parents": []
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "rules": [
    {
      "id": "PROC-01",
      "parent": "office-viewer.exe",
      "child": "console.exe"
    }
  ],
  "processes": [
    {
      "host": "desk-lab-03",
      "pid": 320,
      "parent_pid": 245,
      "image": "console.exe"
    },
    {
      "host": "desk-lab-04",
      "pid": 245,
      "parent_pid": 0,
      "image": "office-viewer.exe"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "findings": [],
  "unresolved_parents": [
    {
      "host": "desk-lab-03",
      "pid": 320,
      "parent_pid": 245
    }
  ]
}
```

## Da discutere al colloquio

Una fotografia dei processi può perdere i padri già terminati e il solo nome dell’immagine non distingue binari omonimi.
