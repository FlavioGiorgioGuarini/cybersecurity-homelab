# 066 · Skill Based Ticket Assignment

Assegna i ticket in ordine di priorità in base alle competenze richieste e alla capacità residua dei tecnici.

**Ruolo** Service Desk Lead · [Implementazione Python](../packs/operations/operations.py#L262) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 66
python3 lab.py run 66 --edge
python3 lab.py sample 66 > esempio.json
python3 lab.py run 66 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "agents": [
    {
      "id": "desk-a",
      "current_units": 6,
      "capacity_units": 10,
      "skills": [
        "desktop",
        "network"
      ]
    },
    {
      "id": "desk-b",
      "current_units": 2,
      "capacity_units": 8,
      "skills": [
        "desktop"
      ]
    },
    {
      "id": "desk-c",
      "current_units": 3,
      "capacity_units": 6,
      "skills": [
        "network"
      ]
    }
  ],
  "tickets": [
    {
      "id": "T04",
      "priority": 2,
      "skill": "desktop",
      "effort_units": 3
    },
    {
      "id": "T02",
      "priority": 2,
      "skill": "desktop",
      "effort_units": 4
    },
    {
      "id": "T01",
      "priority": 1,
      "skill": "network",
      "effort_units": 3
    },
    {
      "id": "T03",
      "priority": 3,
      "skill": "storage",
      "effort_units": 1
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "assignments": [
    {
      "ticket": "T01",
      "agent": "desk-a"
    },
    {
      "ticket": "T02",
      "agent": "desk-b"
    }
  ],
  "unassigned": [
    {
      "ticket": "T04",
      "reason": "capacity"
    },
    {
      "ticket": "T03",
      "reason": "skill_gap"
    }
  ],
  "final_load_units": {
    "desk-a": 9,
    "desk-b": 6,
    "desk-c": 3
  }
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "agents": [
    {
      "id": "desk-a",
      "current_units": 0,
      "capacity_units": 6,
      "skills": [
        "desktop"
      ]
    },
    {
      "id": "desk-b",
      "current_units": 1,
      "capacity_units": 8,
      "skills": [
        "desktop"
      ]
    }
  ],
  "tickets": [
    {
      "id": "T05",
      "priority": 1,
      "skill": "desktop",
      "effort_units": 3
    },
    {
      "id": "T06",
      "priority": 1,
      "skill": "desktop",
      "effort_units": 3
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "assignments": [
    {
      "ticket": "T05",
      "agent": "desk-a"
    },
    {
      "ticket": "T06",
      "agent": "desk-b"
    }
  ],
  "unassigned": [],
  "final_load_units": {
    "desk-a": 3,
    "desk-b": 4
  }
}
```

## Da discutere al colloquio

Spiega quando una scelta locale sul carico percentuale può sottrarre capacità a una competenza rara.
