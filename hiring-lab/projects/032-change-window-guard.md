# 032 · Change Window Guard

Verifica con timestamp espliciti che una release cada interamente in una finestra approvata e fuori dai blocchi.

**Ruolo** Release Coordinator · [Implementazione Python](../packs/release/evidence.py#L234) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 32
python3 lab.py run 32 --edge
python3 lab.py sample 32 > esempio.json
python3 lab.py run 32 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "start": "2026-12-03T10:30:00+01:00",
  "end": "2026-12-03T10:00:00Z",
  "windows": [
    {
      "name": "Rome release window",
      "type": "approved",
      "start": "2026-12-03T10:00:00+01:00",
      "end": "2026-12-03T12:00:00+01:00"
    },
    {
      "name": "Payment rehearsal",
      "type": "blackout",
      "start": "2026-12-03T10:00:00Z",
      "end": "2026-12-03T10:20:00Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "ALLOW",
  "covering_windows": [
    "Rome release window"
  ],
  "blackout_conflicts": []
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "start": "2026-12-03T11:15:00+01:00",
  "end": "2026-12-03T11:45:00+01:00",
  "windows": [
    {
      "name": "Rome release window",
      "type": "approved",
      "start": "2026-12-03T10:00:00+01:00",
      "end": "2026-12-03T12:00:00+01:00"
    },
    {
      "name": "Payment rehearsal",
      "type": "blackout",
      "start": "2026-12-03T10:00:00Z",
      "end": "2026-12-03T10:20:00Z"
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "decision": "BLOCK",
  "covering_windows": [
    "Rome release window"
  ],
  "blackout_conflicts": [
    "Payment rehearsal"
  ]
}
```

## Da discutere al colloquio

Gli intervalli con estremo finale escluso permettono cambi consecutivi, con l'eventuale margine operativo definito nel calendario.
