# 096 · Stick Noise Envelope

Stima una zona morta candidata dalla distanza massima del joystick a riposo più un margine esplicito.

**Ruolo** Hardware QA Engineer · [Implementazione Python](../packs/studio/games.py#L135) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 96
python3 lab.py run 96 --edge
python3 lab.py sample 96 > esempio.json
python3 lab.py run 96 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "idle_xy": [
    [
      0,
      0
    ],
    [
      0.03,
      0.04
    ]
  ],
  "margin": 0.02
}
```

</details>

**Risultato atteso**

```json
{
  "samples": 2,
  "peak_idle_radius": 0.05,
  "deadzone_candidate": 0.07
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "idle_xy": [
    [
      0.8,
      0.6
    ]
  ],
  "margin": 0.1
}
```

</details>

**Risultato atteso**

```json
{
  "samples": 1,
  "peak_idle_radius": 1.0,
  "deadzone_candidate": 1.0
}
```

## Da discutere al colloquio

Un campione anomalo allarga la zona morta. Una seconda sessione può misurare il costo in sensibilità con il controller in uso.
