# 044 · HTTP Contract Compatibility

Confronta operazioni HTTP normalizzate e segnala modifiche ai campi che possono interrompere i consumer esistenti.

**Ruolo** QA Automation Engineer · [Implementazione Python](../packs/release/readiness.py#L9) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 44
python3 lab.py run 44 --edge
python3 lab.py sample 44 > esempio.json
python3 lab.py run 44 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "current": [
    {
      "operation": "POST /orders",
      "request": {
        "customer_id": {
          "type": "string",
          "required": true
        },
        "coupon": {
          "type": "string",
          "required": false
        }
      },
      "response": {
        "order_id": {
          "type": "string",
          "required": true
        },
        "status": {
          "type": "string",
          "required": true
        }
      }
    },
    {
      "operation": "GET /orders/{id}",
      "request": {
        "id": {
          "type": "string",
          "required": true
        }
      },
      "response": {
        "order_id": {
          "type": "string",
          "required": true
        }
      }
    }
  ],
  "proposed": [
    {
      "operation": "POST /orders",
      "request": {
        "customer_id": {
          "type": "string",
          "required": true
        },
        "coupon": {
          "type": "string",
          "required": false
        },
        "currency": {
          "type": "string",
          "required": true
        }
      },
      "response": {
        "order_id": {
          "type": "string",
          "required": true
        },
        "status": {
          "type": "string",
          "required": false
        }
      }
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "compatible": false,
  "breaking": [
    {
      "operation": "GET /orders/{id}",
      "field": null,
      "cause": "operation_removed"
    },
    {
      "operation": "POST /orders",
      "field": "currency",
      "cause": "required_request_field_added"
    },
    {
      "operation": "POST /orders",
      "field": "status",
      "cause": "response_field_became_optional"
    }
  ],
  "added_operations": []
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "current": [
    {
      "operation": "POST /orders",
      "request": {
        "customer_id": {
          "type": "string",
          "required": true
        },
        "coupon": {
          "type": "string",
          "required": false
        }
      },
      "response": {
        "order_id": {
          "type": "string",
          "required": true
        },
        "status": {
          "type": "string",
          "required": true
        }
      }
    }
  ],
  "proposed": [
    {
      "operation": "POST /orders",
      "request": {
        "customer_id": {
          "type": "string",
          "required": true
        },
        "coupon": {
          "type": "string",
          "required": false
        },
        "source": {
          "type": "string",
          "required": false
        }
      },
      "response": {
        "order_id": {
          "type": "string",
          "required": true
        },
        "status": {
          "type": "string",
          "required": true
        }
      }
    },
    {
      "operation": "GET /orders/{id}",
      "request": {
        "id": {
          "type": "string",
          "required": true
        }
      },
      "response": {
        "order_id": {
          "type": "string",
          "required": true
        }
      }
    }
  ]
}
```

</details>

**Risultato atteso**

```json
{
  "compatible": true,
  "breaking": [],
  "added_operations": [
    "GET /orders/{id}"
  ]
}
```

## Da discutere al colloquio

Il modello confronta presenza, tipo e obbligatorietà, mentre vincoli come valori ammessi e formati richiedono una verifica più ricca.
