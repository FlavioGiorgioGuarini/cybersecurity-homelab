# 040 · Service Selector Audit

Incrocia selettori, namespace e porte dei Service con i pod pronti e individua le porte senza endpoint.

**Ruolo** Platform Engineer · [Implementazione Python](../packs/release/platform.py#L166) · [Catalogo completo](../CATALOG.md)

## Esecuzione

Dalla directory `hiring-lab` esegui i due casi, poi prova un input tuo. Il comando `sample` stampa il formato previsto per questo progetto.

```sh
python3 lab.py run 40
python3 lab.py run 40 --edge
python3 lab.py sample 40 > esempio.json
python3 lab.py run 40 --input esempio.json
```

## Caso di esempio

<details>
<summary>Input JSON</summary>

```json
{
  "services": [
    {
      "service": "catalog",
      "namespace": "catalog-preprod",
      "selector": {
        "app": "catalog"
      },
      "ports": [
        {
          "name": "web",
          "target_port": "http"
        }
      ]
    },
    {
      "service": "catalog-metrics",
      "namespace": "catalog-preprod",
      "selector": {
        "app": "catalog"
      },
      "ports": [
        {
          "name": "scrape",
          "target_port": 9090
        }
      ]
    }
  ],
  "pods": [
    {
      "pod": "catalog-a",
      "namespace": "catalog-preprod",
      "labels": {
        "app": "catalog"
      },
      "ready": true,
      "ip": "10.0.0.21",
      "ports": [
        {
          "name": "http",
          "protocol": "TCP"
        }
      ]
    },
    {
      "pod": "catalog-b",
      "namespace": "catalog-preprod",
      "labels": {
        "app": "catalog"
      },
      "ready": false,
      "ip": "10.0.0.22",
      "ports": [
        {
          "name": "http",
          "protocol": "TCP"
        }
      ]
    },
    {
      "pod": "catalog-a",
      "namespace": "catalog-prod",
      "labels": {
        "app": "catalog"
      },
      "ready": true,
      "ip": "10.1.0.21",
      "ports": [
        {
          "name": "http",
          "protocol": "TCP"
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
  "decision": "PASS",
  "ports_without_endpoints": [],
  "ports": [
    {
      "service": "catalog",
      "port": "web",
      "selected_pods": 2,
      "ready_endpoints": [
        "catalog-a"
      ],
      "namespace": "catalog-preprod"
    },
    {
      "service": "catalog-metrics",
      "port": "scrape",
      "selected_pods": 2,
      "ready_endpoints": [
        "catalog-a"
      ],
      "namespace": "catalog-preprod"
    }
  ]
}
```

## Caso limite

<details>
<summary>Input JSON alternativo</summary>

```json
{
  "services": [
    {
      "service": "catalog",
      "namespace": "catalog-preprod",
      "selector": {
        "app": "catalog"
      },
      "ports": [
        {
          "name": "web",
          "target_port": "http"
        }
      ]
    }
  ],
  "pods": [
    {
      "pod": "catalog-a",
      "namespace": "catalog-preprod",
      "labels": {
        "app": "catalog"
      },
      "ready": true,
      "ip": "10.0.0.21",
      "ports": [
        {
          "name": "http",
          "protocol": "UDP"
        }
      ]
    },
    {
      "pod": "catalog-a",
      "namespace": "catalog-prod",
      "labels": {
        "app": "catalog"
      },
      "ready": true,
      "ip": "10.1.0.21",
      "ports": [
        {
          "name": "http",
          "protocol": "TCP"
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
  "decision": "BLOCK",
  "ports_without_endpoints": [
    "catalog-preprod/catalog/web"
  ],
  "ports": [
    {
      "service": "catalog",
      "port": "web",
      "selected_pods": 1,
      "ready_endpoints": [],
      "namespace": "catalog-preprod"
    }
  ]
}
```

## Da discutere al colloquio

La corrispondenza di una porta numerica è dedotta dalla configurazione, mentre una sonda di rete serve per verificare l'ascolto reale.
