# DET-XXX — Nome da detecção

| Campo | Valor |
| --- | --- |
| ID da regra | 1XXXXX |
| Nível | |
| Justificativa do nível | |
| Tática MITRE ATT&CK | |
| Técnica MITRE ATT&CK | |
| Fonte de dados | |
| Pré-requisitos | (ex.: Sysmon com evento 13 ativo) |
| Status | Rascunho / Testada / Validada |

## Objetivo

O que esta detecção identifica e por que importa para a NovaTech.

## Evento bruto de referência

```json
(cole aqui o JSON do evento, tirado dos archives)
```

## Lógica da regra

```xml
(regra exatamente como está em detections/rules/)
```

## Como testar

1. Comando exato que gera o comportamento.
2. Resultado esperado no `wazuh-logtest`.
3. Resultado esperado no dashboard.

## Evidência

Print do alerta e JSON em `simulations/`.

## Falsos positivos conhecidos

O que pode disparar esta regra de forma legítima e como tratar.

## Resposta recomendada ao analista

Primeiros passos de investigação e contenção.
