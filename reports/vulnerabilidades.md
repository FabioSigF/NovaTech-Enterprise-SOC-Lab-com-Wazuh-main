# Relatório de gestão de vulnerabilidades — NovaTech

**Status:** em andamento (Fase 2)

## 1. Linha de base

Total de CVEs por ativo antes de qualquer correção (módulo Vulnerability Detection). Exportação completa em `vulnerabilidades-baseline.csv`.

| Ativo | Crítica | Alta | Média | Baixa |
| --- | --- | --- | --- | --- |
| ws-financeiro01 | | | | |
| srv-app01 | | | | |
| srv-web01 | | | | |

## 2. Política de priorização (fictícia, NovaTech)

O CVSS sozinho não define a ordem de correção. A exploração ativa pesa mais que a nota.

| Prioridade | Critério | Prazo |
| --- | --- | --- |
| P1 | No catálogo KEV da CISA, ou exploit público e ativo exposto | 7 dias |
| P2 | CVSS ≥ 9,0 sem exploração conhecida | 15 dias |
| P3 | CVSS entre 7,0 e 8,9 sem exploração conhecida | 30 dias |
| P4 | Demais | Próxima janela de manutenção |

## 3. Cenário: 7-Zip desatualizado na estação do Financeiro

Instalado propositalmente o 7-Zip 24.08 no `ws-financeiro01`. A CVE-2025-0411 (contorno do Mark-of-the-Web) afeta versões anteriores à 24.09 e consta no catálogo KEV da CISA.

| CVE | Ativo | Software | CVSS | KEV | EPSS | Prioridade | Ação | Detectada em | Corrigida em |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| CVE-2025-0411 | ws-financeiro01 | 7-Zip 24.08 | 7.0 | Sim | | P1 | Atualizar 7-Zip | | |

**Tempo entre detecção e correção (MTTR):** _a preencher_

**Justificativa da prioridade:** apesar da severidade "alta" (e não crítica), a vulnerabilidade tem exploração confirmada, e o 7-Zip não se atualiza sozinho, o que a torna comum em estações corporativas.

## 4. Vulnerabilidades remanescentes

As três CVEs mais críticas que permaneceram nos outros ativos, com o plano para cada uma.

| CVE | Ativo | Software | CVSS | Prioridade | Plano |
| --- | --- | --- | --- | --- | --- |
| | | | | | |
