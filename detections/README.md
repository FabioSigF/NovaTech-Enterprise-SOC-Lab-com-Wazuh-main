# Biblioteca de detecções

Status: **Fase 3, ainda não iniciada.** As detecções abaixo estão planejadas; cada uma ganha uma ficha a partir do [modelo](DET-000-modelo.md).

| ID | Detecção | Fonte | MITRE ATT&CK | Status |
| --- | --- | --- | --- | --- |
| DET-001 | Brute force SSH seguido de login bem-sucedido | sshd | T1110.001 | ⏳ Planejada |
| DET-002 | Conta adicionada ao grupo Administradores | Windows Security (4732) | T1098 | ⏳ Planejada |
| DET-003 | Persistência em chave Run do registro | Sysmon (13) | T1547.001 | ⏳ Planejada |
| DET-004 | Tentativa de desativar o Microsoft Defender | Sysmon / Defender | T1562.001 | ⏳ Planejada |
| DET-005 | PowerShell ofuscado ou download em memória | PowerShell (4104) | T1059.001 | ⏳ Planejada |
| DET-006 | Usuário adicionado ao grupo wheel | auditd | T1098 | ⏳ Planejada |

## Ciclo de desenvolvimento

1. Simular o comportamento no endpoint.
2. Encontrar o evento bruto nos archives e copiar o JSON.
3. Verificar se alguma regra nativa já dispara.
4. Escrever a regra em `rules/local_rules.xml`.
5. Testar no `/var/ossec/bin/wazuh-logtest`.
6. Reiniciar o manager e validar no dashboard.
7. Testar uma ação legítima parecida (falso positivo).
8. Preencher a ficha.

## Insumos já coletados na Fase 2

- Comparação Sysmon (evento 13, na hora) × FIM do registro (varredura a cada 10 min) para a chave `Run`: base da DET-003.
