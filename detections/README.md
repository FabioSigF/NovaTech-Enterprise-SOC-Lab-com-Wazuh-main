# Biblioteca de detecções

Status: **Fase 4 em andamento.** As seis detecções próprias foram validadas no laboratório. Cada uma tem uma ficha com evento de referência, lógica, teste, evidência, falsos positivos e resposta recomendada. A matriz de cobertura dos testes com o Atomic Red Team está em [`../simulations/fase4-cobertura.md`](../simulations/fase4-cobertura.md).

| ID | Detecção | Fonte | MITRE ATT&CK | Regras |
| --- | --- | --- | --- | --- |
| [DET-001](DET-001.md) | Brute force SSH seguido de login bem-sucedido | sshd | T1110.001, T1078 | 100100, 100101 |
| [DET-002](DET-002.md) | Conta adicionada ao grupo Administradores | Windows Security (4720, 4732) | T1136.001, T1098 | 100200, 100201, 100202 |
| [DET-003](DET-003.md) | Persistência em chave Run do registro | Sysmon (13) | T1547.001 | 100300 |
| [DET-004](DET-004.md) | Tentativa de desativar o Microsoft Defender | Sysmon (1), PowerShell (4104), Defender (5001) | T1562.001 | 100400, 100401, 100402 |
| [DET-005](DET-005.md) | PowerShell ofuscado ou download em memória | Sysmon (1), PowerShell (4104) | T1059.001, T1027, T1105 | 100500, 100501 | 
| [DET-006](DET-006.md) | Usuário adicionado ao grupo wheel | auditd | T1098 | 100600 |

As regras estão em [`rules/local_rules.xml`](rules/local_rules.xml).

## Matriz de validação

| ID | Teste | Data | Alerta observado | Nível |
| --- | --- | --- | --- | --- |
| DET-002 | Criação de `suporte.ti` e inclusão em Administradores | 04/12 22:45 | 100202 ×2 e 100201 (correlação) | 8 / 14 |
| DET-003 | Valor `Updater` criado em `HKLM\...\Run` | 04/12 22:52 | 100300 | 12 |
| DET-005 | `powershell.exe -EncodedCommand` | 04/12 22:57 | 100500 | 12 |
| DET-001 | 8 falhas SSH + login do Kali (10.10.10.50) | 13/12 11:14 | 100101 ×2 | 13 |
| DET-006 | `gpasswd -d` / `gpasswd -a` no grupo `wheel` | 03/12 07:54 | 100600 ×2 | 12 |
| DET-006 | `usermod -aG wheel teste.det006` | 13/12 11:35 | 100600 | 12 |
| — | T1548.002 (contorno do UAC) com Invoke-AtomicTest | 02/12 06:52 | Regras nativas 92056, 92046, 92305, 92306, 92213, 92041 | 10 a 15 |

## Achados da fase

- **A cobertura nativa importa.** O contorno do UAC (T1548.002) foi detectado só por regras nativas do Wazuh, com nível até 15. Na DET-002, a regra nativa 60154 também alerta a mudança no grupo Administradores; o valor da nossa regra está na correlação (100201), que o ruleset nativo não faz.
- **O idioma do Windows aparece nos eventos.** No evento 4732, o grupo vem como `Administradores`. Por isso a DET-002 usa o SID `S-1-5-32-544`, que é o mesmo em qualquer idioma.
- **Caminhos do Windows chegam escapados.** No Sysmon, `targetObject` e `image` vêm com barras invertidas duplicadas. A DET-003 e a DET-005 usam `\\+` na regex para aceitar os dois formatos.
- **As regras 115001 a 115005 não batem com o sysmon-modular.** O evento real da DET-003 trouxe `ruleName` igual a `T1060,RunKey`, mas essas regras procuram o formato `technique_id=...,technique_name=...`. Isso explica por que a 115005 não disparou no teste de T1548.002. Pendente: ajustar as regex para o formato do sysmon-modular, ou removê-las se forem redundantes com as regras nativas.

## Ciclo de desenvolvimento

1. Simular o comportamento no endpoint.
2. Encontrar o evento bruto nos archives e copiar o JSON.
3. Verificar se alguma regra nativa já dispara.
4. Escrever a regra em `rules/local_rules.xml`.
5. Testar no `/var/ossec/bin/wazuh-logtest`.
6. Reiniciar o manager e validar no dashboard.
7. Testar uma ação legítima parecida (falso positivo).
8. Preencher a ficha a partir do [modelo](DET-000-modelo.md).
