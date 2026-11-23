# Configuração do Sysmon

O laboratório usa a configuração [sysmon-modular](https://github.com/olafhartong/sysmon-modular), de Olaf Hartong (arquivo `sysmonconfig.xml`, versão padrão).

Coloque nesta pasta a cópia exata do `sysmonconfig.xml` instalado no `ws-financeiro01` (`C:\Tools\Sysmon\sysmonconfig.xml`), para que a configuração usada nas detecções fique versionada.

| Item | Valor |
| --- | --- |
| Data da instalação | 18/11/2026 |
| Configuração | sysmon-modular, `sysmonconfig.xml` (padrão) |
| Instalação | `Sysmon64.exe -accepteula -i sysmonconfig.xml` |
| Atualização | `Sysmon64.exe -c novo.xml` |

Eventos usados no projeto: 1 (criação de processo), 3 (conexão de rede), 11 (criação de arquivo) e 13 (valor de registro alterado).
