# Configurações do wazuh-server

| Arquivo | Destino no servidor | Fase |
| --- | --- | --- |
| [`shared/windows-workstations/agent.conf`](shared/windows-workstations/agent.conf) | `/var/ossec/etc/shared/windows-workstations/agent.conf` | 1 e 2 |
| [`shared/linux-servers/agent.conf`](shared/linux-servers/agent.conf) | `/var/ossec/etc/shared/linux-servers/agent.conf` | 1 e 2 |
| [`shared/web-servers/agent.conf`](shared/web-servers/agent.conf) | `/var/ossec/etc/shared/web-servers/agent.conf` | 1 e 2 |
| [`ossec.conf.trechos.xml`](ossec.conf.trechos.xml) | Trechos do `/var/ossec/etc/ossec.conf` | 1, 2 e 5 |
| [`ism-retencao-30d.json`](ism-retencao-30d.json) | Dashboard > Index Management > Index policies | 1 |
| [`chrony-servidor.conf`](chrony-servidor.conf) | Trechos do `/etc/chrony.conf` | 0 |

## Criação dos grupos

```bash
sudo /var/ossec/bin/agent_groups -a -g windows-workstations -q
sudo /var/ossec/bin/agent_groups -a -g linux-servers -q
sudo /var/ossec/bin/agent_groups -a -g web-servers -q
```

## Quando reiniciar o quê

| Arquivo alterado | Ação |
| --- | --- |
| `agent.conf` de um grupo | Rodar `verify-agent-conf`. O manager envia o arquivo e cada agente reinicia sozinho; não é preciso reiniciar o manager |
| `ossec.conf` do manager | `sudo systemctl restart wazuh-manager` |
| `filebeat.yml` | `sudo systemctl restart filebeat` |

## Firewall

```bash
sudo firewall-cmd --permanent --add-port={1514,1515,55000}/tcp --add-service=https --add-service=ntp
sudo firewall-cmd --reload
```
