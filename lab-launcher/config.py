"""Configuração do laboratório. Nenhuma senha é gravada aqui."""
import json
import os
import re
from dataclasses import asdict, dataclass, fields
from pathlib import Path

LIMITE_S = 300             # tempo para a VM responder na rede
REDE = "10.10.10.0/24"
SERVICO_SENHAS = "LabLauncher"
USUARIO_VALIDO = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")


@dataclass
class VM:
    nome: str
    descricao: str
    hipervisor: str            # "virtualbox" ou "vmware"
    ip: str
    alvo: str = ""             # nome no VirtualBox ou caminho do .vmx
    janela: bool = False
    ssh: bool = False
    usuario: str = ""
    usuario_admin: str = ""    # conta com sudo, usada para liberar a chave do root
    ram_minima: int = 0        # MB; 0 = nunca reduzir
    ram_original: int = 0      # MB; preenchido quando o programa reduz a RAM
    limite_s: int = LIMITE_S
    portas_web: tuple = ()
    agente: str = ""           # nome do agente no Wazuh
    servidor_wazuh: bool = False


def vms_padrao():
    return [
        VM("wazuh-server", "SIEM/XDR e NTP", "virtualbox", "10.10.10.10",
           alvo="wazuh-server", ssh=True, usuario="root", usuario_admin="fabio.adm", servidor_wazuh=True),
        VM("srv-app01", "Servidor de aplicação", "virtualbox", "10.10.10.30",
           alvo="srv-app01", ssh=True, usuario="fabio.adm", ram_minima=1024, agente="srv-app01"),
        VM("srv-web01", "Servidor web (Nginx)", "virtualbox", "10.10.10.40",
           alvo="srv-web01", ssh=True, usuario="fabio.adm", ram_minima=1024, portas_web=(80, 443),
           agente="srv-web01"),
        VM("ws-financeiro01", "Windows 11", "vmware", "10.10.10.20",
           janela=True, agente="ws-financeiro01"),
        VM("atacante", "Kali Linux", "virtualbox", "10.10.10.50",
           alvo="atacante", janela=True),
    ]


PERFIS = {
    "Monitoramento": ["wazuh-server", "srv-app01", "srv-web01", "ws-financeiro01"],
    "Ataque ao app": ["wazuh-server", "srv-app01", "ws-financeiro01", "atacante"],
    "Ataque à web": ["wazuh-server", "srv-web01", "ws-financeiro01", "atacante"],
}


def pasta_dados():
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local/share")
    return Path(base) / "LabLauncher"


class Config:
    def __init__(self, pasta=None):
        self.pasta = Path(pasta) if pasta else pasta_dados()
        self.arquivo = self.pasta / "config.json"
        self.vms = vms_padrao()
        self.usuario_painel = "admin"
        self.energia_ok = False    # economia de energia do Windows já desativada para o VirtualBox
        self.nova = not self.arquivo.exists()
        if not self.nova:
            self._carregar()

    def _carregar(self):
        dados = json.loads(self.arquivo.read_text(encoding="utf-8"))
        salvos = {d.get("nome"): d for d in dados.get("vms", [])}
        self.energia_ok = bool(dados.get("energia_ok"))
        self.usuario_painel = dados.get("usuario_painel") or "admin"
        versao = dados.get("versao", 1)
        validos = {f.name for f in fields(VM)}
        for vm in self.vms:
            for k, v in salvos.get(vm.nome, {}).items():
                if k in validos:
                    setattr(vm, k, tuple(v) if k == "portas_web" else v)
            if versao < 2:
                vm.limite_s = max(vm.limite_s, LIMITE_S)
            if versao < 3 and vm.ssh:
                vm.janela = False     # as Rocky rodam em modo oculto
            if versao < 4 and vm.servidor_wazuh and vm.usuario != "root":
                vm.usuario_admin, vm.usuario = vm.usuario or vm.usuario_admin, "root"

    def salvar(self):
        self.pasta.mkdir(parents=True, exist_ok=True)
        tmp = self.arquivo.with_suffix(".tmp")
        tmp.write_text(json.dumps({"versao": 4, "energia_ok": self.energia_ok,
                                   "usuario_painel": self.usuario_painel, "vms": [asdict(v) for v in self.vms]},
                                  indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.arquivo)
        self.nova = False
