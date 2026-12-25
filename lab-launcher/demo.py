"""Simulação: nenhuma VM, rede, senha ou programa real é tocado."""
import time
from contextlib import contextmanager


class SistemaDemo:
    demo = True

    def __init__(self, cfg):
        self.cfg = cfg
        self.estados = {v.nome: "desligada" for v in cfg.vms}
        self.ram = {"wazuh-server": 8192, "srv-app01": 2048, "srv-web01": 2048,
                    "ws-financeiro01": 4096, "atacante": 2048}
        self.quando, self.senhas, self.com_chave, self.confiaveis = {}, {}, set(), set()
        self.atraso = 2
        self.abertos = []

    def _pronta(self, vm):
        return self.estados[vm.nome] == "ligada" and time.time() - self.quando.get(vm.nome, 0) >= self.atraso

    def _por_ip(self, ip):
        return next(v for v in self.cfg.vms if v.ip == ip)

    def ram_total(self): return 16384
    def ram_livre(self):
        # As VMs raramente ocupam tudo o que reservam: simula 70% de uso.
        return int(12600 - sum(self.ram[n] * .7 for n, e in self.estados.items() if e == "ligada"))
    def maiores_processos(self, n=5): return [("chrome.exe", 1850), ("Teams.exe", 720), ("Code.exe", 610)]
    def disco_livre_gb(self, vm): return 80
    def listar_virtualbox(self): return [v.nome for v in self.cfg.vms if v.hipervisor == "virtualbox"]
    def estado(self, vm): return self.estados[vm.nome]
    def ram_vm(self, vm): return self.ram[vm.nome]
    def mudar_ram(self, vm, mb): self.ram[vm.nome] = mb
    def liberar_energia(self): return True
    def desligar_por_ssh(self, vm): pass
    def guardar_senha_cifra(self, vm, senha): pass
    def ligar(self, vm, visivel=False):
        self.estados[vm.nome] = "ligada"
        self.quando[vm.nome] = time.time()
    def continuar_pausada(self, vm): self.ligar(vm)
    def desligar(self, vm): self.estados[vm.nome] = "desligada"
    def forcar_desligamento(self, vm): self.estados[vm.nome] = "desligada"
    def foto_da_tela(self, vm): self.abertos.append("foto"); return "tela simulada"
    def travas_orfas(self, vm): return []
    def afastar_travas(self, travas): pass
    def ip_informado(self, vm): return None
    def placas_na_rede(self): return ["VirtualBox Host-Only (simulada)"]
    def placas_desativadas(self): return []
    def ativar_placa(self, nome): pass
    def porta_aberta(self, ip, porta, limite=2): return self._pronta(self._por_ip(ip))
    def responde_na_rede(self, ip): return self._pronta(self._por_ip(ip))
    def senha_painel(self): return self.senhas.get("painel")
    def guardar_senha_painel(self, senha): self.senhas["painel"] = senha
    def abrir_painel(self, rodar, ip, senha): self.abertos.append(f"https://{ip}")
    def abrir_navegador(self, ip): self.abertos.append(f"https://{ip}")
    def senha(self, vm): return self.senhas.get(vm.nome)
    def guardar_senha(self, vm, senha): self.senhas[vm.nome] = senha
    def conectar_com_chave(self, vm, confirmar):
        from sistema import ConexaoRecusadaPeloUsuario, SenhaRecusada
        if vm.nome not in self.confiaveis:
            if not confirmar("SHA256:simulacao"):
                raise ConexaoRecusadaPeloUsuario()
            self.confiaveis.add(vm.nome)
        if vm.nome not in self.com_chave:
            raise SenhaRecusada()
    def instalar_chave(self, vm, senha, confirmar): self.com_chave.add(vm.nome)
    def liberar_root(self, vm, confirmar): self.com_chave.add(vm.nome); return True
    def esquecer_host(self, vm): self.confiaveis.discard(vm.nome)
    def abrir_terminal(self, vm): self.abertos.append(vm.nome)
    def diferenca_relogio(self, vm): return 0.2
    def agentes(self, rodar):
        return {v.agente: "Active" for v in self.cfg.vms if v.agente and self.estados[v.nome] == "ligada"}
    @contextmanager
    def sessao(self, vm): yield lambda comando, sudo=False: (0, "")
    def servicos_wazuh(self, rodar, ip):
        t = time.time() - self.quando.get("wazuh-server", 0)
        return {n: "pronto" if t >= self.atraso * k else "iniciando"
                for n, k in (("indexer", 2), ("manager", 3), ("dashboard", 4))}
    def reiniciar_servico(self, rodar, nome): return True
    def diario_servico(self, rodar, nome): return "(simulação)"
