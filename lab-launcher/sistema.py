"""Conversa com o Windows, VirtualBox, VMware, rede e SSH."""
import base64
import ctypes
import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import ssl
import struct
import subprocess
import time
import urllib.error
import urllib.request
import webbrowser
from contextlib import contextmanager
from pathlib import Path

import keyring
import paramiko
import psutil

import painel
from config import REDE, SERVICO_SENHAS, USUARIO_VALIDO

SEM_JANELA = getattr(subprocess, "CREATE_NO_WINDOW", 0)
NOVO_CONSOLE = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)


# Na ordem em que dependem uns dos outros, com a porta que cada um abre.
SERVICOS_WAZUH = {"indexer": 9200, "manager": 1514, "dashboard": 443}


class ErroVM(Exception):
    def __init__(self, tipo, mensagem, detalhe=""):
        super().__init__(mensagem)
        self.tipo, self.mensagem, self.detalhe = tipo, mensagem, detalhe


class SenhaRecusada(Exception):
    pass


class ChaveMudou(Exception):
    pass


class ConexaoRecusadaPeloUsuario(Exception):
    pass


# (tipo, trechos procurados na saída, explicação)
ERROS_VBOX = [
    ("memoria", ("VERR_NO_MEMORY", "E_OUTOFMEMORY", "VERR_EM_NO_MEMORY",
                 "VERR_NO_LOW_MEMORY", "not enough memory", "out of memory"),
     "Não há memória suficiente para ligar a VM."),
    ("virtualizacao", ("VERR_VMX_", "VERR_SVM_", "VERR_NEM_", "VT-x", "AMD-V"),
     "A virtualização está indisponível. Ative VT-x/AMD-V na BIOS e verifique se "
     "Hyper-V, WSL2 ou Isolamento de Núcleo estão em conflito. Exige reiniciar."),
    ("disco_cheio", ("VERR_DISK_FULL",), "O disco do computador está cheio."),
    ("rede", ("VERR_INTNET_FLT_IF_NOT_FOUND", "VERR_SUPDRV_COMPONENT_NOT_FOUND",
              "Nonexistent host networking interface"),
     "A placa de rede usada pela VM não existe ou está desativada."),
    ("nao_encontrada", ("VBOX_E_OBJECT_NOT_FOUND", "Could not find a registered machine"),
     "O VirtualBox não tem uma VM com esse nome. Corrija em Configurar."),
    ("arquivo", ("VERR_FILE_NOT_FOUND", "VERR_PATH_NOT_FOUND"),
     "Um arquivo da VM (disco ou configuração) não foi encontrado."),
    ("travada", ("already locked", "is being locked", "VBOX_E_INVALID_OBJECT_STATE"),
     "A VM está travada por outro processo do VirtualBox."),
]


def classificar_erro_vbox(saida):
    baixo = saida.lower()
    for tipo, trechos, msg in ERROS_VBOX:
        if any(t.lower() in baixo for t in trechos):
            return ErroVM(tipo, msg, saida.strip())
    return ErroVM("desconhecido", "O VirtualBox não conseguiu ligar a VM.", saida.strip())


def ler_info_vbox(texto):
    info = {}
    for linha in texto.splitlines():
        k, sep, v = linha.partition("=")
        if sep:
            info[k.strip().strip('"')] = v.strip().strip('"')
    return info


def ler_vmx(texto):
    info = {}
    for linha in texto.splitlines():
        m = re.match(r'\s*([^#=\s]+)\s*=\s*"(.*)"\s*$', linha)
        if m:
            info[m[1].lower()] = m[2]
    return info


def ler_agentes(texto):
    """Saída do agent_control -l -> {nome: status}."""
    return {m[1].strip(): m[2].strip() for m in
            re.finditer(r"ID:\s*\d+,\s*Name:\s*(.+?),\s*IP:\s*[^,]+,\s*(.+)", texto)}


def _primeiro(*caminhos):
    return next((str(c) for c in caminhos if c and Path(c).is_file()), None)


class Sistema:
    demo = False

    def __init__(self, cfg):
        self.cfg = cfg
        self.navegador = self.cert_painel = None
        self.sem_root = set()      # VMs cujo SSH não aceita root: entra a conta admin com sudo
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        vb = os.environ.get("VBOX_MSI_INSTALL_PATH")
        self.vboxmanage = _primeiro(vb and Path(vb) / "VBoxManage.exe",
                                    Path(pf) / "Oracle/VirtualBox/VBoxManage.exe",
                                    shutil.which("VBoxManage"))
        pastas = [Path(p) / "VMware/VMware Workstation" for p in (pf86, pf)]
        self.vmrun = _primeiro(*[p / "vmrun.exe" for p in pastas], shutil.which("vmrun"))
        self.vmware = _primeiro(*[p / "vmware.exe" for p in pastas], shutil.which("vmware"))
        self.diagnostico = Path(__file__).resolve().parent / "diagnostico"
        self.chave = cfg.pasta / "id_ed25519"
        self.hosts = cfg.pasta / "known_hosts"
        self.ssh_config = cfg.pasta / "ssh_config"

    # ---------- processos ----------
    def _rodar(self, args, limite=60):
        try:
            r = subprocess.run(args, capture_output=True, encoding="utf-8", errors="replace",
                               timeout=limite, creationflags=SEM_JANELA,
                               stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise ErroVM("tempo", f"{Path(args[0]).name} não respondeu em {limite}s.")
        except OSError as e:
            raise ErroVM("programa", f"Não foi possível executar {args[0]}.", str(e))
        return r.returncode, r.stdout + r.stderr

    def _vbox(self, *args, limite=60):
        if not self.vboxmanage:
            raise ErroVM("programa", "VirtualBox não encontrado neste computador.")
        cod, saida = self._rodar([self.vboxmanage, *args], limite)
        if cod:
            raise classificar_erro_vbox(saida)
        return saida

    # ---------- memória e disco ----------
    def ram_livre(self):
        return psutil.virtual_memory().available // 2**20

    def ram_total(self):
        return psutil.virtual_memory().total // 2**20

    def maiores_processos(self, n=5):
        soma = {}
        for p in psutil.process_iter(["name", "memory_info"]):
            nome, mem = p.info["name"] or "?", p.info["memory_info"]
            if mem and not nome.lower().startswith(("vbox", "virtualbox", "vmware", "system", "memcompression")):
                soma[nome] = soma.get(nome, 0) + mem.rss // 2**20
        return sorted(soma.items(), key=lambda x: -x[1])[:n]

    def disco_livre_gb(self, vm):
        pasta = self._pasta_vm(vm)
        return psutil.disk_usage(str(pasta)).free / 2**30 if pasta and pasta.exists() else None

    def _pasta_vm(self, vm):
        if vm.hipervisor == "vmware":
            return Path(vm.alvo).parent
        cfg = self._info(vm).get("CfgFile", "").replace("\\\\", "\\")
        return Path(cfg).parent if cfg else None

    # ---------- VMs ----------
    def listar_virtualbox(self):
        return re.findall(r'^"(.+)" \{', self._vbox("list", "vms"), re.M)

    def _info(self, vm):
        return ler_info_vbox(self._vbox("showvminfo", vm.alvo, "--machinereadable"))

    def _vmx(self, vm):
        if not vm.alvo or not Path(vm.alvo).is_file():
            raise ErroVM("nao_encontrada", "Arquivo .vmx não encontrado. Informe o caminho em Configurar.")
        return ler_vmx(Path(vm.alvo).read_text(encoding="utf-8", errors="replace"))

    def estado(self, vm):
        """ligada | desligada | salva | pausada | ocupada | erro"""
        if vm.hipervisor == "virtualbox":
            e = self._info(vm).get("VMState", "")
            return {"running": "ligada", "poweroff": "desligada", "aborted": "desligada",
                    "saved": "salva", "aborted-saved": "salva", "paused": "pausada",
                    "gurumeditation": "erro"}.get(e, "ocupada")
        self._vmx(vm)
        if self._vmware_ligada(vm):
            return "ligada"
        return "salva" if list(Path(vm.alvo).parent.glob("*.vmss")) else "desligada"

    def _vmware_ligada(self, vm):
        alvo = os.path.normcase(os.path.normpath(vm.alvo))
        for p in psutil.process_iter(["name"]):
            if (p.info["name"] or "").lower() == "vmware-vmx.exe":
                try:
                    if any(os.path.normcase(os.path.normpath(a)) == alvo for a in p.cmdline()):
                        return True
                except psutil.Error:
                    pass
        if self.vmrun:
            _, saida = self._rodar([self.vmrun, "-T", "ws", "list"], 30)
            return any(os.path.normcase(os.path.normpath(l.strip())) == alvo
                       for l in saida.splitlines() if l.strip())
        return False

    def ram_vm(self, vm):
        if vm.hipervisor == "virtualbox":
            return int(self._info(vm).get("memory", 0))
        valor = self._vmx(vm).get("memsize", "0")   # pode estar oculto se criptografada
        return int(valor) if valor.isdigit() else 0

    def mudar_ram(self, vm, mb):
        self._vbox("modifyvm", vm.alvo, "--memory", str(mb))

    def liberar_energia(self):
        """Tira o VirtualBox da economia de energia do Windows (pede administrador).

        Sem isso, VMs Red Hat/Rocky em modo oculto podem parar no meio do boot:
        https://www.virtualbox.org/ticket/21985
        """
        if not self.vboxmanage:
            return False
        pasta = Path(self.vboxmanage).parent
        linhas = ["$f = 0"]
        for exe in ("VBoxHeadless.exe", "VirtualBoxVM.exe", "VirtualBox.exe", "VBoxSVC.exe",
                    "VBoxNetDHCP.exe", "VBoxNetNAT.exe"):
            caminho = str(pasta / exe).replace("'", "''")
            linhas.append(f"if (Test-Path '{caminho}') {{ powercfg /powerthrottling disable /path '{caminho}'; "
                          "if ($LASTEXITCODE) { $f = 1 } }")
        linhas.append("exit $f")
        return self._como_admin("\n".join(linhas))

    def _como_admin(self, script):
        cod64 = base64.b64encode(script.encode("utf-16-le")).decode()
        ps = ("$p = Start-Process powershell -Verb RunAs -Wait -PassThru -WindowStyle Hidden "
              f"-ArgumentList '-NoProfile','-EncodedCommand','{cod64}'; "
              "if ($p) { exit $p.ExitCode } else { exit 1 }")
        try:
            return self._rodar(["powershell", "-NoProfile", "-Command", ps], 180)[0] == 0
        except ErroVM:
            return False

    def ligar(self, vm, visivel=False):
        if vm.hipervisor == "virtualbox":
            self._vbox("startvm", vm.alvo, "--type", "gui" if vm.janela or visivel else "headless", limite=180)
            return
        if not self.vmware:
            raise ErroVM("programa", "VMware Workstation não encontrado neste computador.")
        # -x abre a janela e já liga; senhas e perguntas aparecem nela para o usuário.
        try:
            subprocess.Popen([self.vmware, "-x", vm.alvo])
        except OSError as e:
            raise ErroVM("programa", "Não foi possível abrir o VMware.", str(e))

    def continuar_pausada(self, vm):
        self._vbox("controlvm", vm.alvo, "resume")

    def forcar_desligamento(self, vm):
        if vm.hipervisor == "virtualbox":
            self._vbox("controlvm", vm.alvo, "poweroff")
        else:
            self._vmrun_stop(vm, "hard")

    def desligar_por_ssh(self, vm):
        self.executar(vm, "systemctl poweroff", sudo=True)

    def _vmrun_stop(self, vm, modo):
        if not self.vmrun:
            raise ErroVM("programa", "vmrun não encontrado na pasta do VMware.")
        senha = self.senha_cifra(vm)
        cod, saida = self._rodar([self.vmrun, "-T", "ws", *(["-vp", senha] if senha else []),
                                  "stop", vm.alvo, modo], 120)
        if cod:
            cifrada = any(k.startswith("encryption.") for k in self._vmx(vm))
            if cifrada and ("password" in saida.lower() or "encrypt" in saida.lower() or not senha):
                raise ErroVM("cifrada", "O VMware exige a senha de criptografia da VM.", saida.strip())
            raise ErroVM("vmware", "O VMware não aceitou o pedido de desligamento.", saida.strip())

    def foto_da_tela(self, vm):
        """Salva e abre uma imagem da tela da VM, mesmo sem janela."""
        self.diagnostico.mkdir(exist_ok=True)
        arq = self.diagnostico / f"tela-{vm.nome}.png"
        self._vbox("controlvm", vm.alvo, "screenshotpng", str(arq))
        if hasattr(os, "startfile"):
            os.startfile(arq)
        return arq

    def desligar(self, vm):
        if vm.hipervisor == "virtualbox":
            self._vbox("controlvm", vm.alvo, "acpipowerbutton")
            return
        self._vmrun_stop(vm, "soft")

    def travas_orfas(self, vm):
        """Travas .lck só contam como órfãs se nenhum VMware estiver aberto."""
        if vm.hipervisor != "vmware":
            return []
        for p in psutil.process_iter(["name"]):
            if (p.info["name"] or "").lower() in ("vmware.exe", "vmware-vmx.exe", "vmplayer.exe"):
                return []
        return list(Path(vm.alvo).parent.glob("*.lck"))

    def afastar_travas(self, travas):
        """Renomeia em vez de apagar, para ser reversível."""
        for t in travas:
            t.rename(t.with_name(f"{t.name}.antiga-{int(time.time())}"))

    def ip_informado(self, vm):
        """IP da rede do lab visto pelo Guest Additions / VMware Tools."""
        ips = []
        try:
            if vm.hipervisor == "virtualbox":
                saida = self._vbox("guestproperty", "enumerate", vm.alvo)
                ips = re.findall(r"/Net/\d+/V4/IP\D+?(\d+\.\d+\.\d+\.\d+)", saida)
            elif self.vmrun:
                cod, saida = self._rodar([self.vmrun, "-T", "ws", "getGuestIPAddress", vm.alvo], 20)
                ips = [] if cod else [saida.strip()]
        except ErroVM:
            pass
        rede = ipaddress.ip_network(REDE)
        for ip in ips:
            try:
                if ipaddress.ip_address(ip) in rede:
                    return ip
            except ValueError:
                pass
        return None

    # ---------- rede ----------
    def placas_na_rede(self):
        rede = ipaddress.ip_network(REDE)
        ativas = psutil.net_if_stats()
        return [n for n, ends in psutil.net_if_addrs().items()
                if n in ativas and ativas[n].isup and any(
                    e.family == socket.AF_INET and ipaddress.ip_address(e.address) in rede for e in ends)]

    def placas_desativadas(self):
        ps = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
              "@(Get-NetAdapter | Where-Object {$_.Status -eq 'Disabled' -and "
              "$_.InterfaceDescription -match 'VirtualBox|VMware'} | "
              "Select-Object -ExpandProperty Name) | ConvertTo-Json -Compress")
        try:
            cod, saida = self._rodar(["powershell", "-NoProfile", "-Command", ps], 30)
            nomes = json.loads(saida) if not cod and saida.strip() else []
        except (ErroVM, ValueError):
            return []
        return [nomes] if isinstance(nomes, str) else nomes

    def ativar_placa(self, nome):
        """Abre o pedido de administrador do Windows (UAC)."""
        self._como_admin("Enable-NetAdapter -Name '%s' -Confirm:$false" % nome.replace("'", "''"))

    def porta_aberta(self, ip, porta, limite=2):
        try:
            with socket.create_connection((ip, porta), limite):
                return True
        except OSError:
            return False

    def responde_na_rede(self, ip):
        """ARP: funciona mesmo com o firewall do Windows bloqueando ping."""
        if os.name != "nt":
            return False
        destino = struct.unpack("<L", socket.inet_aton(ip))[0]
        mac, tam = ctypes.create_string_buffer(8), ctypes.c_ulong(6)
        r = ctypes.windll.iphlpapi.SendARP(ctypes.c_ulong(destino), ctypes.c_ulong(0),
                                           mac, ctypes.byref(tam))
        return r == 0 and tam.value == 6 and any(mac.raw[:6])

    def dashboard_pronto(self, ip):
        # Certificado autoassinado: aqui só se consulta o status, nada sensível é enviado.
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        abridor = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                              urllib.request.HTTPSHandler(context=ctx))
        try:
            with abridor.open(f"https://{ip}", timeout=5) as r:
                return b"not ready yet" not in r.read(200_000)
        except urllib.error.HTTPError as e:
            return e.code in (401, 403)
        except (OSError, ValueError):
            return False

    def senha_painel(self):
        try:
            return keyring.get_password(SERVICO_SENHAS, f"dashboard:{self.cfg.usuario_painel}")
        except keyring.errors.KeyringError:
            return None

    def guardar_senha_painel(self, senha):
        keyring.set_password(SERVICO_SENHAS, f"dashboard:{self.cfg.usuario_painel}", senha)

    def abrir_painel(self, rodar, ip, senha):
        """Entra no dashboard e abre o navegador já autenticado."""
        # O certificado vem pelo SSH, que já é confiável; assim a senha só vai ao servidor certo.
        _, pem = rodar(f"openssl s_client -connect {ip}:443 </dev/null 2>/dev/null | openssl x509")
        self.cert_painel, spki = painel.ler_certificado(pem)
        cookies = painel.entrar(ip, self.cfg.usuario_painel, senha, self.cert_painel)
        if not self.navegador:
            pf = os.environ.get("ProgramFiles", r"C:\Program Files")
            pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
            local = os.environ.get("LOCALAPPDATA", "")
            exe = _primeiro(*[Path(p) / "Microsoft/Edge/Application/msedge.exe" for p in (pf86, pf)],
                            *[Path(p) / "Google/Chrome/Application/chrome.exe" for p in (pf, pf86, local)])
            if not exe:
                raise painel.ErroPainel("Edge ou Chrome não encontrado.")

            def reautenticar():
                atual = self.senha_painel()
                if not atual:
                    raise painel.SenhaPainelRecusada()
                return painel.entrar(ip, self.cfg.usuario_painel, atual, self.cert_painel)
            self.navegador = painel.Navegador(exe, self.cfg.pasta / "navegador", f"https://{ip}", spki, reautenticar)
        self.navegador.spki = spki
        self.navegador.abrir(cookies)

    def abrir_navegador(self, ip):
        webbrowser.open(f"https://{ip}")

    # ---------- senhas ----------
    def senha(self, vm, usuario=None):
        try:
            return keyring.get_password(SERVICO_SENHAS, f"{vm.nome}:{usuario or vm.usuario}")
        except keyring.errors.KeyringError:
            return None

    def senha_cifra(self, vm):
        try:
            return keyring.get_password(SERVICO_SENHAS, f"{vm.nome}:criptografia")
        except keyring.errors.KeyringError:
            return None

    def guardar_senha_cifra(self, vm, senha):
        keyring.set_password(SERVICO_SENHAS, f"{vm.nome}:criptografia", senha)

    def guardar_senha(self, vm, senha):
        keyring.set_password(SERVICO_SENHAS, f"{vm.nome}:{vm.usuario}", senha)

    # ---------- SSH ----------
    def _garantir_chave(self):
        self.cfg.pasta.mkdir(parents=True, exist_ok=True)
        if self.chave.exists():
            return
        exe = shutil.which("ssh-keygen")
        if not exe:
            raise ErroVM("programa", "Cliente OpenSSH não encontrado. Instale em Recursos opcionais do Windows.")
        cod, saida = self._rodar([exe, "-q", "-t", "ed25519", "-N", "", "-C", "lab-launcher",
                                  "-f", str(self.chave)])
        if cod:
            raise ErroVM("programa", "Não foi possível criar a chave SSH.", saida)

    def _usuario(self, vm):
        return vm.usuario_admin if vm.nome in self.sem_root else vm.usuario

    def _cliente(self, vm, confirmar, usuario=None, **auth):
        c = paramiko.SSHClient()
        if self.hosts.exists():
            c.load_host_keys(str(self.hosts))
        arquivo = str(self.hosts)

        class Perguntar(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, cliente, host, chave):
                digital = "SHA256:" + base64.b64encode(
                    hashlib.sha256(chave.asbytes()).digest()).decode().rstrip("=")
                if not confirmar(digital):
                    raise ConexaoRecusadaPeloUsuario()
                cliente.get_host_keys().add(host, chave.get_name(), chave)
                cliente.save_host_keys(arquivo)

        c.set_missing_host_key_policy(Perguntar())
        try:
            c.connect(vm.ip, username=usuario or self._usuario(vm), timeout=10, banner_timeout=20, auth_timeout=20,
                      allow_agent=False, look_for_keys=False, **auth)
        except paramiko.BadHostKeyException:
            c.close()
            raise ChaveMudou()
        except paramiko.AuthenticationException:
            c.close()
            raise SenhaRecusada()
        except BaseException:
            c.close()
            raise
        return c

    def conectar_com_chave(self, vm, confirmar):
        if not USUARIO_VALIDO.match(vm.usuario):
            raise ErroVM("config", "Usuário SSH vazio ou inválido. Corrija em Configurar.")
        self._garantir_chave()
        self._cliente(vm, confirmar, key_filename=str(self.chave)).close()

    def _comando_chave(self):
        q = shlex.quote(self.chave.with_suffix(".pub").read_text().strip())
        return ("umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && "
                f"(grep -qxF {q} ~/.ssh/authorized_keys || printf '\\n%s\\n' {q} >> ~/.ssh/authorized_keys) && "
                "chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys && "
                "{ command -v restorecon >/dev/null && restorecon -R ~/.ssh; true; }")

    def liberar_root(self, vm, confirmar):
        """Instala a chave no root usando a conta admin. Não altera o sshd_config da VM.

        True se o root já entra. False se o SSH da VM proíbe root: aí o programa segue
        com a conta admin e abre o CMD já em "sudo -i".
        """
        admin = vm.usuario_admin
        if not admin or not USUARIO_VALIDO.match(admin):
            raise SenhaRecusada()
        senha = self.senha(vm, admin)
        try:
            c = self._cliente(vm, confirmar, usuario=admin, key_filename=str(self.chave))
        except SenhaRecusada:
            if not senha:
                raise
            c = self._cliente(vm, confirmar, usuario=admin, password=senha)
        try:
            entrada, saida, _ = c.exec_command(
                "sudo -H -S -p '' sh -c " + shlex.quote(self._comando_chave()), timeout=30)
            entrada.write((senha or "") + "\n")
            entrada.flush()
            entrada.channel.shutdown_write()
            saida.read()
            if saida.channel.recv_exit_status():
                raise SenhaRecusada()
        finally:
            c.close()
        try:
            self._cliente(vm, confirmar, usuario="root", key_filename=str(self.chave)).close()
            return True
        except SenhaRecusada:
            self.sem_root.add(vm.nome)
            return False

    def instalar_chave(self, vm, senha, confirmar):
        self._garantir_chave()
        cmd = self._comando_chave()
        c = self._cliente(vm, confirmar, password=senha)
        try:
            _, out, err = c.exec_command(cmd, timeout=30)
            if out.channel.recv_exit_status():
                raise ErroVM("ssh", "Não foi possível instalar a chave SSH.", err.read().decode(errors="replace"))
        finally:
            c.close()

    def esquecer_host(self, vm):
        if self.hosts.exists():
            linhas = self.hosts.read_text().splitlines()
            self.hosts.write_text("".join(l + "\n" for l in linhas
                                          if vm.ip not in l.split(" ")[0].split(",")))

    @contextmanager
    def sessao(self, vm):
        """Uma única conexão para várias consultas: evita encher o Wazuh de eventos de login."""
        c = self._cliente(vm, lambda _: False, key_filename=str(self.chave))

        def rodar(comando, sudo=False):
            com_sudo = sudo and self._usuario(vm) != "root"
            entrada, saida, _ = c.exec_command(("sudo -S -p '' " if com_sudo else "") + comando, timeout=30)
            if com_sudo:
                entrada.write((self.senha(vm, self._usuario(vm)) or "") + "\n")
                entrada.flush()
            entrada.channel.shutdown_write()
            texto = saida.read().decode(errors="replace")
            return saida.channel.recv_exit_status(), texto
        try:
            yield rodar
        finally:
            c.close()

    def executar(self, vm, comando, sudo=False):
        with self.sessao(vm) as rodar:
            return rodar(comando, sudo)

    def abrir_terminal(self, vm):
        blocos = []
        for v in self.cfg.vms:
            if v.ssh and USUARIO_VALIDO.match(v.usuario):
                blocos.append(f'Host {v.nome}\n  HostName {v.ip}\n  User {self._usuario(v)}\n'
                              f'  IdentityFile "{self.chave.as_posix()}"\n  IdentitiesOnly yes\n'
                              f'  UserKnownHostsFile "{self.hosts.as_posix()}"\n'
                              '  StrictHostKeyChecking yes\n  ServerAliveInterval 30\n'
                              + ('  RequestTTY yes\n  RemoteCommand sudo -i\n' if v.nome in self.sem_root else ''))
        self.ssh_config.write_text("\n".join(blocos), encoding="utf-8")
        # /k mantém o CMD aberto quando a sessão SSH termina.
        cmd = os.environ.get("COMSPEC", "cmd.exe")
        linha = f'"{cmd}" /k "title {vm.nome} & ssh -F "{self.ssh_config}" {vm.nome}"'
        try:
            subprocess.Popen(linha, creationflags=NOVO_CONSOLE)
        except OSError as e:
            raise ErroVM("programa", "Não foi possível abrir o CMD.", str(e))

    # ---------- conferências ----------
    def diferenca_relogio(self, vm):
        """Segundos entre a VM e este computador, descontando a latência."""
        c = self._cliente(vm, lambda _: False, key_filename=str(self.chave))
        try:
            antes = time.time()
            _, out, _ = c.exec_command("date +%s.%N", timeout=15)
            valor = float(out.read().decode().strip())
            return valor - (antes + time.time()) / 2
        finally:
            c.close()

    def agentes(self, rodar):
        cod, texto = rodar("/var/ossec/bin/agent_control -l", sudo=True)
        if cod:
            raise ErroVM("ssh", "Não foi possível consultar os agentes (o usuário precisa de sudo).")
        return ler_agentes(texto)

    def servicos_wazuh(self, rodar, ip):
        """{serviço: pronto | iniciando | parado | falhou}. "Pronto" exige responder, não só estar ativo."""
        _, texto = rodar("systemctl is-active " + " ".join(f"wazuh-{n}" for n in SERVICOS_WAZUH)
                         + "; echo ---; ss -ltnH")
        estados, _, portas = texto.partition("---")
        saida = {}
        for nome, st in zip(SERVICOS_WAZUH, estados.split()):
            if st == "active":
                if nome == "dashboard":
                    responde = self.dashboard_pronto(ip)
                else:
                    responde = re.search(rf":{SERVICOS_WAZUH[nome]}\s", portas) is not None
                saida[nome] = "pronto" if responde else "iniciando"
            else:
                saida[nome] = {"activating": "iniciando", "reloading": "iniciando",
                               "deactivating": "iniciando", "failed": "falhou"}.get(st, "parado")
        if len(saida) < len(SERVICOS_WAZUH):
            raise ErroVM("ssh", "Não consegui ler o estado dos serviços do Wazuh.")
        return saida

    def reiniciar_servico(self, rodar, nome):
        rodar(f"systemctl reset-failed wazuh-{nome}", sudo=True)
        return rodar(f"systemctl restart --no-block wazuh-{nome}", sudo=True)[0] == 0

    def diario_servico(self, rodar, nome):
        return rodar(f"journalctl -u wazuh-{nome} -n 12 --no-pager -o cat", sudo=True)[1].strip()
