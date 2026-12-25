"""Fluxo do laboratório: decide a ordem, espera, trata erros e resume."""
import threading
import time

import paramiko

from painel import ErroPainel, SenhaPainelRecusada
from sistema import ChaveMudou, ConexaoRecusadaPeloUsuario, ErroVM, SenhaRecusada

FOLGA_MB = 1024
OK, AVISO, FALHA = "ok", "aviso", "falha"


class Cancelado(Exception):
    pass


class Motor:
    # segundos
    pausa_servicos, carencia, dashboard_preso, limite_servicos = 10, 60, 240, 720

    """ui precisa de: log(msg, nivel), status(vm, texto, nivel),
    perguntar(titulo, texto, opcoes) -> índice (fechar = última opção),
    pedir_senha(vm, texto) -> str ou None."""

    def __init__(self, cfg, sistema, ui, intervalo=3):
        self.cfg, self.s, self.ui = cfg, sistema, ui
        self.intervalo = intervalo
        self.cancelar = threading.Event()
        self.perguntar_ram = True
        self.wazuh_ok = False
        self.resultado = {}

    # ---------- apoio ----------
    def _checar(self):
        if self.cancelar.is_set():
            raise Cancelado()

    def _esperar(self, teste, limite, aviso_apos=None, aviso=None, progresso=None, pausa=None):
        inicio = time.monotonic()
        proximo = 30
        while True:
            self._checar()
            if teste():
                return True
            passou = time.monotonic() - inicio
            if passou >= limite:
                return False
            if aviso and passou >= aviso_apos:
                self.ui.log(aviso, AVISO)
                aviso = None
            if progresso and passou >= proximo:
                self.ui.log(f"{progresso} ({proximo}s de {limite:.0f}s)")
                proximo += 30
            self.cancelar.wait(pausa or self.intervalo)

    def _marcar(self, vm, nivel, texto):
        ordem = {OK: 0, AVISO: 1, FALHA: 2}
        nivel_ant, textos = self.resultado.get(vm.nome, (OK, []))
        pior = max(nivel, nivel_ant, key=ordem.get)
        self.resultado[vm.nome] = (pior, textos + [texto])
        self.ui.status(vm.nome, texto, pior)
        self.ui.log(f"{vm.nome}: {texto}", nivel)

    # ---------- fluxo principal ----------
    def iniciar(self, nomes):
        self.resultado = {}
        self.wazuh_ok = False
        vms = [v for v in self.cfg.vms if v.nome in nomes]
        wazuh = next((v for v in vms if v.servidor_wazuh), None)
        prontas, painel = [], None
        try:
            self._verificar_rede()
            self._verificar_energia(vms)
            for vm in vms:
                self._checar()
                try:
                    pronta = self._subir(vm)
                except ErroVM as e:
                    self._marcar(vm, FALHA, e.mensagem)
                    if e.detalhe:
                        self.ui.log("   " + e.detalhe[:600], FALHA)
                    pronta = False
                if pronta:
                    prontas.append(vm)
                    if vm is wazuh:
                        painel = threading.Thread(target=self._servicos, args=(vm,), daemon=True)
                        painel.start()
                elif vm is wazuh and len(vms) > 1 and self.ui.perguntar(
                        "Wazuh indisponível", "O wazuh-server não ficou pronto. Sem ele não há "
                        "monitoramento nem NTP.\n\nContinuar com as outras VMs?",
                        ["Continuar", "Parar aqui"]) == 1:
                    raise Cancelado()
            if wazuh in prontas:
                self._relogios(wazuh, prontas)
                if painel:
                    painel.join()
                self._checar()
                if self.wazuh_ok:
                    self._agentes(wazuh, prontas)
                elif any(v.agente for v in prontas):
                    self.ui.log("Agentes não conferidos: o Wazuh não está completo.", AVISO)
            elif not wazuh and any(v.agente for v in prontas):
                self._conferir_no_wazuh_ligado(prontas)
        except Cancelado:
            self.cancelar.set()
            if painel:
                painel.join(15)
            self.ui.log("Processo interrompido. As VMs já ligadas continuam ligadas.", AVISO)
            self._estado_apos_parar(vms)
        self._resumo(vms)
        return self.resultado

    def _conferir_no_wazuh_ligado(self, prontas):
        """VM ligada depois do Wazuh: confere relógio e agente no servidor que já está no ar."""
        wazuh = next(v for v in self.cfg.vms if v.servidor_wazuh)
        try:
            if self.s.estado(wazuh) != "ligada" or not self.s.porta_aberta(wazuh.ip, 22):
                return
        except ErroVM:
            return
        self._relogios(wazuh, prontas)
        self._agentes(wazuh, prontas)

    def _estado_apos_parar(self, vms):
        for vm in vms:
            if vm.nome in self.resultado:
                continue
            try:
                ligada = self.s.estado(vm) == "ligada"
            except ErroVM:
                ligada = False
            self._marcar(vm, AVISO, "ligada, mas não terminei de verificar" if ligada else "não iniciada")

    def _verificar_energia(self, vms):
        if self.cfg.energia_ok or not any(v.hipervisor == "virtualbox" for v in vms):
            return
        if self.ui.perguntar(
                "Ajuste único no Windows", "O Windows 11 limita programas sem janela, e isso faz as VMs Rocky "
                "pararem no meio da inicialização em modo oculto.\n\nDesativar esse limite só para o VirtualBox? "
                "O Windows vai pedir permissão de administrador uma vez.", ["Aplicar ajuste", "Agora não"]) == 1:
            self.ui.log("Ajuste de energia não aplicado: VMs em modo oculto podem travar ao iniciar.", AVISO)
        elif self.s.liberar_energia():
            self.cfg.energia_ok = True
            self.cfg.salvar()
            self.ui.log("Ajuste de energia aplicado ao VirtualBox", OK)
        else:
            self.ui.log("O ajuste de energia falhou ou foi recusado. Vou perguntar de novo na próxima vez.", AVISO)

    def _verificar_rede(self):
        placas = self.s.placas_na_rede()
        if not placas:
            for nome in self.s.placas_desativadas():
                if self.ui.perguntar("Placa de rede desativada",
                                     f"A placa “{nome}” está desativada e pode ser a da rede do laboratório."
                                     "\n\nReativar? O Windows vai pedir permissão de administrador.",
                                     ["Reativar", "Não"]) == 0:
                    self.s.ativar_placa(nome)
                    self._esperar(self.s.placas_na_rede, 15)
            placas = self.s.placas_na_rede()
        if not placas:
            self.ui.log("Este computador não tem IP na rede 10.10.10.x.", AVISO)
            if self.ui.perguntar("Rede do laboratório", "Nenhuma placa deste computador está na rede "
                                 "10.10.10.x. SSH e dashboard provavelmente não vão abrir.",
                                 ["Continuar assim mesmo", "Parar"]) == 1:
                raise Cancelado()
        elif len(placas) > 1:
            self.ui.log("Mais de uma placa na rede 10.10.10.x (" + ", ".join(placas) +
                        "). Isso pode desviar o tráfego.", AVISO)
        else:
            self.ui.log(f"Rede do laboratório: {placas[0]}", OK)

    # ---------- ligar uma VM ----------
    def _subir(self, vm):
        self.ui.status(vm.nome, "verificando", "andamento")
        estado = self.s.estado(vm)
        if estado == "erro":
            raise ErroVM("erro", "A VM travou (Guru Meditation). Feche-a pelo VirtualBox antes de tentar.")
        if estado == "ocupada":
            self._esperar(lambda: self.s.estado(vm) != "ocupada", 60)
            estado = self.s.estado(vm)
            if estado == "ocupada":
                raise ErroVM("travada", "A VM está ocupada em outra operação.")
        if estado == "ligada":
            self.ui.log(f"{vm.nome}: já estava ligada", OK)
        elif estado == "pausada":
            self.s.continuar_pausada(vm)
        else:
            self._verificar_disco(vm)
            if self.s.responde_na_rede(vm.ip):
                self.ui.log(f"{vm.nome}: outro equipamento já responde em {vm.ip}; possível IP duplicado.", AVISO)
            if not self._ligar(vm, estado):
                self._marcar(vm, AVISO, "não ligada, por escolha sua")
                return False
        self._checar()
        return self._aguardar_pronta(vm, estado == "ligada")

    def _verificar_disco(self, vm):
        livre = self.s.disco_livre_gb(vm)
        if livre is None:
            return
        if livre < 1:
            raise ErroVM("disco_cheio", f"Só {livre:.1f} GB livres no disco da VM. Libere espaço antes de ligar.")
        if livre < 5:
            self.ui.log(f"{vm.nome}: apenas {livre:.1f} GB livres no disco.", AVISO)

    def _ligar(self, vm, estado, visivel=False):
        if vm.ram_original and estado == "desligada":
            self.s.mudar_ram(vm, vm.ram_original)
            self.ui.log(f"{vm.nome}: RAM devolvida para {vm.ram_original} MB", OK)
            vm.ram_original = 0
            self.cfg.salvar()
        ram = self.s.ram_vm(vm)
        livre = self.s.ram_livre()
        if ram and livre < ram + FOLGA_MB:
            self.ui.log(f"{vm.nome}: precisa de {ram} MB e há {livre} MB livres.", AVISO)
            if self.perguntar_ram and not self._tratar_ram(vm, estado, False):
                return False

        travas = self.s.travas_orfas(vm)
        if travas and self.ui.perguntar(
                "VM travada", f"Há {len(travas)} trava(s) antiga(s) em {vm.nome}, e o VMware está fechado."
                "\n\nAfastar as travas? Elas são renomeadas, não apagadas.",
                ["Afastar", "Manter"]) == 0:
            self.s.afastar_travas(travas)

        tentativas = 0
        while True:
            self._checar()
            self.ui.status(vm.nome, "ligando", "andamento")
            try:
                self.s.ligar(vm, **({"visivel": True} if visivel else {}))
                break
            except ErroVM as e:
                tentativas += 1
                if e.tipo == "memoria" and tentativas <= 3:
                    self.ui.log(f"{vm.nome}: {e.mensagem}", AVISO)
                    if not self._tratar_ram(vm, estado, True):
                        return False
                elif e.tipo == "travada" and tentativas <= 3:
                    self.ui.log(f"{vm.nome}: travada, nova tentativa em instantes", AVISO)
                    self.cancelar.wait(self.intervalo * 3)
                else:
                    raise
        if vm.hipervisor == "vmware":
            aviso = ("Confira a janela do VMware: ela pode estar pedindo a senha da VM ou "
                     "perguntando se a VM foi movida ou copiada.")
            if not self._esperar(lambda: self.s.estado(vm) == "ligada", 180, 30, aviso):
                raise ErroVM("tempo", "O VMware não ligou a VM em 3 minutos. Veja a mensagem na janela dele.")
        return True

    def _tratar_ram(self, vm, estado, falhou):
        """True para tentar ligar; False para pular a VM."""
        while True:
            self._checar()
            ram, livre = self.s.ram_vm(vm), self.s.ram_livre()
            if not falhou and livre >= ram + FOLGA_MB:
                return True
            lista = "\n".join(f"  • {n}: {m} MB" for n, m in self.s.maiores_processos())
            opcoes = [("continuar", "Tentar de novo" if falhou else "Ligar assim mesmo")]
            if not falhou:
                opcoes.append(("medir", "Fechei programas, medir de novo"))
            pode = (vm.hipervisor == "virtualbox" and estado == "desligada"
                    and 0 < vm.ram_minima < ram)
            if pode:
                opcoes.append(("reduzir", f"Reduzir para {vm.ram_minima} MB"))
            opcoes.append(("pular", "Não ligar esta VM"))
            i = self.ui.perguntar(
                f"Pouca memória para {vm.nome}",
                f"A VM usa {ram} MB e há {livre} MB livres."
                "\n\nLigar sem memória suficiente deixa tudo lento."
                f"\n\nProgramas que mais usam memória:\n{lista}",
                [t for _, t in opcoes])
            acao = opcoes[i][0]
            if acao == "continuar":
                return True
            if acao == "pular":
                return False
            if acao == "reduzir":
                # Grava antes de alterar, para nunca perder o valor original.
                vm.ram_original = ram
                self.cfg.salvar()
                self.s.mudar_ram(vm, vm.ram_minima)
                self.ui.log(f"{vm.nome}: RAM reduzida de {ram} para {vm.ram_minima} MB nesta sessão", AVISO)
                return True

    # ---------- esperar e abrir ----------
    def _aguardar_ssh(self, vm, ja_ligada):
        """Espera a porta 22. Se não vier, mostra o que dá para fazer."""
        limite = min(60, vm.limite_s) if ja_ligada else vm.limite_s
        while not self._esperar(lambda: self.s.porta_aberta(vm.ip, 22), limite,
                                progresso=f"{vm.nome}: ligada, esperando o sistema responder em {vm.ip}"):
            achado = self.s.ip_informado(vm)
            if achado and achado != vm.ip:
                raise ErroVM("ip", f"O IP mudou: a VM está em {achado}, não em {vm.ip}. Fixe o IP na VM.")
            na_rede = self.s.responde_na_rede(vm.ip)
            motivo = ("A rede da VM responde, mas o SSH não. O serviço sshd ou o firewall pode estar com problema."
                      if na_rede else "A VM está ligada, mas não aparece na rede. O sistema pode ter travado "
                      "ao iniciar.")
            self.ui.log(f"{vm.nome}: {motivo}", AVISO)
            opcoes = [("esperar", "Esperar mais 3 minutos")]
            if vm.hipervisor == "virtualbox":
                opcoes += [("foto", "Ver a tela da VM"),
                           ("reiniciar", "Forçar o desligamento e religar, com a tela visível desta vez")]
            opcoes.append(("desistir", "Desistir desta VM"))
            while True:
                i = self.ui.perguntar(
                    f"{vm.nome} não respondeu", f"{motivo}\n\nMemória livre agora: {self.s.ram_livre()} MB."
                    "\n\nForçar o desligamento equivale a tirar da tomada: use só se a tela mostrar que travou.",
                    [t for _, t in opcoes])
                acao = opcoes[i][0]
                if acao != "foto":
                    break
                try:
                    self.ui.log(f"{vm.nome}: imagem da tela em {self.s.foto_da_tela(vm)}")
                except (ErroVM, OSError) as e:
                    self.ui.log(f"{vm.nome}: não foi possível capturar a tela ({e})", AVISO)
            if acao == "desistir":
                raise ErroVM("ssh" if na_rede else "rede", motivo)
            limite = 180
            if acao == "reiniciar":
                self.s.forcar_desligamento(vm)
                if not self._esperar(lambda: self.s.estado(vm) == "desligada", 30):
                    raise ErroVM("travada", "A VM não desligou. Feche-a pelo VirtualBox.")
                if not self._ligar(vm, "desligada", visivel=True):
                    self._marcar(vm, AVISO, "não ligada, por escolha sua")
                    return False
                limite = vm.limite_s
        return True

    def _aguardar_pronta(self, vm, ja_ligada=False):
        self.ui.status(vm.nome, "aguardando resposta", "andamento")
        if not vm.ssh:
            if self._esperar(lambda: self.s.responde_na_rede(vm.ip) or self.s.ip_informado(vm), vm.limite_s,
                             progresso=f"{vm.nome}: ligada, esperando aparecer na rede"):
                achado = None if self.s.responde_na_rede(vm.ip) else self.s.ip_informado(vm)
                if achado and achado != vm.ip:
                    self._marcar(vm, AVISO, f"ligada, mas com IP {achado} em vez de {vm.ip}")
                else:
                    self._marcar(vm, OK, "ligada e na rede")
            else:
                dica = (" Confira no Virtual Network Editor se a VMnet3 aponta para o adaptador "
                        "Host-Only do VirtualBox." if vm.hipervisor == "vmware" else "")
                self._marcar(vm, AVISO, f"ligada, mas sem resposta em {vm.ip}.{dica}")
            return True

        if not self._aguardar_ssh(vm, ja_ligada):
            return False
        acesso = self._acesso_ssh(vm)
        if acesso is False:
            return True   # ligada; o motivo já foi registrado
        try:
            self.s.abrir_terminal(vm)
            if acesso:
                self._marcar(vm, OK, "ligada, CMD com SSH aberto")
            else:
                self._marcar(vm, AVISO, "CMD aberto; digite a senha do SSH nele")
        except ErroVM as e:
            self._marcar(vm, AVISO, e.mensagem)
        if vm.portas_web and not self._esperar(
                lambda: any(self.s.porta_aberta(vm.ip, p) for p in vm.portas_web), 60):
            self._marcar(vm, AVISO, "SSH funciona, mas o serviço web não responde")
        return True

    def _acesso_ssh(self, vm):
        """True: entra com a chave. None: o CMD vai pedir a senha. False: não conectar."""
        def confirmar(digital):
            return self.ui.perguntar(
                f"Primeira conexão com {vm.nome}",
                f"Identidade de {vm.ip}:\n{digital}\n\nPara conferir, rode na VM:\n"
                "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub",
                ["Confiar", "Cancelar"]) == 0

        senha, digitadas, trocou = self.s.senha(vm), 0, False
        try_chave = True
        try_admin = vm.usuario == "root" and bool(vm.usuario_admin)
        falhas_rede = 0
        while True:
            self._checar()
            try:
                if try_chave:
                    self.s.conectar_com_chave(vm, confirmar)
                    return True
                if try_admin:
                    try_admin = False
                    try:
                        if self.s.liberar_root(vm, confirmar):
                            self.ui.log(f"{vm.nome}: acesso root por chave configurado", OK)
                        else:
                            self.ui.log(f"{vm.nome}: o SSH da VM proíbe root. Entrei com {vm.usuario_admin}, "
                                        "e o CMD abre em sudo -i.", AVISO)
                        return True
                    except SenhaRecusada:
                        self.ui.log(f"{vm.nome}: não consegui liberar o root com {vm.usuario_admin}; "
                                    "tentando a senha do root", AVISO)
                if not senha:
                    if digitadas >= 2:
                        self._marcar(vm, AVISO, "ligada, mas a senha foi recusada; parei para não bloquear a conta")
                        return None
                    texto = "Senha recusada. Tente mais uma vez." if digitadas else f"Informe a senha do SSH ({vm.usuario})."
                    senha = self.ui.pedir_senha(vm, texto)
                    if not senha:
                        self._marcar(vm, AVISO, "ligada, sem acesso SSH (senha não informada)")
                        return None
                    digitadas += 1
                self.s.instalar_chave(vm, senha, confirmar)
                if digitadas:
                    try:
                        self.s.guardar_senha(vm, senha)
                    except Exception:
                        self.ui.log(f"{vm.nome}: não foi possível guardar a senha no Windows", AVISO)
                self.ui.log(f"{vm.nome}: chave SSH instalada", OK)
                self.s.conectar_com_chave(vm, confirmar)
                return True
            except SenhaRecusada:
                if not try_chave and senha is None:
                    raise ErroVM("ssh", "O servidor recusou o acesso.")
                if not try_chave:
                    senha = None
                try_chave = False
            except ChaveMudou:
                if trocou or self.ui.perguntar(
                        "Identidade da VM mudou",
                        f"{vm.nome} ({vm.ip}) apresentou uma chave diferente da conhecida.\n\nÉ normal se você "
                        "recriou a VM. Se não recriou, pode ser IP duplicado ou interceptação.",
                        ["Eu recriei a VM, aceitar", "Não conectar"]) == 1:
                    self._marcar(vm, AVISO, "ligada, SSH não aberto: identidade da VM mudou")
                    return False
                trocou = True
                self.s.esquecer_host(vm)
            except ConexaoRecusadaPeloUsuario:
                self._marcar(vm, AVISO, "ligada, SSH não aberto por escolha sua")
                return False
            except (paramiko.SSHException, OSError, EOFError) as e:
                falhas_rede += 1
                if falhas_rede >= 4:
                    raise ErroVM("ssh", "A conexão SSH caiu repetidamente.", str(e))
                self.cancelar.wait(self.intervalo)

    def _servicos(self, wazuh):
        """Acompanha indexer, manager e dashboard até responderem; reinicia uma vez o que cair."""
        self.ui.log("Conferindo os serviços do Wazuh. Costuma levar alguns minutos; "
                    "abro o dashboard quando ele responder.")
        quedas = 0
        memoria = {"inicio": time.monotonic(), "antes": {}, "reiniciados": {}, "base": None}
        while True:
            try:
                with self.s.sessao(wazuh) as rodar:
                    self.wazuh_ok = self._acompanhar_servicos(wazuh, rodar, memoria)
                return
            except Cancelado:
                self._marcar(wazuh, AVISO, "serviços do Wazuh não conferidos até o fim")
                return
            except Exception as e:
                quedas += 1
                if quedas >= 4:
                    self._marcar(wazuh, AVISO, f"não consegui conferir os serviços do Wazuh ({e})")
                    return
                self.cancelar.wait(self.pausa_servicos)

    def _acompanhar_servicos(self, wazuh, rodar, m):
        simbolo = {"pronto": "✓", "iniciando": "…", "parado": "parado", "falhou": "falhou"}
        while True:
            self._checar()
            st = self.s.servicos_wazuh(rodar, wazuh.ip)
            agora = time.monotonic()
            passou = agora - m["inicio"]
            for nome, e in st.items():
                if e != m["antes"].get(nome):
                    self.ui.log(f"   wazuh-{nome}: {e}", {"pronto": OK, "falhou": FALHA}.get(e, ""))
            m["antes"] = st
            self.ui.status(wazuh.nome, " · ".join(f"{n} {simbolo[e]}" for n, e in st.items()), "andamento")
            if all(e == "pronto" for e in st.values()):
                self._marcar(wazuh, OK, "indexer, manager e dashboard prontos")
                self._entrar_no_painel(wazuh, rodar)
                return True

            # O dashboard só tem como responder depois do indexer.
            if st["indexer"] != "pronto":
                m["base"] = None
            elif m["base"] is None:
                m["base"] = agora
            for nome, e in st.items():
                caiu = e == "falhou" or (e == "parado" and passou > self.carencia)
                preso = (nome == "dashboard" and e == "iniciando" and m["base"] is not None
                         and agora - m["base"] > self.dashboard_preso)
                if nome in m["reiniciados"]:
                    if caiu and agora - m["reiniciados"][nome] > self.carencia:
                        return self._servico_falhou(wazuh, rodar, nome, "não ficou de pé nem após reiniciar")
                elif caiu or preso:
                    self.ui.log(f"   wazuh-{nome}: {'sem resposta' if preso else e}, reiniciando o serviço", AVISO)
                    if not self.s.reiniciar_servico(rodar, nome):
                        return self._servico_falhou(wazuh, rodar, nome, "está parado e não consegui reiniciar (sudo)")
                    m["reiniciados"][nome] = agora
                    if nome == "indexer":
                        break
            if passou > self.limite_servicos:
                faltam = [n for n, e in st.items() if e != "pronto"]
                return self._servico_falhou(wazuh, rodar, faltam[0], "não respondeu no tempo limite; pendentes: "
                                            + ", ".join(faltam))
            self.cancelar.wait(self.pausa_servicos)

    def _entrar_no_painel(self, wazuh, rodar):
        senha, digitada = self.s.senha_painel(), False
        try:
            for _ in range(3):
                if not senha:
                    senha = self.ui.pedir_senha(
                        wazuh, f"Senha do dashboard (usuário {self.cfg.usuario_painel})." if not digitada
                        else "Senha do dashboard recusada. Tente de novo.", False)
                    digitada = True
                    if not senha:
                        break
                try:
                    self.s.abrir_painel(rodar, wazuh.ip, senha)
                except SenhaPainelRecusada:
                    self.ui.log("Dashboard: usuário ou senha recusados", AVISO)
                    senha, digitada = None, True
                    continue
                if digitada:
                    self.s.guardar_senha_painel(senha)
                self.ui.log("Dashboard aberto e autenticado", OK)
                return
            motivo = "sem uma senha válida"
        except Exception as e:      # o login é uma conveniência: nunca derruba o restante
            motivo = str(e) or type(e).__name__
        self.ui.log(f"Dashboard aberto sem login automático: {motivo}", AVISO)
        self.s.abrir_navegador(wazuh.ip)

    def abrir_painel(self):
        """Botão Abrir dashboard: entra de novo sem repetir o resto do processo."""
        wazuh = next(v for v in self.cfg.vms if v.servidor_wazuh)
        try:
            if self.s.estado(wazuh) != "ligada":
                self.ui.log("O wazuh-server está desligado. Use Iniciar laboratório.", AVISO)
                return
            with self.s.sessao(wazuh) as rodar:
                if self.s.servicos_wazuh(rodar, wazuh.ip)["dashboard"] != "pronto":
                    self.ui.log("O dashboard ainda não está pronto. Tente de novo em instantes.", AVISO)
                    return
                self._entrar_no_painel(wazuh, rodar)
        except SenhaRecusada:
            self.ui.log("Ainda não há acesso SSH ao wazuh-server. Use Iniciar laboratório.", AVISO)
        except (ErroVM, ErroPainel, ConexaoRecusadaPeloUsuario, ChaveMudou, paramiko.SSHException, OSError) as e:
            self.ui.log(f"Não consegui abrir o dashboard: {getattr(e, 'mensagem', e)}", AVISO)

    def _servico_falhou(self, wazuh, rodar, nome, motivo):
        self._marcar(wazuh, FALHA, f"wazuh-{nome} {motivo}")
        try:
            self.ui.log(f"Últimas linhas do wazuh-{nome}:\n" + self.s.diario_servico(rodar, nome)[-1500:])
        except Exception:
            pass
        return False

    # ---------- conferências ----------
    def _relogios(self, wazuh, vms):
        try:
            base = self.s.diferenca_relogio(wazuh)
        except Exception:
            self.ui.log("Não foi possível ler o relógio do wazuh-server.", AVISO)
            return
        for vm in vms:
            if not vm.ssh or vm is wazuh:
                continue
            try:
                dif = self.s.diferenca_relogio(vm) - base
            except Exception:
                self.ui.log(f"{vm.nome}: não foi possível ler o relógio", AVISO)
                continue
            if abs(dif) > 5:
                self._marcar(vm, AVISO, f"relógio {abs(dif):.0f}s {'adiantado' if dif > 0 else 'atrasado'}; "
                             "rode: sudo chronyc makestep")
            else:
                self.ui.log(f"{vm.nome}: relógio sincronizado", OK)

    def _agentes(self, wazuh, vms):
        faltam = {v.agente: v for v in vms if v.agente}
        if not faltam:
            return
        self.ui.log("Conferindo os agentes no Wazuh…")
        ultimo = {}

        try:
            with self.s.sessao(wazuh) as rodar:
                def todos():
                    ultimo.clear()
                    ultimo.update(self.s.agentes(rodar))
                    return all(ultimo.get(a, "").startswith("Active") for a in faltam)
                self._esperar(todos, 120, pausa=self.pausa_servicos)
        except Cancelado:
            raise
        except Exception as e:
            self.ui.log(f"Agentes não verificados: {e}", AVISO)
            return
        for nome, vm in faltam.items():
            st = ultimo.get(nome)
            if st and st.startswith("Active"):
                self._marcar(vm, OK, "agente Wazuh ativo")
            elif st:
                dica = " Verifique a VMnet3 do VMware (bridge com a Host-Only)." if vm.hipervisor == "vmware" else ""
                self._marcar(vm, AVISO, f"agente Wazuh: {st}.{dica}")
            else:
                self._marcar(vm, AVISO, f"nenhum agente chamado “{nome}” no Wazuh")

    def _resumo(self, vms):
        self.ui.log("──────── Resumo ────────")
        for vm in vms:
            nivel, textos = self.resultado.get(vm.nome, (AVISO, ["não iniciada"]))
            self.ui.log(f"{vm.nome}: " + "; ".join(textos), nivel)

    # ---------- encerrar ----------
    def ligadas(self):
        saida = []
        for vm in self.cfg.vms:
            try:
                if self.s.estado(vm) in ("ligada", "pausada"):
                    saida.append(vm)
            except ErroVM:
                pass
        return saida

    def _pedir_desligamento(self, vm):
        self.ui.status(vm.nome, "desligando", "andamento")
        for _ in range(3):
            try:
                if self.s.estado(vm) == "pausada":
                    self.s.continuar_pausada(vm)
                self.s.desligar(vm)
                return
            except ErroVM as e:
                if e.tipo == "cifrada":
                    senha = self.ui.pedir_senha(vm, "Senha de criptografia da VM no VMware (não é a do Windows).", False)
                    if senha:
                        self.s.guardar_senha_cifra(vm, senha)
                        continue
                if e.tipo != "tempo":    # tempo = pedido enviado, a VM ainda está fechando
                    self.ui.log(f"{vm.nome}: {e.mensagem}", AVISO)
                return

    def _concluir_desligamento(self, vm, viva):
        desligou = lambda: self.s.estado(vm) == "desligada"
        texto = f"{vm.nome}: esperando desligar"
        if self._esperar(desligou, 60, progresso=texto):
            return self._marcar(vm, OK, "desligada")
        if viva:
            if vm.ssh:
                try:
                    self.s.desligar_por_ssh(vm)
                except Exception:
                    pass      # o SSH some quando a VM já está fechando
            if self._esperar(desligou, 240, progresso=texto):
                return self._marcar(vm, OK, "desligada")
        self.ui.log(f"{vm.nome}: não respondeu ao pedido, forçando o desligamento", AVISO)
        self._forcar(vm)

    def _forcar(self, vm):
        desligou = lambda: self.s.estado(vm) == "desligada"
        try:
            self.s.forcar_desligamento(vm)
        except ErroVM as e:
            if not desligou():
                return self._marcar(vm, FALHA, f"não foi possível desligar: {e.mensagem}")
        if self._esperar(desligou, 30):
            self._marcar(vm, AVISO, "desligada à força")
        else:
            self._marcar(vm, FALHA, "continua ligada mesmo após forçar")

    def _desligar_grupo(self, vms):
        vivas = {}
        for vm in vms:
            self._checar()
            vivas[vm.nome] = self.s.responde_na_rede(vm.ip) or (vm.ssh and self.s.porta_aberta(vm.ip, 22))
            self._pedir_desligamento(vm)
        for vm in vms:
            try:
                self._concluir_desligamento(vm, vivas[vm.nome])
            except ErroVM as e:
                self._marcar(vm, FALHA, e.mensagem)

    # ---------- uma VM só ----------
    def desligar_uma(self, nome):
        return self._uma(nome, "Desligar", self._desligar_escolhida)

    def reiniciar(self, nome):
        def acao(vm, forcar):
            self._desligar_escolhida(vm, forcar)
            if self.s.estado(vm) == "desligada":
                self.iniciar([nome])
        return self._uma(nome, "Reiniciar", acao)

    def _desligar_escolhida(self, vm, forcar):
        if forcar:
            self.ui.status(vm.nome, "desligando", "andamento")
            self._forcar(vm)
        else:
            self._desligar_grupo([vm])

    def _uma(self, nome, verbo, acao):
        self.resultado = {}
        vm = next(v for v in self.cfg.vms if v.nome == nome)
        try:
            if self.s.estado(vm) in ("desligada", "salva"):
                self.ui.log(f"{nome}: já está desligada")
                return self.resultado
            texto = ("Salve o que estiver aberto na VM. Se ela não responder em alguns minutos, o desligamento "
                     "será forçado.\n\nForçar agora é mais rápido, mas equivale a tirar da tomada: use quando a "
                     "VM estiver travada.")
            if vm.servidor_wazuh:
                outras = [v.nome for v in self.ligadas() if v is not vm]
                if outras:
                    texto += "\n\nEnquanto o Wazuh estiver fora, ficam sem monitoramento: " + ", ".join(outras) + "."
            i = self.ui.perguntar(f"{verbo} {nome}", texto, [verbo, f"{verbo} à força agora", "Cancelar"])
            if i != 2:
                acao(vm, i == 1)
        except Cancelado:
            self.ui.log(f"{nome}: operação interrompida.", AVISO)
        except ErroVM as e:
            self._marcar(vm, FALHA, e.mensagem)
        return self.resultado

    def encerrar(self):
        self.resultado = {}
        try:
            vms = self.ligadas()
            if not vms:
                self.ui.log("Nenhuma VM do laboratório está ligada.")
                return self.resultado
            if self.ui.perguntar("Encerrar laboratório", "Vou desligar:\n\n" + "\n".join(
                    f"  • {v.nome}" for v in reversed(vms)) + "\n\nSalve o que estiver aberto nelas. Se alguma não "
                    "responder em alguns minutos, o desligamento será forçado, como tirar da tomada.",
                    ["Desligar tudo", "Cancelar"]) == 1:
                return self.resultado
            self._desligar_grupo([v for v in reversed(vms) if not v.servidor_wazuh])
            self._desligar_grupo([v for v in vms if v.servidor_wazuh])    # por último, para registrar tudo
            self._resumo(vms)
        except Cancelado:
            self.ui.log("Encerramento interrompido.", AVISO)
        return self.resultado
