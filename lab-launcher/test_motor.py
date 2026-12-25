import pytest
import motor as m
import sistema as sis
from config import Config
from demo import SistemaDemo


class UI:
    def __init__(self, respostas=None): self.r = respostas or {}; self.logs = []; self.perg = []; self.senhas = ["x"] * 9; self.pedidas = 0
    def log(self, t, n=""): self.logs.append((n, t))
    def status(self, *a): pass
    def perguntar(self, titulo, texto, op):
        self.perg.append(titulo)
        for k, v in self.r.items():
            if k in titulo:
                return next(i for i, o in enumerate(op) if v in o)
        return 0
    def pedir_senha(self, vm, t, ssh=True): self.pedidas += 1; return self.senhas.pop(0)


@pytest.fixture
def lab(tmp_path, monkeypatch):
    def criar(**r):
        cfg = Config(tmp_path)
        for v in cfg.vms: v.usuario = "root" if v.servidor_wazuh else "admin"; v.limite_s = .1
        s = SistemaDemo(cfg); s.atraso = 0
        ui = UI(r.get("r"))
        real = m.Motor._esperar
        monkeypatch.setattr(m.Motor, "_esperar", lambda self, t, l, *a, **k: real(self, t, min(l, .1), *a, **k))
        mo = m.Motor(cfg, s, ui, intervalo=.01)
        mo.pausa_servicos, mo.carencia, mo.dashboard_preso, mo.limite_servicos = .005, .03, .1, .6
        return cfg, s, ui, mo
    return criar

TODAS = ["wazuh-server", "srv-app01", "srv-web01", "ws-financeiro01", "atacante"]

def test_tudo_ok(lab):
    cfg, s, ui, mo = lab()
    r = mo.iniciar(TODAS)
    assert all(n == "ok" for n, _ in r.values()) and "https://10.10.10.10" in s.abertos
    assert ui.pedidas == 3     # 2 SSH + dashboard; o root entra pela conta admin
    mo.iniciar(TODAS); assert ui.pedidas == 3     # 2ª vez não pede senha

def test_reduz_e_devolve_ram(lab):
    cfg, s, ui, mo = lab(r={"Pouca memória": "Reduzir"})
    s.ram_livre = lambda: 2500
    mo.iniciar(["srv-app01"])
    assert s.ram["srv-app01"] == 1024 and Config(cfg.pasta).vms[1].ram_original == 2048
    s.estados["srv-app01"] = "desligada"; s.ram_livre = lambda: 9000
    mo.iniciar(["srv-app01"]); assert s.ram["srv-app01"] == 2048 and cfg.vms[1].ram_original == 0

def test_salva_nao_reduz(lab):
    cfg, s, ui, mo = lab(r={"Pouca memória": "Não ligar"})
    s.estados["srv-app01"] = "salva"; s.ram_livre = lambda: 100
    assert mo.iniciar(["srv-app01"])["srv-app01"][0] == "aviso" and s.estados["srv-app01"] == "salva"

def test_erro_memoria_ao_ligar(lab):
    cfg, s, ui, mo = lab(r={"Pouca memória": "Reduzir"})
    orig, n = s.ligar, []
    def ligar(vm):
        n.append(1)
        if len(n) == 1: raise sis.classificar_erro_vbox("VERR_NO_MEMORY")
        orig(vm)
    s.ligar = ligar
    assert mo.iniciar(["srv-web01"])["srv-web01"][0] == "ok" and s.ram["srv-web01"] == 1024

def test_falha_nao_interrompe(lab):
    cfg, s, ui, mo = lab(); orig = s.ligar
    def ligar(vm):
        if vm.nome == "srv-app01": raise sis.classificar_erro_vbox("VERR_VMX_NO_VMX")
        orig(vm)
    s.ligar = ligar
    r = mo.iniciar(TODAS); assert r["srv-app01"][0] == "falha" and r["atacante"][0] == "ok"

def test_wazuh_falhou_para(lab):
    cfg, s, ui, mo = lab(r={"Wazuh indisponível": "Parar", "não respondeu": "Desistir"})
    s.porta_aberta = lambda *a: False
    mo.iniciar(TODAS); assert s.estados["srv-app01"] == "desligada"

def test_travou_reinicia_com_janela(lab):
    cfg, s, ui, mo = lab(r={"não respondeu": "Forçar"}); vm = cfg.vms[1]; o = []
    s.porta_aberta = lambda *a: bool(o)
    orig = s.forcar_desligamento; s.forcar_desligamento = lambda v: (o.append(1), orig(v))
    r = mo.iniciar(["srv-app01"]); assert r["srv-app01"][0] == "ok" and o == [1] and not vm.janela

def test_ja_ligada_travada_e_foto(lab):
    cfg, s, ui, mo = lab(); cfg.energia_ok = True; s.estados["srv-app01"] = "ligada"; s.porta_aberta = lambda *a: False
    seq = iter(["Ver a tela", "Esperar", "Desistir"])
    ui.perguntar = lambda t, x, op: (lambda k: next(i for i, o in enumerate(op) if k in o))(next(seq))
    assert mo.iniciar(["srv-app01"])["srv-app01"][0] == "falha" and "foto" in s.abertos
    assert s.estados["srv-app01"] == "ligada"

def test_parar_mostra_estado_real(lab):
    cfg, s, ui, mo = lab()
    def porta(*a): mo.cancelar.set(); return False
    s.porta_aberta = porta
    r = mo.iniciar(["wazuh-server", "srv-app01"])
    assert "ligada" in r["wazuh-server"][1][0] and "não iniciada" in r["srv-app01"][1][0]

def test_migra_config_antiga(tmp_path):
    import json
    (tmp_path / "config.json").write_text(json.dumps({"versao": 2, "vms": [{"nome": "wazuh-server", "janela": True, "usuario": "u"}]}))
    c = Config(tmp_path); assert not c.vms[0].janela and c.vms[0].usuario == "root" and c.vms[0].usuario_admin == "u" and not c.energia_ok
    c.energia_ok = c.vms[0].janela = True; c.salvar(); c = Config(tmp_path); assert c.vms[0].janela and c.energia_ok

def test_senha_recusada_para(lab):
    cfg, s, ui, mo = lab(); n = []
    def inst(*a): n.append(1); raise sis.SenhaRecusada()
    s.instalar_chave = inst
    r = mo.iniciar(["srv-app01"]); assert len(n) == 2 and "recusada" in r["srv-app01"][1][0]

def test_chave_mudou(lab):
    cfg, s, ui, mo = lab(r={"Identidade": "Não conectar"})
    def c(*a): raise sis.ChaveMudou()
    s.conectar_com_chave = c
    assert mo.iniciar(["srv-app01"])["srv-app01"][0] == "aviso" and not s.abertos

def test_agente_inativo_e_relogio(lab):
    cfg, s, ui, mo = lab()
    s.agentes = lambda w: {"ws-financeiro01": "Disconnected"}
    s.diferenca_relogio = lambda v: 90 if v.nome == "srv-app01" else 0
    r = mo.iniciar(TODAS)
    assert "VMware" in str(r["ws-financeiro01"]) and "makestep" in str(r["srv-app01"])

def test_encerrar_wazuh_por_ultimo(lab):
    cfg, s, ui, mo = lab(); mo.iniciar(TODAS); o = []
    orig = s.desligar; s.desligar = lambda v: (o.append(v.nome), orig(v))
    mo.encerrar(); assert o[-1] == "wazuh-server" and len(o) == 5

def test_leitores():
    a = sis.ler_agentes("   ID: 000, Name: wazuh-server (server), IP: 127.0.0.1, Active/Local\n   ID: 001, Name: srv-app01, IP: any, Active\n   ID: 002, Name: ws-financeiro01, IP: any, Disconnected\n")
    assert a["srv-app01"] == "Active" and a["ws-financeiro01"] == "Disconnected"
    assert sis.ler_info_vbox('VMState="running"\nmemory=2048')["memory"] == "2048"
    assert sis.ler_vmx('memsize = "4096"\nethernet0.connectionType = "bridged"')["memsize"] == "4096"

def test_vbox_falso(tmp_path):
    f = tmp_path / "VBoxManage"; log = tmp_path / "log"
    f.write_text(f'''#!/bin/sh
echo "$@" >> {log}
case "$1" in
 list) echo '"srv-app01" {{abc}}';;
 showvminfo) echo 'VMState="poweroff"'; echo memory=2048; echo 'CfgFile="{tmp_path}/a.vbox"';;
 guestproperty) echo "/VirtualBox/GuestInfo/Net/0/V4/IP = '10.0.2.15' @ 2026"; echo "/VirtualBox/GuestInfo/Net/1/V4/IP = '10.10.10.33' @ 2026";;
 startvm) echo "VERR_NO_MEMORY" >&2; exit 1;;
esac''')
    f.chmod(0o755)
    cfg = Config(tmp_path / "c"); s = sis.Sistema(cfg); s.vboxmanage = str(f); vm = cfg.vms[1]
    assert s.listar_virtualbox() == ["srv-app01"] and s.estado(vm) == "desligada" and s.ram_vm(vm) == 2048
    assert s.ip_informado(vm) == "10.10.10.33" and s.disco_livre_gb(vm) > 0
    with pytest.raises(sis.ErroVM) as e: s.ligar(vm)
    assert e.value.tipo == "memoria" and "--type headless" in log.read_text()

def test_encerrar_forca_vm_travada(lab):
    cfg, s, ui, mo = lab(); s.estados.update({"wazuh-server": "ligada", "atacante": "ligada"}); s.desligar = lambda v: None
    r = mo.encerrar(); assert set(s.estados.values()) == {"desligada"} and "força" in str(r["wazuh-server"])

def test_encerrar_cancelado(lab):
    cfg, s, ui, mo = lab(r={"Encerrar": "Cancelar"}); s.estados["atacante"] = "ligada"
    mo.encerrar(); assert s.estados["atacante"] == "ligada"

def test_encerrar_rocky_por_ssh(lab):
    cfg, s, ui, mo = lab(); s.estados["srv-app01"] = "ligada"; s.desligar = lambda v: None
    s.desligar_por_ssh = lambda v: s.estados.update({v.nome: "desligada"})
    assert mo.encerrar()["srv-app01"][0] == "ok"

def test_encerrar_vmware_cifrada(lab):
    cfg, s, ui, mo = lab(); s.estados["ws-financeiro01"] = "ligada"; guard = []
    orig = s.desligar
    def d(v):
        if not guard: raise sis.ErroVM("cifrada", "x")
        orig(v)
    s.desligar = d; s.guardar_senha_cifra = lambda v, p: guard.append(p)
    assert mo.encerrar()["ws-financeiro01"][0] == "ok" and guard == ["x"]

def test_energia_uma_vez(lab):
    cfg, s, ui, mo = lab(); n = []
    s.liberar_energia = lambda: n.append(1) or True
    mo.iniciar(["srv-app01"]); mo.iniciar(["srv-app01"]); assert n == [1]

def test_sem_senha_abre_cmd_mesmo_assim(lab):
    cfg, s, ui, mo = lab(); ui.senhas = [None]
    mo.iniciar(["srv-app01"]); assert "srv-app01" in s.abertos

def test_vmrun_cifrado(tmp_path):
    vmx = tmp_path / "w.vmx"; vmx.write_text('memsize = "4096"\nencryption.data = "abc"\n')
    f = tmp_path / "vmrun"; f.write_text('#!/bin/sh\ncase "$*" in *"-vp certa stop"*) exit 0;; esac\necho "Error: password required"; exit 255\n'); f.chmod(0o755)
    cfg = Config(tmp_path / "c"); s = sis.Sistema(cfg); s.vmrun = str(f); vm = cfg.vms[3]; vm.alvo = str(vmx)
    s.senha_cifra = lambda v: None
    with pytest.raises(sis.ErroVM) as e: s.desligar(vm)
    assert e.value.tipo == "cifrada"
    s.senha_cifra = lambda v: "certa"; s.desligar(vm)

def test_comandos_windows(tmp_path, monkeypatch):
    import base64
    cfg = Config(tmp_path); s = sis.Sistema(cfg); s.vboxmanage = str(tmp_path / "VBoxManage.exe"); s.chave = tmp_path / "k"
    chamadas = []; s._rodar = lambda a, l=60: chamadas.append(a) or (0, "")
    assert s.liberar_energia()
    script = base64.b64decode(chamadas[0][-1].split("'")[-2]).decode("utf-16-le")
    assert script.count("powerthrottling disable") == 6 and script.endswith("exit $f")
    monkeypatch.setattr(sis.subprocess, "Popen", lambda l, **k: chamadas.append(l))
    s.abrir_terminal(cfg.vms[0]); assert '/k "title wazuh-server & ssh -F "' in chamadas[-1] and chamadas[-1].endswith(' wazuh-server"')

P = {"indexer": "pronto", "manager": "pronto", "dashboard": "pronto"}

def servicos(lab, muda, conserta=True):
    cfg, s, ui, mo = lab(); est = {**P, **muda}; reini = []
    s.servicos_wazuh = lambda r, ip: dict(est)
    def rei(r, n):
        reini.append(n)
        if conserta: est[n] = "pronto"
        return True
    s.reiniciar_servico = rei
    return mo.iniciar(["wazuh-server", "srv-app01"]), reini, s, ui

def test_servico_caido_e_reiniciado(lab):
    for n in P:
        for e in ("falhou", "parado"):
            r, reini, s, ui = servicos(lab, {n: e})
            assert reini == [n] and r["wazuh-server"][0] == "ok" and "https://10.10.10.10" in s.abertos

def test_dashboard_preso(lab):
    r, reini, s, ui = servicos(lab, {"dashboard": "iniciando"}); assert reini == ["dashboard"] and r["wazuh-server"][0] == "ok"

def test_servico_nao_volta(lab):
    r, reini, s, ui = servicos(lab, {"indexer": "falhou", "dashboard": "iniciando"}, False)
    assert reini == ["indexer"] and r["wazuh-server"][0] == "falha" and "https://10.10.10.10" not in s.abertos
    assert any("Agentes não conferidos" in l for _, l in ui.logs)

def test_parar_durante_servicos(lab):
    cfg, s, ui, mo = lab()
    def sv(r, ip): mo.cancelar.set(); return {**P, "dashboard": "iniciando"}
    s.servicos_wazuh = sv
    assert "não conferidos" in str(mo.iniciar(["wazuh-server"])["wazuh-server"])

def test_ler_servicos(tmp_path):
    s = sis.Sistema(Config(tmp_path)); s.dashboard_pronto = lambda ip: False
    rodar = lambda c, sudo=False: (3, "active\nactive\nactive\n---\nLISTEN 0 4096 [::ffff:127.0.0.1]:9200 *:*\n")
    assert s.servicos_wazuh(rodar, "x") == {"indexer": "pronto", "manager": "iniciando", "dashboard": "iniciando"}
    rodar = lambda c, sudo=False: (3, "failed\ninactive\nactivating\n---\n")
    assert s.servicos_wazuh(rodar, "x") == {"indexer": "falhou", "manager": "parado", "dashboard": "iniciando"}

def test_painel_senha_recusada_pede_de_novo(lab):
    cfg, s, ui, mo = lab(); s.senhas["painel"] = "velha"; usadas = []
    def abrir(r, ip, senha):
        usadas.append(senha)
        if senha == "velha": raise m.SenhaPainelRecusada()
    s.abrir_painel = abrir; ui.senhas = ["nova"]
    mo.iniciar(["wazuh-server"]); assert usadas == ["velha", "nova"] and s.senhas["painel"] == "nova"

def test_painel_falha_abre_sem_login(lab):
    cfg, s, ui, mo = lab()
    def abrir(*a): raise m.ErroPainel("cert")
    s.abrir_painel = abrir
    assert mo.iniciar(["wazuh-server"])["wazuh-server"][0] == "ok" and "https://10.10.10.10" in s.abertos and "painel" not in s.senhas

def test_botao_abrir_dashboard(lab):
    cfg, s, ui, mo = lab(); mo.abrir_painel(); assert not s.abertos
    s.estados["wazuh-server"] = "ligada"; mo.abrir_painel(); assert s.abertos == ["https://10.10.10.10"]

def test_root_sem_admin_pede_senha(lab):
    cfg, s, ui, mo = lab(); s.senhas["painel"] = "p"
    def nega(*a): raise sis.SenhaRecusada()
    s.liberar_root = nega
    assert mo.iniciar(["wazuh-server"])["wazuh-server"][0] == "ok" and ui.pedidas == 1

def test_usuario_trocado_depois_e_respeitado(tmp_path):
    c = Config(tmp_path); c.vms[0].usuario = "outro"; c.salvar(); assert Config(tmp_path).vms[0].usuario == "outro"

def test_desligar_uma_so(lab):
    cfg, s, ui, mo = lab(); s.estados.update({"wazuh-server": "ligada", "srv-app01": "ligada"})
    assert mo.desligar_uma("srv-app01")["srv-app01"][0] == "ok"
    assert s.estados["srv-app01"] == "desligada" and s.estados["wazuh-server"] == "ligada"

def test_reiniciar_uma_confere_agente(lab):
    cfg, s, ui, mo = lab(); s.estados.update({"wazuh-server": "ligada", "srv-app01": "ligada"}); o = []
    d, l = s.desligar, s.ligar
    s.desligar = lambda v: (o.append("d " + v.nome), d(v)); s.ligar = lambda v: (o.append("l " + v.nome), l(v))
    r = mo.reiniciar("srv-app01")
    assert o == ["d srv-app01", "l srv-app01"] and r["srv-app01"][0] == "ok" and "agente Wazuh ativo" in r["srv-app01"][1]
    assert "srv-app01" in s.abertos and "wazuh-server" not in s.abertos

def test_reiniciar_a_forca(lab):
    cfg, s, ui, mo = lab(r={"Reiniciar": "à força"}); s.estados["atacante"] = "ligada"; f = []
    s.desligar = lambda v: 1 / 0
    orig = s.forcar_desligamento; s.forcar_desligamento = lambda v: (f.append(1), orig(v))
    mo.reiniciar("atacante"); assert f == [1] and s.estados["atacante"] == "ligada"

def test_reiniciar_wazuh_valida_servicos(lab):
    cfg, s, ui, mo = lab(); s.estados["wazuh-server"] = "ligada"
    assert "prontos" in str(mo.reiniciar("wazuh-server")["wazuh-server"]) and "https://10.10.10.10" in s.abertos

def test_uma_cancelar_e_desligada(lab):
    cfg, s, ui, mo = lab(r={"Desligar atacante": "Cancelar"}); s.estados["atacante"] = "ligada"
    mo.desligar_uma("atacante"); assert s.estados["atacante"] == "ligada"
    mo.reiniciar("srv-app01"); assert s.estados["srv-app01"] == "desligada"

def test_nao_religa_se_nao_desligou(lab):
    cfg, s, ui, mo = lab(); s.estados["atacante"] = "ligada"; l = []
    s.desligar = s.forcar_desligamento = lambda v: None; s.ligar = lambda v: l.append(1)
    assert mo.reiniciar("atacante")["atacante"][0] == "falha" and not l
