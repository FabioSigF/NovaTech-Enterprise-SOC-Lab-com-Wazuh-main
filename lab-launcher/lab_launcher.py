"""Lab Launcher: liga as VMs do laboratório Wazuh e abre os acessos.

    python lab_launcher.py          uso normal
    python lab_launcher.py --demo   simulação, sem tocar em nada real
"""
import queue
import sys
import tempfile
import threading
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

from config import PERFIS, USUARIO_VALIDO, Config
from motor import Motor

CORES = {"ok": "#1a7f4b", "aviso": "#a35b00", "falha": "#c0272d", "andamento": "#1f5fbf", "": "#4a5160"}
FUNDO = "#f5f6f8"


class App(tk.Tk):
    def __init__(self, cfg, sistema):
        super().__init__()
        self.cfg, self.s = cfg, sistema
        self.fila = queue.Queue()
        self.motor = Motor(cfg, sistema, self, intervalo=1 if sistema.demo else 3)
        if sistema.demo:
            self.motor.pausa_servicos = 1
        self.ocupado = False
        self.rams = {}
        self.ligadas = {}
        self.lendo = False
        self.title("Lab Launcher" + (" (simulação)" if sistema.demo else ""))
        self.geometry("1200x680")
        self.minsize(1140, 560)
        self.configure(bg=FUNDO)
        self._estilo()
        self._montar()
        self.protocol("WM_DELETE_WINDOW", self._fechar)
        self.after(80, self._bombear)
        self._atualizar()
        self.after(20000, self._vigiar)
        if cfg.nova and not sistema.demo:
            self.after(300, self._configurar)

    # ---------- interface que o motor usa (outra thread) ----------
    def log(self, msg, nivel=""):
        self.fila.put(lambda: self._log(msg, nivel))

    def status(self, nome, texto, nivel):
        self.fila.put(lambda: self._status(nome, texto, nivel))

    def _na_janela(self, funcao, padrao):
        resp, pronto = [padrao], threading.Event()

        def rodar():
            try:
                resp[0] = funcao()
            finally:
                pronto.set()
        self.fila.put(rodar)
        pronto.wait()
        return resp[0]

    def perguntar(self, titulo, texto, opcoes):
        return self._na_janela(lambda: Dialogo(self, titulo, texto, opcoes).resposta, len(opcoes) - 1)

    def pedir_senha(self, vm, texto, ssh=True):
        return self._na_janela(lambda: DialogoSenha(self, vm, texto, ssh).senha, None)

    def _bombear(self):
        try:
            while True:
                self.fila.get_nowait()()
        except queue.Empty:
            pass
        self.after(80, self._bombear)

    # ---------- montagem ----------
    def _estilo(self):
        st = ttk.Style(self)
        st.theme_use("clam")
        fonte = "Segoe UI" if sys.platform == "win32" else "DejaVu Sans"
        self.fonte = fonte
        st.configure(".", background=FUNDO, font=(fonte, 10), foreground="#1d2330")
        st.configure("Linha.TFrame", background="white")
        st.configure("Linha.TLabel", background="white")
        st.configure("Sub.TLabel", background="white", foreground="#5b6372", font=(fonte, 9))
        st.configure("Linha.TCheckbutton", background="white", font=(fonte, 10, "bold"))
        st.map("Linha.TCheckbutton", background=[("active", "white")])
        st.configure("Titulo.TLabel", font=(fonte, 16, "bold"))
        st.configure("P.TButton", font=(fonte, 10, "bold"), background="#1f5fbf", foreground="white", padding=(16, 7))
        st.map("P.TButton", background=[("disabled", "#a9b4c6"), ("active", "#174a96")],
               foreground=[("disabled", "white")])
        st.configure("TButton", padding=(12, 7))
        st.configure("Mini.TButton", padding=(8, 3), font=(fonte, 9))

    def _montar(self):
        topo = ttk.Frame(self, padding=(18, 14, 18, 8))
        topo.pack(fill="x")
        ttk.Label(topo, text="Laboratório Wazuh", style="Titulo.TLabel").pack(side="left")
        self.b_conf = ttk.Button(topo, text="Configurar", command=self._configurar)
        self.b_conf.pack(side="right")
        self.perfil = ttk.Combobox(topo, values=[*PERFIS, "Personalizado"], state="readonly", width=20)
        self.perfil.set("Monitoramento")
        self.perfil.pack(side="right", padx=10)
        self.perfil.bind("<<ComboboxSelected>>", self._aplicar_perfil)
        ttk.Label(topo, text="Perfil").pack(side="right")

        lista = ttk.Frame(self, padding=(18, 4))
        lista.pack(fill="x")
        self.marcadas, self.r_status, self.r_ram, self.b_vm = {}, {}, {}, {}
        for vm in self.cfg.vms:
            linha = ttk.Frame(lista, style="Linha.TFrame", padding=(12, 8))
            linha.pack(fill="x", pady=2)
            var = tk.BooleanVar(value=vm.nome in PERFIS["Monitoramento"])
            self.marcadas[vm.nome] = var
            ttk.Checkbutton(linha, text=vm.nome, variable=var, style="Linha.TCheckbutton", width=17,
                            command=self._mudou).pack(side="left")
            hv = "VirtualBox" if vm.hipervisor == "virtualbox" else "VMware"
            ttk.Label(linha, text=f"{vm.descricao} · {vm.ip} · {hv}", style="Sub.TLabel", width=47).pack(side="left")
            self.r_ram[vm.nome] = ttk.Label(linha, text="–", style="Sub.TLabel", width=8)
            self.r_ram[vm.nome].pack(side="left")
            botoes = [ttk.Button(linha, text=t, style="Mini.TButton", state="disabled",
                                 command=lambda f=f, n=vm.nome: self._rodar(lambda: f(n)))
                      for t, f in (("Desligar", self.motor.desligar_uma), ("Reiniciar", self.motor.reiniciar))]
            for b in botoes:
                b.pack(side="right", padx=(6, 0))
            self.b_vm[vm.nome] = botoes
            self.r_status[vm.nome] = ttk.Label(linha, text="", style="Linha.TLabel", wraplength=240, justify="left")
            self.r_status[vm.nome].pack(side="left", fill="x", expand=True)

        meio = ttk.Frame(self, padding=(18, 6))
        meio.pack(fill="x")
        self.r_total = ttk.Label(meio, text="")
        self.r_total.pack(side="left")
        self.v_ram = tk.BooleanVar(value=True)
        ttk.Checkbutton(meio, text="Perguntar quando faltar RAM", variable=self.v_ram).pack(side="right")

        rodape = ttk.Frame(self, padding=(18, 8, 18, 14))
        rodape.pack(side="bottom", fill="x")
        self.b_ini = ttk.Button(rodape, text="Iniciar laboratório", style="P.TButton", command=self._iniciar)
        self.b_ini.pack(side="left")
        self.b_enc = ttk.Button(rodape, text="Encerrar laboratório", command=self._encerrar)
        self.b_enc.pack(side="left", padx=8)
        self.b_painel = ttk.Button(rodape, text="Abrir dashboard", command=self._painel)
        self.b_painel.pack(side="right")
        self.b_par = ttk.Button(rodape, text="Parar", command=self._parar, state="disabled")
        self.b_par.pack(side="left")

        quadro = ttk.Frame(self, padding=(18, 2))
        quadro.pack(fill="both", expand=True)
        self.t = tk.Text(quadro, state="disabled", wrap="word", relief="flat", bg="white", padx=12, pady=10,
                         font=(self.fonte, 10), fg="#1d2330", height=8)
        barra = ttk.Scrollbar(quadro, command=self.t.yview)
        self.t.configure(yscrollcommand=barra.set)
        barra.pack(side="right", fill="y")
        self.t.pack(side="left", fill="both", expand=True)
        for n, c in CORES.items():
            if n:
                self.t.tag_configure(n, foreground=c)

    # ---------- ações ----------
    def _log(self, msg, nivel=""):
        if not self.s.demo:
            try:
                self.s.diagnostico.mkdir(exist_ok=True)
                with open(self.s.diagnostico / "lab-launcher.log", "a", encoding="utf-8") as f:
                    f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} [{nivel or 'info'}] {msg}\n")
            except OSError:
                pass
        self.t.configure(state="normal")
        self.t.insert("end", msg + "\n", nivel or ())
        self.t.configure(state="disabled")
        self.t.see("end")

    def _status(self, nome, texto, nivel):
        self.r_status[nome].configure(text=texto, foreground=CORES.get(nivel, CORES[""]))

    def _aplicar_perfil(self, _=None):
        nomes = PERFIS.get(self.perfil.get())
        if nomes:
            for n, v in self.marcadas.items():
                v.set(n in nomes)
        self._total()

    def _mudou(self):
        atual = {n for n, v in self.marcadas.items() if v.get()}
        self.perfil.set(next((p for p, ns in PERFIS.items() if set(ns) == atual), "Personalizado"))
        self._total()

    def _total(self):
        soma = sum(self.rams.get(n, 0) for n, v in self.marcadas.items() if v.get())
        self.r_total.configure(
            text=f"RAM reservada: {soma / 1024:.1f} de {self.s.ram_total() / 1024:.0f} GB"
                 f"   ·   Livre agora: {self.s.ram_livre() / 1024:.1f} GB")

    def _botoes_vm(self):
        for nome, botoes in self.b_vm.items():
            for b in botoes:
                b.configure(state="normal" if self.ligadas.get(nome) and not self.ocupado else "disabled")

    def _vigiar(self):
        """Percebe VMs ligadas ou desligadas por fora do programa."""
        if not self.ocupado:
            self._atualizar(completo=False)
        self.after(20000, self._vigiar)

    def _atualizar(self, completo=True):
        """Lê estado e RAM em segundo plano para não travar a janela.

        completo=False só troca o texto das VMs que ligaram ou desligaram desde a última leitura.
        """
        if self.lendo and not completo:
            return
        self.lendo = True

        def ler():
            for vm in self.cfg.vms:
                try:
                    est, ram = self.s.estado(vm), self.s.ram_vm(vm)
                    ligada, nivel = est not in ("desligada", "salva"), ""
                    if est == "ligada":
                        viva = self.s.responde_na_rede(vm.ip) or (vm.ssh and self.s.porta_aberta(vm.ip, 22))
                        est, nivel = ("ligada e na rede", "ok") if viva else ("ligada, sem resposta na rede", "aviso")
                except Exception as e:
                    est, ram, nivel = getattr(e, "mensagem", "não foi possível ler"), 0, "aviso"
                    ligada = False

                def aplicar(vm=vm, est=est, ram=ram, nivel=nivel, ligada=ligada):
                    mudou = self.ligadas.get(vm.nome) != ligada
                    self.rams[vm.nome] = ram
                    self.r_ram[vm.nome].configure(text=f"{ram / 1024:.1f} GB" if ram else "–")
                    if not self.ocupado:
                        self.ligadas[vm.nome] = ligada
                        if completo or mudou:
                            self._status(vm.nome, est, nivel)
                        self._botoes_vm()
                    self._total()
                self.fila.put(aplicar)
            self.lendo = False
        threading.Thread(target=ler, daemon=True).start()

    def _rodar(self, funcao):
        self.ocupado = True
        self.motor.cancelar.clear()
        self.motor.perguntar_ram = self.v_ram.get()
        for b in (self.b_ini, self.b_enc, self.b_conf, self.b_painel):
            b.configure(state="disabled")
        self._botoes_vm()
        self.b_par.configure(state="normal")

        def tarefa():
            try:
                funcao()
            except Exception as e:
                self.log(f"Erro inesperado: {type(e).__name__}: {e}", "falha")
            finally:
                self.fila.put(self._terminou)
        threading.Thread(target=tarefa, daemon=True).start()

    def _terminou(self):
        self.ocupado = False
        for b in (self.b_ini, self.b_enc, self.b_conf, self.b_painel):
            b.configure(state="normal")
        self.b_par.configure(state="disabled")
        self._total()
        for nome, (_, textos) in self.motor.resultado.items():   # já descrito na tela: não sobrescrever
            self.ligadas[nome] = not textos[-1].startswith(("desligada", "não ligada", "não iniciada"))
        self._atualizar(completo=False)

    def _iniciar(self):
        nomes = [n for n, v in self.marcadas.items() if v.get()]
        if not nomes:
            messagebox.showinfo("Lab Launcher", "Marque pelo menos uma VM.", parent=self)
            return
        self._rodar(lambda: self.motor.iniciar(nomes))

    def _encerrar(self):
        self._rodar(self.motor.encerrar)

    def _painel(self):
        self._rodar(self.motor.abrir_painel)

    def _parar(self):
        self.motor.cancelar.set()
        self.b_par.configure(state="disabled")
        self._log("Parando…", "aviso")

    def _configurar(self):
        Configurar(self)
        self._atualizar()

    def _fechar(self):
        if self.ocupado and not messagebox.askokcancel(
                "Lab Launcher", "Há um processo em andamento. As VMs ligadas continuam ligadas. Fechar?", parent=self):
            return
        self.motor.cancelar.set()
        self.destroy()


class Janela(tk.Toplevel):
    def __init__(self, app, titulo):
        super().__init__(app, bg=FUNDO)
        self.title(titulo)
        self.transient(app)
        self.resizable(False, False)
        self.corpo = ttk.Frame(self, padding=20)
        self.corpo.pack()

    def mostrar(self):
        self.update_idletasks()
        m = self.master
        x = m.winfo_rootx() + (m.winfo_width() - self.winfo_reqwidth()) // 2
        y = m.winfo_rooty() + (m.winfo_height() - self.winfo_reqheight()) // 3
        self.geometry(f"+{max(0, x)}+{max(0, y)}")
        self.wait_visibility()
        self.grab_set()
        self.lift()
        self.wait_window()


class Dialogo(Janela):
    def __init__(self, app, titulo, texto, opcoes):
        super().__init__(app, titulo)
        self.resposta = len(opcoes) - 1      # fechar no X = opção segura
        ttk.Label(self.corpo, text=titulo, font=(app.fonte, 12, "bold")).pack(anchor="w")
        ttk.Label(self.corpo, text=texto, wraplength=480, justify="left").pack(anchor="w", pady=(8, 16))
        vertical = len(opcoes) > 2
        botoes = ttk.Frame(self.corpo)
        botoes.pack(fill="x")
        for i, o in enumerate(opcoes):
            b = ttk.Button(botoes, text=o, command=lambda i=i: self._escolher(i))
            b.pack(**({"fill": "x", "pady": 2} if vertical else {"side": "left", "padx": (0, 8)}))
        self.mostrar()

    def _escolher(self, i):
        self.resposta = i
        self.destroy()


class DialogoSenha(Janela):
    def __init__(self, app, vm, texto, ssh=True):
        super().__init__(app, f"Senha de {vm.nome}")
        self.senha = None
        ttk.Label(self.corpo, text=f"{texto}\n{vm.usuario}@{vm.ip}" if ssh else f"{vm.nome}\n{texto}").pack(anchor="w")
        self.e = ttk.Entry(self.corpo, show="•", width=36)
        self.e.pack(pady=12)
        self.e.bind("<Return>", self._ok)
        ttk.Button(self.corpo, text="Conectar" if ssh else "Continuar", style="P.TButton", command=self._ok).pack(anchor="w")
        self.e.focus_set()
        self.mostrar()

    def _ok(self, _=None):
        self.senha = self.e.get() or None
        self.destroy()


class Configurar(Janela):
    def __init__(self, app):
        super().__init__(app, "Configurar VMs")
        self.app = app
        try:
            nomes = app.s.listar_virtualbox()
        except Exception as e:
            nomes = []
            app._log(getattr(e, "mensagem", "Não foi possível listar as VMs do VirtualBox."), "aviso")
        por_nome = {n.lower(): n for n in nomes}
        c = self.corpo
        for i, t in enumerate(("VM", "Nome no VirtualBox ou arquivo .vmx", "Usuário", "Senha", "Janela")):
            ttk.Label(c, text=t, font=(app.fonte, 9, "bold")).grid(row=0, column=i, sticky="w", padx=5, pady=4)
        self.campos = {}
        for r, vm in enumerate(app.cfg.vms, 1):
            ttk.Label(c, text=vm.nome).grid(row=r, column=0, sticky="w", padx=5, pady=5)
            alvo = tk.StringVar(value=por_nome.get(vm.alvo.lower(), vm.alvo))
            if vm.hipervisor == "virtualbox":
                ttk.Combobox(c, textvariable=alvo, values=nomes, width=34).grid(row=r, column=1, padx=5, sticky="w")
            else:
                q = ttk.Frame(c)
                q.grid(row=r, column=1, padx=5, sticky="w")
                ttk.Entry(q, textvariable=alvo, width=24).pack(side="left")
                ttk.Button(q, text="Procurar", command=lambda a=alvo: self._procurar(a)).pack(side="left", padx=4)
            usuario, senha = tk.StringVar(value=vm.usuario), tk.StringVar()
            if vm.ssh:
                ttk.Entry(c, textvariable=usuario, width=16).grid(row=r, column=2, padx=5)
                ttk.Entry(c, textvariable=senha, show="•", width=18).grid(row=r, column=3, padx=5)
            else:
                ttk.Label(c, text="login na tela da VM", foreground="#5b6372").grid(
                    row=r, column=2, columnspan=2, sticky="w", padx=5)
            janela = tk.BooleanVar(value=vm.janela)
            if vm.hipervisor == "virtualbox":
                ttk.Checkbutton(c, variable=janela).grid(row=r, column=4, padx=5)
            self.campos[vm.nome] = (alvo, usuario, senha, janela)
        ttk.Label(c, text="Dashboard").grid(row=10, column=0, sticky="w", padx=5, pady=5)
        ttk.Label(c, text="login automático no navegador", foreground="#5b6372").grid(row=10, column=1, sticky="w", padx=5)
        self.u_painel, self.s_painel = tk.StringVar(value=app.cfg.usuario_painel), tk.StringVar()
        ttk.Entry(c, textvariable=self.u_painel, width=16).grid(row=10, column=2, padx=5)
        ttk.Entry(c, textvariable=self.s_painel, show="•", width=18).grid(row=10, column=3, padx=5)
        ttk.Label(c, foreground="#5b6372", wraplength=700, justify="left",
                  text="As senhas ficam no Gerenciador de Credenciais do Windows. "
                       "Deixe o campo vazio para manter a senha atual. "
                       "Janela: marque para ver a tela da VM; sem marcar, ela roda escondida.").grid(
            row=11, column=0, columnspan=5, sticky="w", padx=5, pady=(12, 8))
        ttk.Button(c, text="Salvar", style="P.TButton", command=self._salvar).grid(row=12, column=0, sticky="w", padx=5)
        self.mostrar()

    def _procurar(self, alvo):
        f = filedialog.askopenfilename(parent=self, filetypes=[("VM do VMware", "*.vmx")])
        if f:
            alvo.set(f)

    def _salvar(self):
        for vm in self.app.cfg.vms:
            u = self.campos[vm.nome][1].get().strip()
            if vm.ssh and u and not USUARIO_VALIDO.match(u):
                messagebox.showerror("Usuário inválido", f"Confira o usuário de {vm.nome}.", parent=self)
                return
        for vm in self.app.cfg.vms:
            alvo, usuario, senha, vm.janela = (v.get() for v in self.campos[vm.nome])
            vm.alvo, vm.usuario = alvo.strip(), usuario.strip()
            if vm.ssh and senha:
                try:
                    self.app.s.guardar_senha(vm, senha)
                except Exception as e:
                    messagebox.showerror("Senha não salva", str(e), parent=self)
                    return
        self.app.cfg.usuario_painel = self.u_painel.get().strip() or "admin"
        if self.s_painel.get():
            try:
                self.app.s.guardar_senha_painel(self.s_painel.get())
            except Exception as e:
                messagebox.showerror("Senha não salva", str(e), parent=self)
                return
        self.app.cfg.salvar()
        self.destroy()


def main():
    if "--demo" in sys.argv:
        from demo import SistemaDemo
        with tempfile.TemporaryDirectory() as pasta:
            cfg = Config(pasta)
            for vm in cfg.vms:
                vm.usuario = "admin" if vm.ssh else ""
            App(cfg, SistemaDemo(cfg)).mainloop()
        return
    if sys.platform != "win32":
        sys.exit("O uso normal é no Windows. Para simular, use --demo.")
    from sistema import Sistema
    cfg = Config()
    App(cfg, Sistema(cfg)).mainloop()


if __name__ == "__main__":
    main()
