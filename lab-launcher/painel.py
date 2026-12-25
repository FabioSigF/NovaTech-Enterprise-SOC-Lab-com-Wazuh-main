"""Abre o dashboard do Wazuh já autenticado e coloca nele o botão Reautenticar.

Usa uma janela do Edge (ou Chrome) com perfil próprio, controlada pelo protocolo de
depuração do navegador. A senha nunca chega à página: o login é feito aqui, e o
navegador recebe só o cookie da sessão.
"""
import base64
import hashlib
import http.client
import json
import os
import socket
import ssl
import struct
import subprocess
import threading
import time
from http.cookies import SimpleCookie
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


class SenhaPainelRecusada(Exception):
    pass


class ErroPainel(Exception):
    pass


BOTAO = r"""
(() => {
  if (window.top !== window || location.origin !== __ORIGEM__) return;
  const rotulo = 'Reautenticar';
  let espera;
  const criar = () => {
    if (!document.body || document.getElementById('lab-reautenticar')) return;
    const b = document.createElement('button');
    b.id = 'lab-reautenticar';
    b.type = 'button';
    b.textContent = rotulo;
    Object.assign(b.style, {position: 'fixed', right: '20px', bottom: '20px', zIndex: 2147483647,
      padding: '10px 16px', border: '0', borderRadius: '6px', background: '#1f5fbf', color: '#fff',
      font: '600 14px "Segoe UI", sans-serif', cursor: 'pointer', boxShadow: '0 2px 8px rgba(0,0,0,.3)'});
    b.addEventListener('click', () => {
      b.disabled = true;
      b.textContent = 'Entrando…';
      espera = setTimeout(() => window.labResultado(
        'Sem resposta. No Lab Launcher, clique em Abrir dashboard'), 30000);
      try { window.labReautenticar('entrar'); }
      catch (e) { window.labResultado('Abra o Lab Launcher e clique em Abrir dashboard'); }
    });
    document.body.append(b);
  };
  if (window.labResultado) return;
  window.labResultado = (texto) => {
    clearTimeout(espera);
    const b = document.getElementById('lab-reautenticar');
    if (!b) return;
    b.textContent = texto;
    b.disabled = false;
    setTimeout(() => { b.textContent = rotulo; }, 8000);
  };
  criar();
  document.addEventListener('DOMContentLoaded', criar);
  setInterval(criar, 1500);
})();
"""


def entrar(ip, usuario, senha, cert_der, porta=443):
    """Faz o login e devolve os cookies. Só envia a senha se o certificado for o do servidor."""
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # a conferência é a comparação abaixo
    con = http.client.HTTPSConnection(ip, porta, timeout=20, context=ctx)
    try:
        con.connect()
        if con.sock.getpeercert(True) != cert_der:
            raise ErroPainel("O certificado do dashboard não é o do wazuh-server. Não enviei a senha.")
        con.request("POST", "/auth/login", json.dumps({"username": usuario, "password": senha}),
                    {"Content-Type": "application/json", "osd-xsrf": "true"})
        r = con.getresponse()
        r.read()
        if r.status in (401, 403):
            raise SenhaPainelRecusada()
        if r.status != 200:
            raise ErroPainel(f"O dashboard respondeu {r.status} ao login.")
        cookies = {}
        for linha in r.msg.get_all("Set-Cookie") or []:
            for nome, m in SimpleCookie(linha).items():
                cookies[nome] = m.value
        if not cookies:
            raise ErroPainel("O dashboard não devolveu uma sessão.")
        return cookies
    except (OSError, http.client.HTTPException) as e:
        raise ErroPainel(f"Não consegui falar com o dashboard ({e}).")
    finally:
        con.close()


def ler_certificado(pem):
    """PEM -> (DER, hash da chave pública no formato que o navegador usa)."""
    try:
        cert = x509.load_pem_x509_certificate(pem.encode())
    except ValueError:
        raise ErroPainel("Não consegui ler o certificado do dashboard pelo SSH.")
    chave = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return cert.public_bytes(Encoding.DER), base64.b64encode(hashlib.sha256(chave).digest()).decode()


class WebSocket:
    """Cliente mínimo, só para falar com o navegador em 127.0.0.1."""

    def __init__(self, porta, caminho):
        self.s = socket.create_connection(("127.0.0.1", porta), 5)
        self.trava = threading.Lock()
        self.buf = b""
        chave = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall((f"GET {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nUpgrade: websocket\r\n"
                        f"Connection: Upgrade\r\nSec-WebSocket-Key: {chave}\r\n"
                        "Sec-WebSocket-Version: 13\r\n\r\n").encode())
        while b"\r\n\r\n" not in self.buf:
            self._mais()
        cab, self.buf = self.buf.split(b"\r\n\r\n", 1)
        if b" 101 " not in cab.split(b"\r\n")[0]:
            self.s.close()
            raise OSError("o navegador recusou a conexão")
        self.s.settimeout(None)

    def _mais(self):
        dados = self.s.recv(65536)
        if not dados:
            raise OSError("conexão com o navegador encerrada")
        self.buf += dados

    def _ler(self, n):
        while len(self.buf) < n:
            self._mais()
        r, self.buf = self.buf[:n], self.buf[n:]
        return r

    def enviar(self, dados, op=1):
        n, masc = len(dados), os.urandom(4)
        tam = (bytes([0x80 | n]) if n < 126 else b"\xfe" + struct.pack(">H", n) if n < 65536
               else b"\xff" + struct.pack(">Q", n))
        corpo = bytes(b ^ masc[i % 4] for i, b in enumerate(dados))
        with self.trava:
            self.s.sendall(bytes([0x80 | op]) + tam + masc + corpo)

    def receber(self):
        msg = b""
        while True:
            a, b = self._ler(2)
            n = b & 127
            if n == 126:
                n = struct.unpack(">H", self._ler(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._ler(8))[0]
            corpo, op = self._ler(n), a & 15
            if op == 8:
                raise OSError("conexão com o navegador encerrada")
            if op == 9:
                self.enviar(corpo, 10)
            elif op in (0, 1, 2):
                msg += corpo
                if a & 0x80:
                    return msg

    def fechar(self):
        try:
            self.s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.s.close()


class Navegador:
    def __init__(self, executavel, perfil, origem, spki, reautenticar, extras=()):
        self.exe, self.perfil, self.origem, self.spki = executavel, Path(perfil), origem, spki
        self.reautenticar = reautenticar      # função que devolve cookies novos
        self.extras = list(extras)
        self.ws, self.n, self.trava = None, 0, threading.Lock()
        self.respostas, self.paginas = {}, {}

    # ---------- conexão ----------
    def _porta(self):
        porta, caminho = (self.perfil / "DevToolsActivePort").read_text().split()[:2]
        return int(porta), caminho

    def conectar(self):
        if self.ws:
            try:
                self.pedir("Browser.getVersion", limite=3)
                return
            except ErroPainel:
                self.desconectar()
        try:
            ws = WebSocket(*self._porta())      # janela aberta por uma execução anterior
        except (OSError, ValueError):
            ws = self._abrir_janela()
        self.paginas = {}
        self.ws = ws
        threading.Thread(target=self._ouvir, args=(ws,), daemon=True).start()
        self.pedir("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True})

    def _abrir_janela(self):
        self.perfil.mkdir(parents=True, exist_ok=True)
        (self.perfil / "DevToolsActivePort").unlink(missing_ok=True)
        try:
            subprocess.Popen([self.exe, f"--user-data-dir={self.perfil}", "--remote-debugging-port=0",
                              f"--ignore-certificate-errors-spki-list={self.spki}", "--no-first-run",
                              "--no-default-browser-check", "--start-maximized", *self.extras, "about:blank"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as e:
            raise ErroPainel(f"Não consegui abrir o navegador ({e}).")
        fim = time.monotonic() + 30
        while time.monotonic() < fim:
            try:
                return WebSocket(*self._porta())
            except (OSError, ValueError):
                time.sleep(.3)
        raise ErroPainel("O navegador abriu, mas não respondeu ao Lab Launcher.")

    def desconectar(self):
        if self.ws:
            self.ws.fechar()
        self.ws = None

    # ---------- mensagens ----------
    def _enviar(self, metodo, params=None, sessao=None, fila=None):
        with self.trava:
            self.n += 1
            ident = self.n
            if fila is not None:
                self.respostas[ident] = fila
        msg = {"id": ident, "method": metodo, "params": params or {}}
        if sessao:
            msg["sessionId"] = sessao
        self.ws.enviar(json.dumps(msg).encode())
        return ident

    def pedir(self, metodo, params=None, sessao=None, limite=15):
        caixa = {"pronto": threading.Event()}
        ident = None
        try:
            ident = self._enviar(metodo, params, sessao, caixa)
            if not caixa["pronto"].wait(limite):
                raise ErroPainel(f"O navegador não respondeu ({metodo}).")
        except (OSError, AttributeError) as e:
            raise ErroPainel(f"Perdi a conexão com o navegador ({e}).")
        finally:
            self.respostas.pop(ident, None)
        if "error" in caixa["msg"]:
            raise ErroPainel(caixa["msg"]["error"].get("message", metodo))
        return caixa["msg"].get("result", {})

    def _ouvir(self, ws):
        try:
            while True:
                m = json.loads(ws.receber())
                if "id" in m:
                    caixa = self.respostas.get(m["id"])
                    if caixa:
                        caixa["msg"] = m
                        caixa["pronto"].set()
                elif m["method"] == "Target.attachedToTarget":
                    self._preparar(m["params"])
                elif m["method"] == "Target.detachedFromTarget":
                    self.paginas = {t: s for t, s in self.paginas.items() if s != m["params"]["sessionId"]}
                elif m["method"] == "Runtime.bindingCalled" and m["params"]["name"] == "labReautenticar":
                    threading.Thread(target=self._clique, daemon=True,
                                     args=(m["sessionId"], m["params"]["executionContextId"])).start()
        except (OSError, ValueError):
            ws.fechar()

    def _preparar(self, p):
        """Instala o botão em cada aba, em um contexto que a página não enxerga."""
        sessao, alvo = p["sessionId"], p["targetInfo"]
        if alvo["type"] == "page":
            self._enviar("Page.enable", sessao=sessao)
            self._enviar("Runtime.enable", sessao=sessao)
            self._enviar("Runtime.addBinding", {"name": "labReautenticar", "executionContextName": "lab"}, sessao)
            self._enviar("Page.addScriptToEvaluateOnNewDocument", {
                "source": BOTAO.replace("__ORIGEM__", json.dumps(self.origem)), "worldName": "lab",
                "runImmediately": True}, sessao)
        self._enviar("Runtime.runIfWaitingForDebugger", sessao=sessao)
        if alvo["type"] == "page":
            self.paginas[alvo["targetId"]] = sessao

    # ---------- ações ----------
    def _gravar_sessao(self, cookies):
        self.pedir("Storage.setCookies", {"cookies": [
            {"name": n, "value": v, "url": self.origem + "/", "path": "/", "secure": True, "httpOnly": True}
            for n, v in cookies.items()]})

    def _clique(self, sessao, contexto):
        try:
            self._gravar_sessao(self.reautenticar())
            url = self.pedir("Runtime.evaluate", {"expression": "location.pathname"}, sessao)["result"]["value"]
            if url.startswith("/app/login"):
                self.pedir("Page.navigate", {"url": self.origem + "/"}, sessao)
            else:
                self.pedir("Page.reload", {}, sessao)
        except Exception as e:
            texto = ("Senha recusada. Corrija em Configurar" if isinstance(e, SenhaPainelRecusada)
                     else str(e) or "Não foi possível entrar")
            try:
                self.pedir("Runtime.evaluate", {"expression": f"window.labResultado({json.dumps(texto)})",
                                                "contextId": contexto}, sessao)
            except ErroPainel:
                pass

    def abrir(self, cookies):
        self.conectar()
        self._gravar_sessao(cookies)
        fim = time.monotonic() + 5
        while not self.paginas and time.monotonic() < fim:
            time.sleep(.1)
        alvos = [t for t in self.pedir("Target.getTargets")["targetInfos"] if t["targetId"] in self.paginas]
        alvo = next((t for t in alvos if t["url"].startswith(self.origem)), None) or \
            next((t for t in alvos if t["url"] == "about:blank"), None)
        if alvo:
            self.pedir("Page.navigate", {"url": self.origem + "/"}, self.paginas[alvo["targetId"]])
            self.pedir("Target.activateTarget", {"targetId": alvo["targetId"]})
        else:
            self.pedir("Target.createTarget", {"url": self.origem + "/"})
