"""Control remoto de la PC desde el celular. Solo Windows. Requiere la librería cryptography."""
import base64
import ctypes
import datetime
import ctypes.wintypes
import hashlib
import hmac
import html
import ipaddress
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PUERTO = 8765  # página de vinculación, solo desde esta PC
PUERTO_APP = 8766  # celular, cifrado
# Los datos van al perfil del usuario: la carpeta del programa es de solo lectura
CARPETA = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "ControlPC")
os.makedirs(CARPETA, exist_ok=True)
SIN_VENTANA = getattr(subprocess, "CREATE_NO_WINDOW", 0)
ARCHIVO_DISPOSITIVOS = os.path.join(CARPETA, "dispositivos.json")
ARCHIVO_CLAVE = os.path.join(CARPETA, "clave_pc.pem")
# Solo red local; cualquier otro origen se rechaza
REDES = [ipaddress.ip_network(r) for r in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16")]

# Códigos de tecla de Windows
ALT, ESPACIO, IZQ, DER, F = 0x12, 0x20, 0x25, 0x27, 0x46
MUTE, BAJAR, SUBIR, PLAY_MEDIA = 0xAD, 0xAE, 0xAF, 0xB3
EXTENDIDAS = {IZQ, DER, MUTE, BAJAR, SUBIR, PLAY_MEDIA, 0xB0, 0x26, 0x28, 0x5B, 0x2C}

TECLAS = {
    "subir": [SUBIR],
    "bajar": [BAJAR],
    "mute": [MUTE],
    "play": [ESPACIO],
    "play_media": [PLAY_MEDIA],
    "pantalla": [F],
    "cambiar": [ALT, 0x09],  # Alt+Tab
    "ventanas": [0x11, ALT, 0x09],  # Ctrl+Alt+Tab, el selector queda abierto
    "elegir_izq": [IZQ],
    "elegir_der": [DER],
    "elegir_arriba": [0x26],
    "elegir_abajo": [0x28],
    "elegir_ok": [0x0D],  # Enter
    "escritorio": [0x5B, 0x44],  # Win+D
    "cerrar_pestana": [0x11, 0x57],  # Ctrl+W
    "actualizar": [0x74],  # F5
    "salir": [0x1B],  # Esc
    "captura": [0x2C],  # Impr Pant
}

# Estas acciones cambian según el programa que esté en primer plano
EN_NAVEGADOR = {
    "atras": [IZQ],
    "adelante": [DER],
    "siguiente": [0x10, 0x4E],  # Shift+N
    "intro": [0x53],  # S, saltar intro en Netflix
    "subtitulos": [0x43],  # C
    "short_ant": [0x26],  # flecha arriba
    "short_sig": [0x28],  # flecha abajo
}
EN_PROGRAMA = {
    "atras": [ALT, IZQ],
    "adelante": [ALT, DER],
    "siguiente": [0xB0],  # tecla multimedia "siguiente"
}
NAVEGADORES = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe"}
PROGRAMADOS = {"apagar": 30, "apagar_30": 1800, "apagar_60": 3600, "apagar_120": 7200}
MINUTOS_PARA_VINCULAR = 2


def nuevo_pin():
    return f"{secrets.randbelow(10**6):06d}"


vinculacion = {"pin": None, "vence": 0.0, "fallos": 0}  # cerrada hasta habilitarla
ultimo_uso = {}
candado = threading.Lock()


def pin_vigente():
    if vinculacion["pin"] and time.time() < vinculacion["vence"]:
        return vinculacion["pin"]
    return None


def habilitar_vinculacion():
    vinculacion.update(pin=nuevo_pin(), vence=time.time() + MINUTOS_PARA_VINCULAR * 60, fallos=0)


def cerrar_vinculacion():
    vinculacion.update(pin=None, vence=0.0, fallos=0)


def b64(datos):
    return base64.b64encode(datos).decode()


def cargar_clave():
    """Clave privada de esta PC. Se crea la primera vez y no sale de aquí."""
    try:
        with open(ARCHIVO_CLAVE, "rb") as f:
            return serialization.load_pem_private_key(f.read(), None)
    except FileNotFoundError:
        clave = ec.generate_private_key(ec.SECP256R1())
        with open(ARCHIVO_CLAVE, "wb") as f:
            f.write(clave.private_bytes(serialization.Encoding.PEM,
                                        serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
        return clave


CLAVE_PC = cargar_clave()
PUBLICA_PC = CLAVE_PC.public_key().public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def huella(publica):
    return hashlib.sha256(publica).hexdigest()


def codigo_pc():
    h = huella(PUBLICA_PC)[:8].upper()
    return h[:4] + "-" + h[4:]


def firmar(texto):
    return b64(CLAVE_PC.sign(texto.encode(), ec.ECDSA(hashes.SHA256())))


def dispositivos():
    try:
        with open(ARCHIVO_DISPOSITIVOS, encoding="utf-8") as f:
            lista = json.load(f)
    except (OSError, ValueError):
        return []
    # Las vinculaciones de la versión anterior no tienen clave y ya no sirven
    return [d for d in lista if isinstance(d, dict) and "clave" in d]


def guardar_dispositivos(lista):
    temporal = ARCHIVO_DISPOSITIVOS + ".tmp"
    with open(temporal, "w", encoding="utf-8") as f:
        json.dump(lista, f)
    os.replace(temporal, ARCHIVO_DISPOSITIVOS)


def vincular(publica_b64):
    publica = base64.b64decode(publica_b64, validate=True)
    clave = serialization.load_der_public_key(publica)
    if not isinstance(clave, ec.EllipticCurvePublicKey):
        raise ValueError("Clave no válida")
    ident = huella(publica)
    with candado:
        otros = [d for d in dispositivos() if d["id"] != ident]
        guardar_dispositivos(otros + [{"id": ident, "clave": publica_b64, "n": 0,
                                       "nombre": "App Android",
                                       "fecha": time.strftime("%d/%m/%Y %H:%M")}])
    cerrar_vinculacion()


def verificar_orden(cuerpo, firma_b64):
    """Devuelve la acción si la firma es válida y la orden no es una repetición."""
    try:
        orden = json.loads(cuerpo)
        ident, numero, accion, destino = orden["id"], int(orden["n"]), str(orden["accion"]), orden["pc"]
    except (ValueError, KeyError, TypeError):
        return None
    with candado:
        lista = dispositivos()
        d = next((d for d in lista if d["id"] == ident), None)
        if d is None or destino != huella(PUBLICA_PC) or numero <= d["n"]:
            return None
        try:
            publica = serialization.load_der_public_key(base64.b64decode(d["clave"]))
            publica.verify(base64.b64decode(firma_b64), cuerpo, ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError):
            return None
        d["n"] = numero
        guardar_dispositivos(lista)
    ultimo_uso[ident] = time.strftime("%H:%M")
    return accion


def pulsar(codigos):
    tecla = ctypes.windll.user32.keybd_event
    for c in codigos:
        tecla(c, 0, 1 if c in EXTENDIDAS else 0, 0)
    for c in reversed(codigos):
        tecla(c, 0, (1 if c in EXTENDIDAS else 0) | 2, 0)


def primer_plano():
    """Nombre del ejecutable de la ventana activa, en minúsculas."""
    w = ctypes.wintypes
    user32 = ctypes.WinDLL("user32")
    kernel32 = ctypes.WinDLL("kernel32")
    user32.GetForegroundWindow.restype = w.HWND
    user32.GetWindowThreadProcessId.argtypes = [w.HWND, ctypes.POINTER(w.DWORD)]
    kernel32.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    kernel32.OpenProcess.restype = w.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)]
    kernel32.CloseHandle.argtypes = [w.HANDLE]
    pid = w.DWORD()
    user32.GetWindowThreadProcessId(user32.GetForegroundWindow(), ctypes.byref(pid))
    proceso = kernel32.OpenProcess(0x1000, False, pid.value)
    if not proceso:
        return ""
    try:
        ruta = ctypes.create_unicode_buffer(1024)
        largo = w.DWORD(len(ruta))
        if not kernel32.QueryFullProcessImageNameW(proceso, 0, ruta, ctypes.byref(largo)):
            return ""
        return ruta.value.rsplit("\\", 1)[-1].lower()
    finally:
        kernel32.CloseHandle(proceso)


def suspender():
    ctypes.windll.powrprof.SetSuspendState(0, 0, 0)


def ejecutar(accion):
    if accion in TECLAS:
        pulsar(TECLAS[accion])
    elif accion in EN_NAVEGADOR:
        teclas = EN_NAVEGADOR if primer_plano() in NAVEGADORES else EN_PROGRAMA
        if accion not in teclas:  # en VLC, por ejemplo, la S detiene el video
            raise RuntimeError("Ese botón solo funciona en el navegador")
        pulsar(teclas[accion])
    elif accion in PROGRAMADOS:
        subprocess.run(["shutdown", "/a"], check=False, creationflags=SIN_VENTANA)  # reemplaza uno anterior
        subprocess.run(["shutdown", "/s", "/t", str(PROGRAMADOS[accion])], check=True, creationflags=SIN_VENTANA)
    elif accion == "cancelar":
        subprocess.run(["shutdown", "/a"], check=True, creationflags=SIN_VENTANA)
    elif accion == "suspender":
        threading.Timer(1.5, suspender).start()  # primero responde al celular
    elif accion != "probar":
        raise ValueError("Acción desconocida")


def contexto_tls():
    """Certificado armado con la clave de la PC: el celular solo acepta esa clave."""
    archivo = os.path.join(CARPETA, "cert_pc.pem")
    nombre = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Control PC")])
    certificado = (x509.CertificateBuilder().subject_name(nombre).issuer_name(nombre)
                   .public_key(CLAVE_PC.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(datetime.datetime(2020, 1, 1))
                   .not_valid_after(datetime.datetime(2049, 1, 1))
                   .sign(CLAVE_PC, hashes.SHA256()))
    with open(archivo, "wb") as f:
        f.write(certificado.public_bytes(serialization.Encoding.PEM))
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexto.minimum_version = ssl.TLSVersion.TLSv1_2
    contexto.load_cert_chain(archivo, ARCHIVO_CLAVE)
    return contexto


class Manejador(BaseHTTPRequestHandler):
    timeout = 10

    def responder(self, codigo, cuerpo, tipo="application/json; charset=utf-8"):
        datos = cuerpo if isinstance(cuerpo, bytes) else json.dumps(cuerpo).encode()
        self.send_response(codigo)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(datos)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(datos)

    def permitido(self):
        ip = ipaddress.ip_address(self.client_address[0])
        return any(ip in red for red in REDES)

    def cifrado(self):
        return self.server.server_address[1] == PUERTO_APP

    def es_esta_pc(self):
        # Tailscale Serve también llega desde 127.0.0.1: se distingue por los encabezados
        return (self.client_address[0] == "127.0.0.1"
                and self.headers.get("Host") in (f"localhost:{PUERTO}", f"127.0.0.1:{PUERTO}")
                and not self.headers.get("X-Forwarded-For"))

    def cuerpo(self):
        largo = min(int(self.headers.get("Content-Length") or 0), 4000)
        return self.rfile.read(largo)

    def do_GET(self):
        if not self.permitido():
            return self.responder(403, {"error": "Solo red local"})
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/vincular" and self.es_esta_pc():
            return self.responder(200, pagina_vincular().encode(), "text/html; charset=utf-8")
        if url.path == "/hola" and self.cifrado():
            # La app usa esto para encontrar la PC y comprobar que es la suya
            reto = urllib.parse.parse_qs(url.query).get("reto", [""])[0][:64]
            return self.responder(200, {"app": "control-pc", "clave": b64(PUBLICA_PC),
                                        "firma": firmar("hola:" + reto)})
        self.responder(404, {"error": "No existe"})

    def do_POST(self):
        if not self.permitido():
            return self.responder(403, {"error": "Solo red local"})
        if self.path in ("/vincular", "/orden") and not self.cifrado():
            return self.responder(403, {"error": "Actualizá la app"})
        if self.path == "/vincular":
            return self.hacer_vinculo()
        if self.path in ("/habilitar", "/quitar"):
            return self.administrar()
        if self.path != "/orden":
            return self.responder(404, {"error": "No existe"})
        accion = verificar_orden(self.cuerpo(), self.headers.get("X-Firma", ""))
        if accion is None:
            return self.responder(401, {"error": "Orden rechazada: este celular no está vinculado"})
        try:
            ejecutar(accion)
        except ValueError as e:
            return self.responder(404, {"error": str(e)})
        except RuntimeError as e:
            return self.responder(409, {"error": str(e)})
        except Exception:
            return self.responder(500, {"error": "Windows no pudo hacerlo"})
        self.responder(200, {"ok": True})

    def hacer_vinculo(self):
        vigente = pin_vigente()
        if not vigente:
            return self.responder(403, {"error": "Vinculación cerrada. Habilitala desde la PC."})
        if not hmac.compare_digest(self.headers.get("X-Pin", "").encode(), vigente.encode()):
            vinculacion["fallos"] += 1
            if vinculacion["fallos"] >= 5:
                cerrar_vinculacion()
            return self.responder(401, {"error": "PIN incorrecto"})
        try:
            vincular(json.loads(self.cuerpo())["clave"])
        except (ValueError, KeyError, TypeError):
            return self.responder(400, {"error": "Clave no válida"})
        self.responder(200, {"ok": True})

    def administrar(self):
        # Solo desde la propia PC y desde su propia página
        propios = (f"http://localhost:{PUERTO}", f"http://127.0.0.1:{PUERTO}")
        if not self.es_esta_pc() or self.headers.get("Origin") not in propios:
            return self.responder(403, {"error": "Solo desde la PC"})
        datos = urllib.parse.parse_qs(self.cuerpo().decode())
        if self.path == "/habilitar":
            habilitar_vinculacion()
        else:
            quitar = datos.get("id", [""])[0]
            with candado:
                guardar_dispositivos([d for d in dispositivos() if d["id"] != quitar])
        self.send_response(303)
        self.send_header("Location", "/vincular")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def ip_local():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))  # no envía datos, solo elige la interfaz
        return s.getsockname()[0]
    except OSError:
        return "(mirá tu IP con ipconfig)"
    finally:
        s.close()


def crear_servidores(clase=ThreadingHTTPServer):
    local = clase(("127.0.0.1", PUERTO), Manejador)
    app = clase(("0.0.0.0", PUERTO_APP), Manejador)
    app.socket = contexto_tls().wrap_socket(app.socket, server_side=True, do_handshake_on_connect=False)
    return local, app


def en_espanol():
    try:
        return ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF == 0x0A
    except (AttributeError, OSError):
        return True


_red = {"cuando": 0.0, "publica": False}


def red_publica():
    """True si Windows tiene la red como pública (el firewall no deja entrar al celular)."""
    if time.time() - _red["cuando"] > 10:
        try:
            salida = subprocess.run(["powershell", "-NoProfile", "-Command", "(Get-NetConnectionProfile).NetworkCategory"],
                                    capture_output=True, text=True, timeout=8, creationflags=SIN_VENTANA).stdout
        except (OSError, subprocess.SubprocessError):
            salida = ""
        _red.update(cuando=time.time(), publica="Public" in salida)
    return _red["publica"]


def direcciones():
    return [f"http://{socket.gethostname().lower()}.local:{PUERTO}",
            f"http://{ip_local()}:{PUERTO}"]


ESTILO = """*{box-sizing:border-box}body{margin:0;background:#0b0d10;color:#eef;font-family:system-ui,'Segoe UI',sans-serif;padding:28px;display:flex;justify-content:center}
main{width:100%;max-width:460px;background:linear-gradient(#20252e,#151920);border:1px solid #303744;border-radius:32px;padding:28px;display:flex;flex-direction:column;gap:18px}
h1{font-size:23px;margin:0}header{display:flex;align-items:center;gap:14px}.ico{width:48px;height:48px;flex:none;border-radius:14px;background:#8d2a2a;display:flex;align-items:center;justify-content:center}
p{margin:0}form{margin:0}.sub{color:#9aa4b2;font-size:14px;margin-top:3px}.t{background:#11141a;border:1px solid #303744;border-radius:20px;padding:18px;text-align:center}
.r{color:#9aa4b2;font-size:13px;margin:6px 0}.big{font:700 34px ui-monospace,Consolas,monospace;letter-spacing:4px}.pin{font-size:48px;letter-spacing:10px}
button{font:inherit;border:1px solid #3a4352;background:#2a313d;color:#eef;border-radius:16px;cursor:pointer}button:hover,.cafe:hover{filter:brightness(1.25)}
.main{width:100%;height:52px;font-size:17px;background:#2f6fed;border-color:#4b84f5}
.disp{display:flex;align-items:center;gap:12px;text-align:left}.disp>div{flex:1}.disp button{padding:8px 16px;color:#ff9b9b}
.cafe{align-self:center;color:#eef;text-decoration:none;background:#2a313d;border:1px solid #3a4352;border-radius:999px;padding:10px 20px;font-size:14px;display:flex;gap:8px;align-items:center}
.bar{height:6px;border-radius:3px;background:#2a313d;margin-top:12px;overflow:hidden}.bar i{display:block;height:100%;background:#2f6fed}
.pie{text-align:center;color:#9aa4b2;font-size:12px}
.alerta{border-color:#b84343;background:#3a1a1c;font-size:14px}
header>div:nth-child(2){flex:1}.idioma{display:flex;border:1px solid #3a4352;border-radius:999px;overflow:hidden;align-self:flex-start}
.idioma button{border:0;background:none;color:#9aa4b2;border-radius:0;padding:6px 10px;font-size:13px}.idioma .activo{background:#2f6fed;color:#fff;font-weight:700}"""

GUION = r"""<script>
const EN = {"Vincular un celular": "Pair a phone", "La app encuentra esta PC sola en tu Wi-Fi": "The app finds this PC on your Wi-Fi by itself", "Código de esta PC": "This PC's code", "Tiene que coincidir con el de la app": "It must match the one in the app", "Ingresá este PIN en el celular": "Enter this PIN on your phone", "Habilitar vinculación": "Enable pairing", "Quitar": "Remove", "Invitame un café": "Buy me a coffee", "Todavía no hay celulares vinculados": "No phones paired yet", "sin uso desde el arranque": "not used since startup", "Tu Wi-Fi está como red pública: el celular no va a poder conectarse.": "Your Wi-Fi is set as a public network: your phone won't be able to connect.", "Cambialo en Configuración → Red e Internet → Wi-Fi → Red privada.": "Change it in Settings → Network & internet → Wi-Fi → Private network."};
const PATRONES = [[/^Vinculado el (.*)$/, "Paired on $1"], [/^Último uso: (.*)$/, (m, v) => "Last used: " + (EN[v] || v)],
  [/^Vence en (\d+) segundos$/, "Expires in $1 seconds"], [/^Dirección en tu red: (.*)$/, "Address on your network: $1"]];
let idioma; try { idioma = localStorage.getItem("idioma"); } catch (e) {}
idioma = idioma || (navigator.language.startsWith("es") ? "es" : "en");
document.documentElement.lang = idioma;
document.querySelectorAll("[data-idioma]").forEach(b => {
  b.classList.toggle("activo", b.dataset.idioma === idioma);
  b.onclick = () => { try { localStorage.setItem("idioma", b.dataset.idioma); } catch (e) {} location.reload(); };
});
if (idioma === "en") {
  const w = document.createTreeWalker(document.querySelector("main"), NodeFilter.SHOW_TEXT);
  for (let n; (n = w.nextNode());) {
    const s = n.textContent.trim();
    if (s) n.textContent = EN[s] || PATRONES.reduce((v, [r, a]) => v.replace(r, a), s);
  }
}
</script>"""


def dibujo(trazos, lado=24):
    return (f"<svg width='{lado}' height='{lado}' viewBox='0 0 24 24' fill='none' stroke='currentColor' "
            f"stroke-width='2' stroke-linecap='round' stroke-linejoin='round'>{trazos}</svg>")


CELULAR = "<rect x='7' y='2' width='10' height='20' rx='2'/><path d='M11 18h2'/>"
TAZA = "<path d='M4 8h13v6a5 5 0 0 1-5 5H9a5 5 0 0 1-5-5zM17 9h1a3 3 0 0 1 0 6h-1M8 2v3M12 2v3'/>"


def pagina_vincular():
    alerta = ("<div class='t alerta' role='alert'><p><b>Tu Wi-Fi está como red pública: el celular no va a poder conectarse.</b></p>"
              "<p class='r'>Cambialo en Configuración → Red e Internet → Wi-Fi → Red privada.</p></div>") if red_publica() else ""
    pin = pin_vigente()
    if pin:
        quedan = max(0, int(vinculacion["vence"] - time.time()))
        ancho = min(100, quedan * 100 // (MINUTOS_PARA_VINCULAR * 60))
        alta = ("<div class='t'><p class='r'>Ingresá este PIN en el celular</p>"
                f"<p class='big pin'>{pin}</p><div class='bar'><i style='width:{ancho}%'></i></div>"
                f"<p class='r'>Vence en {quedan} segundos</p></div>"
                "<script>setTimeout(() => location.reload(), 5000)</script>")
    else:
        alta = "<form method='post' action='/habilitar'><button class='main'>Habilitar vinculación</button></form>"
    filas = "".join(
        f"<div class='t disp'>{dibujo(CELULAR)}<div><b>{html.escape(d['nombre'])}</b>"
        f"<p class='sub'>Vinculado el {html.escape(d['fecha'])}<br>"
        f"Último uso: {ultimo_uso.get(d['id'], 'sin uso desde el arranque')}</p></div>"
        f"<form method='post' action='/quitar'><input type='hidden' name='id' value='{html.escape(d['id'])}'>"
        "<button>Quitar</button></form></div>"
        for d in dispositivos())
    return ("<!doctype html><meta charset='utf-8'><meta name='viewport' content='width=device-width'>"
            f"<title>Control PC</title><style>{ESTILO}</style><main>"
            f"<header><span class='ico'>{dibujo(CELULAR)}</span><div><h1>Vincular un celular</h1>"
            "<p class='sub'>La app encuentra esta PC sola en tu Wi-Fi</p></div>"
            "<div class='idioma'><button data-idioma='es'>ES</button><button data-idioma='en'>EN</button></div></header>"
            f"{alerta}<div class='t'><p class='r'>Código de esta PC</p><p class='big'>{codigo_pc()}</p>"
            "<p class='r'>Tiene que coincidir con el de la app</p></div>"
            f"{alta}{filas or '<p class=pie>Todavía no hay celulares vinculados</p>'}"
            f"<a class='cafe' href='https://cafecito.app/mpablo2011' target='_blank' rel='noopener'>{dibujo(TAZA, 18)}Invitame un café</a>"
            f"<p class='pie'>Dirección en tu red: {html.escape(ip_local())}</p>"
            "</main>" + GUION)
