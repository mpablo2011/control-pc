"""Programa de la PC: servidor más un ícono junto al reloj."""
import os
import sys
import threading
import webbrowser

import pystray
from PIL import Image

import control_pc

PAGINA = f"http://localhost:{control_pc.PUERTO}/vincular"


class Servidor(control_pc.ThreadingHTTPServer):
    allow_reuse_address = False  # evita dos copias escuchando a la vez


def vincular(*_):
    webbrowser.open(PAGINA)


def main():
    if sys.stdout is None:
        sys.stdout = sys.stderr = open(os.devnull, "w")
    try:
        servidor, seguro = control_pc.crear_servidores(Servidor)
    except OSError:  # ya está abierto
        vincular()
        return
    for s in (servidor, seguro):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))

    def salir(icono, _):
        servidor.shutdown()
        seguro.shutdown()
        icono.stop()

    icono = pystray.Icon("ControlPC", Image.open(os.path.join(base, "icono.png")), "Control PC",
                         pystray.Menu(pystray.MenuItem("Vincular un celular" if control_pc.en_espanol() else "Pair a phone", vincular, default=True),
                                      pystray.MenuItem("Salir" if control_pc.en_espanol() else "Exit", salir)))
    if "--vincular" in sys.argv:
        vincular()
    icono.run()


if __name__ == "__main__":
    main()
