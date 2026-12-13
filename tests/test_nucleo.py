"""Pruebas de las reglas que no dependen del sistema operativo."""

import json
import os
import struct
import subprocess
import sys
import time
import unittest
from pathlib import Path

from nebula_defender import analisis, simulador
from nebula_defender.modelo import Hallazgo, Resultado, bajar, subir
from nebula_defender.plataformas import linux

RAIZ = Path(__file__).resolve().parents[1]


class Cabeceras(unittest.TestCase):
    def test_pe_valido(self):
        self.assertTrue(analisis.tiene_cabecera_pe(simulador.cabecera_pe_falsa()))

    def test_mz_sin_pe_no_cuenta(self):
        datos = bytearray(simulador.cabecera_pe_falsa())
        datos[0x80:0x84] = b"XXXX"
        self.assertFalse(analisis.tiene_cabecera_pe(bytes(datos)))

    def test_pe_con_mz_borrado(self):
        datos = bytearray(simulador.cabecera_pe_falsa())
        datos[0:2] = b"\0\0"
        self.assertFalse(analisis.tiene_cabecera_pe(bytes(datos)))
        self.assertTrue(analisis.tiene_cabecera_pe_borrada(bytes(datos)))

    def test_elf(self):
        self.assertTrue(analisis.tiene_cabecera_elf(simulador.cabecera_elf_falsa()))
        self.assertFalse(analisis.tiene_cabecera_elf(b"MZ\x90\x00"))

    def test_datos_cortos_no_revientan(self):
        for d in (b"", b"MZ", b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0xFFFFFFF0)):
            self.assertFalse(analisis.tiene_cabecera_pe(d))


class Jit(unittest.TestCase):
    def test_por_nombre(self):
        self.assertTrue(analisis.es_proceso_jit("C:\\Program Files\\Google\\Chrome\\chrome.exe"))
        self.assertTrue(analisis.es_proceso_jit("powershell.exe"))
        self.assertFalse(analisis.es_proceso_jit("notepad.exe"))

    def test_por_modulo(self):
        self.assertTrue(analisis.es_proceso_jit("raro.exe", {"KERNEL32.DLL", "clr.dll"}))
        self.assertTrue(analisis.es_proceso_jit("qterminal", {"libpcre2-8.so.0.16.1"}))
        self.assertFalse(analisis.es_proceso_jit("raro.exe", {"kernel32.dll", "user32.dll"}))


class Heuristicas(unittest.TestCase):
    def test_repetidas(self):
        t = b"\x55\x41\x57" + b"\x90" * 61
        r = analisis.contenidos_repetidos([t, t, t, b"\xcc" * 64])
        self.assertEqual(r, {t: 3})
        self.assertEqual(analisis.contenidos_repetidos([t, t]), {})

    def test_pe_repetido_no_se_perdona(self):
        pe = simulador.cabecera_pe_falsa()
        self.assertEqual(analisis.contenidos_repetidos([pe, pe, pe]), {})

    def test_parches(self):
        self.assertIn("E_INVALIDARG", analisis.describir_parche(b"\xb8\x57\x00\x07\x80\xc3" + b"\0" * 10))
        self.assertEqual(analisis.describir_parche(b"\xc3" + b"\0" * 15), "ret")
        self.assertIn("hook", analisis.describir_parche(b"\xe9\x10\x20\x30\x40" + b"\0" * 11))

    def test_vista_previa(self):
        v = analisis.vista_previa(simulador.cabecera_pe_falsa())
        self.assertTrue(v.startswith("4d 5a"))
        self.assertIn("NEBULA-DEFENDER-PRUEBA-INOFENSIVA", v)


class Modelo(unittest.TestCase):
    def test_gravedades(self):
        self.assertEqual(bajar("alta", 2), "baja")
        self.assertEqual(bajar("info"), "info")
        self.assertEqual(subir("media"), "alta")
        self.assertEqual(subir("crítica"), "crítica")
        self.assertEqual(analisis.max_gravedad("media", "info", "alta"), "alta")
        with self.assertRaises(ValueError):
            Hallazgo("x", "x", "grave", 1, "p", "d")

    def test_json(self):
        r = Resultado()
        r.agregar(Hallazgo("a", "A", "baja", 2, "p", "d", direccion=0x1000))
        r.agregar(Hallazgo("b", "B", "crítica", 1, "p", "d"))
        d = r.a_dict("0.0")
        self.assertEqual([h["tipo"] for h in d["hallazgos"]], ["b", "a"])
        self.assertEqual(d["hallazgos"][1]["direccion"], "0x1000")
        self.assertEqual(d["conteo"]["crítica"], 1)
        json.dumps(d, ensure_ascii=False)


class MapsLinux(unittest.TestCase):
    TEXTO = (
        "55d0c0a00000-55d0c0a21000 r-xp 00000000 08:02 123 /usr/bin/python3.13\n"
        "7f75f7984000-7f75f7994000 rwxs 00000000 00:01 58713                      /dev/zero (deleted)\n"
        "7f0000000000-7f0000001000 r-xp 00000000 00:00 0 \n"
        "7f0000002000-7f0000003000 r-xp 00000000 00:05 9 /memfd:carga (deleted)\n"
        "7ffd1000-7ffd2000 r-xp 00000000 00:00 0                          [vdso]\n"
    )

    def test_parseo(self):
        m = linux.leer_maps(self.TEXTO)
        self.assertEqual(len(m), 5)
        self.assertFalse(m[0].anonimo)
        self.assertTrue(m[1].anonimo and m[1].escribible and m[1].ejecutable)
        self.assertTrue(m[2].anonimo)
        self.assertTrue(m[3].ruta.startswith("/memfd:"))
        self.assertTrue(m[4].especial)
        self.assertEqual(m[1].tamano, 0x10000)


@unittest.skipUnless(sys.platform.startswith("linux") or os.name == "nt", "solo Windows o Linux")
class Integracion(unittest.TestCase):
    """Lanza el simulador inofensivo y comprueba que el escáner lo encuentra."""

    def test_detecta_simulador(self):
        env = dict(os.environ, PYTHONPATH=str(RAIZ / "src"), PYTHONIOENCODING="utf-8")
        sim = subprocess.Popen([sys.executable, "-m", "nebula_defender", "simular", "--segundos", "30"],
                               stdout=subprocess.PIPE, text=True, env=env, encoding="utf-8")
        try:
            pid = None
            for _ in range(10):
                linea = sim.stdout.readline()
                if "PID" in linea:
                    pid = int(linea.rsplit("PID", 1)[1].split()[0])
                    break
            self.assertIsNotNone(pid)
            time.sleep(0.5)
            out = subprocess.run([sys.executable, "-m", "nebula_defender", "escanear", "--pid", str(pid), "--json", "-"],
                                 capture_output=True, text=True, env=env, encoding="utf-8")
            self.assertEqual(out.returncode, 2, out.stderr)
            d = json.loads(out.stdout)
            tipos = {h["tipo"] for h in d["hallazgos"]}
            graves = [h for h in d["hallazgos"] if h["gravedad"] == "crítica"]
            self.assertTrue(graves, d["hallazgos"])
            if os.name == "nt":
                self.assertIn("pe-en-memoria", tipos)
                self.assertIn("hilo-sin-modulo", tipos)
        finally:
            sim.kill()
            sim.wait()


if __name__ == "__main__":
    unittest.main()


class Interfaz(unittest.TestCase):
    """Lo que la ventana usa, sin abrir la ventana."""

    def _datos(self):
        r = Resultado()
        r.agregar(Hallazgo("pe-en-memoria", "PE", "crítica", 7, "svchost.exe", "d"))
        r.agregar(Hallazgo("memoria-privada-ejecutable", "M", "baja", 8, "msedge.exe", "d"))
        return r.a_dict("0.0")

    def test_explicar(self):
        from nebula_defender import explicar

        d = explicar.resultado(self._datos())
        self.assertEqual(d["veredicto"]["color"], "rojo")
        self.assertIn("svchost.exe", d["hallazgos"][0]["simple_texto"])
        self.assertEqual(d["hallazgos"][0]["simple_nivel"], "Peligro")
        self.assertEqual(explicar.veredicto({})["color"], "verde")
        self.assertEqual(explicar.veredicto({"media": 2})["color"], "ambar")

    def test_informe_html_escapa(self):
        from nebula_defender import explicar, informe_html

        d = self._datos()
        d["hallazgos"][0]["proceso"] = "<script>alert(1)</script>"
        html = informe_html.generar(explicar.resultado(d))
        self.assertNotIn("<script>alert", html)
        self.assertIn("&lt;script&gt;", html)

    def test_descendientes(self):
        self.assertEqual(analisis.descendientes([(10, 1), (11, 10), (12, 11), (13, 1)], 10), {11, 12})
        self.assertEqual(analisis.descendientes([(5, 5)], 5), set())  # ciclo: PID que es su propio padre

    @unittest.skipUnless(sys.platform.startswith("linux") or os.name == "nt", "solo Windows o Linux")
    def test_api_escaneo_y_prueba(self):
        import tempfile

        from nebula_defender.gui import app

        with tempfile.TemporaryDirectory() as tmp:
            os.environ["LOCALAPPDATA"] = tmp
            api = app.Api()
            self.assertTrue(api.info()["version"])
            for modo in ("rapida", "prueba"):
                self.assertTrue(api.iniciar(modo))
                for _ in range(300):
                    e = api.estado()
                    if e["fase"] in ("terminado", "error"):
                        break
                    time.sleep(0.1)
                self.assertEqual(e["fase"], "terminado", e.get("error"))
            self.assertTrue(e["resultado"]["prueba_superada"])
            self.assertEqual(len(api.historial()), 1)  # la prueba no se guarda en el historial
            self.assertFalse(api.abrir_enlace("https://malo.example/"))


class Actualizaciones(unittest.TestCase):
    URL = "https://github.com/s-Nebula/nebula-defender/releases/download/v9.0.0/Nebula-Defender-9.0.0-Instalador.exe"

    def _m(self, **cambios):
        m = {"version": "9.0.0", "windows": {"url": self.URL, "sha256": "a" * 64, "bytes": 10}}
        m["windows"].update(cambios)
        return m

    def test_versiones(self):
        from nebula_defender.actualizar import a_tupla, es_mas_nueva

        self.assertEqual(a_tupla("0.10.2"), (0, 10, 2))
        self.assertTrue(es_mas_nueva("0.10.0", "0.9.9"))
        self.assertFalse(es_mas_nueva("0.2.0", "0.2.0"))
        self.assertFalse(es_mas_nueva("0.1.9", "0.2.0"))

    def test_manifiesto_rechaza_origen_ajeno(self):
        from nebula_defender.actualizar import ErrorActualizacion, validar_manifiesto

        self.assertEqual(validar_manifiesto(self._m())["version"], "9.0.0")
        for malo in ("https://evil.example/x.exe", "http://github.com/s-Nebula/nebula-defender/releases/download/x.exe",
                     "https://github.com/s-Nebula/nebula-defender/releases/download/../../otro/x.exe",
                     "https://github.com/otro/nebula-defender/releases/download/v1/x.exe"):
            with self.assertRaises(ErrorActualizacion, msg=malo):
                validar_manifiesto(self._m(url=malo))
        with self.assertRaises(ErrorActualizacion):
            validar_manifiesto(self._m(sha256="xyz"))

    def test_descarga_verifica_huella(self):
        import hashlib
        import io
        import tempfile
        from pathlib import Path
        from unittest import mock

        from nebula_defender import actualizar

        contenido = b"instalador de prueba" * 1000
        bueno = hashlib.sha256(contenido).hexdigest()

        class Resp(io.BytesIO):
            headers = {"Content-Length": str(len(contenido))}

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(actualizar, "_abrir", lambda u, t: Resp(contenido)):
            info = actualizar.validar_manifiesto(self._m(sha256=bueno))
            ruta = actualizar.descargar(info, Path(tmp))
            self.assertEqual(ruta.read_bytes(), contenido)
            with self.assertRaises(actualizar.ErrorActualizacion):
                actualizar.descargar(actualizar.validar_manifiesto(self._m(url=self.URL.replace("9.0.0", "9.0.1"), sha256="b" * 64)), Path(tmp))
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), [ruta.name])  # no queda basura
