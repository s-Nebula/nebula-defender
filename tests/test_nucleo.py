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
