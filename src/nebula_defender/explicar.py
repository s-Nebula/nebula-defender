"""Traducción de los hallazgos a lenguaje sencillo, para la ventana y el
informe que lee alguien que no es técnico."""

from __future__ import annotations

NIVEL = {
    "crítica": ("Peligro", "rojo"),
    "alta": ("Muy sospechoso", "rojo"),
    "media": ("Sospechoso", "ambar"),
    "baja": ("Probablemente normal", "gris"),
    "info": ("Informativo", "gris"),
}

_QUE_HACER_GRAVE = (
    "No apagues ni reinicies el equipo: la memoria se borra y con ella la evidencia. Guarda el informe, desconecta el "
    "equipo de internet (cable o WiFi) y pide ayuda a un profesional de seguridad."
)
_QUE_HACER_REVISAR = (
    "Fíjate si reconoces el programa. Si es algo que instalaste tú y es de un fabricante conocido, probablemente es normal. "
    "Si no lo reconoces, guarda el informe y consulta a alguien de confianza."
)

TIPOS = {
    "pe-en-memoria": (
        "Un programa escondido dentro de otro",
        "Encontramos un programa completo metido en la memoria de «{proceso}», sin ningún archivo en el disco. Así se "
        "esconden muchas herramientas de espionaje y control remoto para que el antivirus no las vea.",
    ),
    "process-hollowing": (
        "Un programa disfrazado",
        "«{proceso}» parece un programa normal, pero lo que corre por dentro es otra cosa. Es una técnica de ataque "
        "llamada «process hollowing»: vacían un programa legítimo y meten el suyo.",
    ),
    "imagen-sustituida": (
        "Un programa que no es lo que dice ser",
        "«{proceso}» dice ser un archivo, pero en memoria está corriendo otro distinto. Es una forma de engañar al antivirus.",
    ),
    "hilo-sin-modulo": (
        "Código ejecutándose desde un lugar oculto",
        "Dentro de «{proceso}» hay una tarea que arrancó desde memoria que no pertenece a ningún programa instalado. Es "
        "la forma más común de ejecutar código inyectado por un atacante.",
    ),
    "memoria-privada-ejecutable": (
        "Código en una zona de memoria inusual",
        "«{proceso}» tiene código en una zona de memoria que no viene de ningún archivo. A veces es normal (navegadores, "
        "programas de .NET o Java lo hacen), pero también es donde se esconde el código inyectado.",
    ),
    "memoria-compartida-ejecutable": (
        "Código en memoria compartida",
        "«{proceso}» tiene código en una zona de memoria compartida que no viene de un archivo. Suele ser normal, pero "
        "conviene revisarlo si aparece junto a otros hallazgos.",
    ),
    "defensa-parcheada": (
        "Alguien desactivó una protección de Windows",
        "En «{proceso}» están modificadas las funciones que Windows usa para que el antivirus revise scripts o registre "
        "eventos. Los atacantes lo hacen para trabajar sin ser vistos. Algunos programas de seguridad también las tocan.",
    ),
    "firma-en-memoria": (
        "Se reconoció una herramienta conocida",
        "En la memoria de «{proceso}» aparece la huella de una herramienta de ataque conocida.",
    ),
    "ejecutable-en-memoria": ("Un programa que corre sin archivo", "«{proceso}» se está ejecutando directamente desde la memoria."),
    "ejecutable-borrado": ("Un programa cuyo archivo fue borrado", "El archivo de «{proceso}» se borró mientras seguía corriendo."),
    "ld-preload": ("Una biblioteca inyectada", "A «{proceso}» le forzaron a cargar código adicional al arrancar."),
    "memoria-anonima-ejecutable": (
        "Código en una zona de memoria inusual",
        "«{proceso}» tiene código en una zona de memoria que no viene de ningún archivo.",
    ),
    "biblioteca-en-memoria": ("Código cargado desde memoria", "«{proceso}» cargó código que no está en el disco."),
    "biblioteca-borrada": ("Código de un archivo borrado", "«{proceso}» usa código de un archivo que ya no existe."),
}


def hallazgo(h: dict) -> dict:
    """Agrega a un hallazgo (en forma de dict) los textos para personas."""
    titulo, texto = TIPOS.get(h["tipo"], (h["titulo"], h["detalle"]))
    nivel, color = NIVEL[h["gravedad"]]
    out = dict(h)
    out["simple_titulo"] = titulo
    out["simple_texto"] = texto.format(proceso=h["proceso"])
    out["simple_nivel"] = nivel
    out["color"] = color
    out["que_hacer"] = _QUE_HACER_GRAVE if h["gravedad"] in ("crítica", "alta") else _QUE_HACER_REVISAR
    return out


def veredicto(conteo: dict) -> dict:
    graves = conteo.get("crítica", 0) + conteo.get("alta", 0)
    if graves:
        return {
            "color": "rojo",
            "titulo": "Encontramos señales de un posible ataque",
            "texto": f"Hay {graves} {'hallazgo' if graves == 1 else 'hallazgos'} que merecen atención inmediata. "
                     "No apagues el equipo y revisa los detalles abajo.",
        }
    if conteo.get("media", 0):
        n = conteo["media"]
        return {
            "color": "ambar",
            "titulo": "Hay cosas que conviene revisar",
            "texto": f"{n} {'cosa parece' if n == 1 else 'cosas parecen'} fuera de lo común, aunque puede ser normal. "
                     "Revisa si reconoces los programas.",
        }
    return {
        "color": "verde",
        "titulo": "No encontramos nada raro",
        "texto": "La memoria de los programas que pudimos revisar no muestra señales de código inyectado.",
    }


def resultado(d: dict) -> dict:
    """El informe JSON completo, con textos para personas."""
    out = dict(d)
    out["hallazgos"] = [hallazgo(h) for h in d["hallazgos"]]
    out["veredicto"] = veredicto(d["conteo"])
    return out
