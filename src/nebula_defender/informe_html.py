"""Informe en HTML de una sola página, para guardar, imprimir o enviar.
Recibe el resultado ya pasado por `explicar.resultado`."""

from __future__ import annotations

from html import escape as e

_COLOR = {"rojo": "#c42b2b", "ambar": "#a8501c", "verde": "#1b7560", "gris": "#5d6472"}


def _fecha(iso: str) -> str:
    return iso.replace("T", " ")[:16] if iso else ""


def generar(r: dict) -> str:
    v = r["veredicto"]
    importantes = [h for h in r["hallazgos"] if h["gravedad"] in ("crítica", "alta", "media")]
    menores = [h for h in r["hallazgos"] if h["gravedad"] in ("baja", "info")]
    filas = []
    for h in importantes:
        tecnico = [("Proceso", f"{h['proceso']} (PID {h['pid']})"), ("Ruta", h.get("ruta", "")),
                   ("Dirección", h.get("direccion") or ""), ("Protección", h.get("proteccion", "")),
                   ("MITRE ATT&CK", h.get("mitre", "")), ("Detalle técnico", h.get("detalle", "")),
                   ("Evidencia", h.get("evidencia", ""))]
        dl = "".join(f"<dt>{e(k)}</dt><dd>{e(str(x))}</dd>" for k, x in tecnico if x)
        filas.append(
            f'<section class="h" style="border-color:{_COLOR[h["color"]]}">'
            f'<p class="nivel" style="color:{_COLOR[h["color"]]}">{e(h["simple_nivel"])}</p>'
            f'<h3>{e(h["simple_titulo"])}</h3><p>{e(h["simple_texto"])}</p>'
            f'<p class="hacer"><b>Qué hacer:</b> {e(h["que_hacer"])}</p><dl>{dl}</dl></section>'
        )
    menores_html = ""
    if menores:
        items = "".join(f"<li>{e(h['proceso'])} (PID {h['pid']}): {e(h['titulo'])}</li>" for h in menores)
        menores_html = f"<h2>Probablemente normal ({len(menores)})</h2><ul class='menores'>{items}</ul>"
    sin_acceso = ", ".join(sorted({p["proceso"] for p in r.get("procesos_sin_acceso", [])}))
    modo = {"rapida": "Revisión rápida", "profunda": "Revisión a fondo", "prueba": "Prueba con el simulador"}.get(r.get("modo", ""), "Revisión")
    return f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8"><title>Informe de Nebula Defender · {e(r.get('equipo', ''))}</title>
<style>
body{{font:15px/1.55 "Segoe UI",system-ui,sans-serif;color:#1a1d23;max-width:820px;margin:40px auto;padding:0 24px}}
h1{{font-size:26px;margin:0}} h2{{font-size:18px;margin:32px 0 12px}} h3{{margin:2px 0 6px;font-size:17px}}
.sub{{color:#5d6472;margin:4px 0 24px}} .ver{{border-left:4px solid;padding:14px 18px;background:#f5f6f8}}
.ver b{{font-size:18px}} .datos{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:18px 0}}
.datos div{{background:#f5f6f8;padding:10px 14px}} .datos span{{display:block;color:#5d6472;font-size:13px}}
.h{{border-left:4px solid;padding:12px 18px;margin:14px 0;background:#fafafb}} .nivel{{margin:0;font-weight:600;font-size:13px}}
.hacer{{background:#fff;border:1px solid #e3e5ea;padding:8px 12px}}
dl{{display:grid;grid-template-columns:140px 1fr;gap:4px 12px;font-size:13px;color:#3c414b}} dt{{color:#5d6472}}
dd{{margin:0;word-break:break-all;font-family:Consolas,monospace}} .menores{{font-size:13px;color:#5d6472}}
footer{{margin-top:40px;font-size:12px;color:#5d6472;border-top:1px solid #e3e5ea;padding-top:12px}}
</style></head><body>
<h1>Informe de Nebula Defender</h1>
<p class="sub">{e(modo)} · equipo {e(r.get('equipo', ''))} · {e(r.get('sistema', ''))} · {e(_fecha(r.get('inicio', '')))}</p>
<div class="ver" style="border-color:{_COLOR[v['color']]}"><b>{e(v['titulo'])}</b><br>{e(v['texto'])}</div>
<div class="datos"><div><span>Programas revisados</span>{r.get('procesos_revisados', 0)}</div>
<div><span>Hallazgos importantes</span>{len(importantes)}</div>
<div><span>Sin acceso (protegidos)</span>{len(r.get('procesos_sin_acceso', []))}</div></div>
{'<p><b>Revisión cancelada:</b> el resultado es parcial.</p>' if r.get('cancelado') else ''}
{'<h2>Hallazgos</h2>' + ''.join(filas) if filas else ''}
{menores_html}
{f'<p class="menores">Programas que Windows protege y no se pueden leer: {e(sin_acceso)}.</p>' if sin_acceso else ''}
<footer>Nebula Defender {e(r.get('version', ''))} · FORBIDDEN S.A.S. · https://vestasecurity.date/aplicaciones/nebula-defender/<br>
Un hallazgo es una señal que hay que revisar, no una condena. Este informe puede contener nombres de programas y rutas del equipo: compártelo solo con quien deba verlo.</footer>
</body></html>
"""
