"use strict";
/* Interfaz de Nebula Defender. Habla con Python por window.pywebview.api.
   Si se abre en un navegador normal (para diseñar), usa datos de ejemplo. */

const $ = (id) => document.getElementById(id);
const MODOS = { rapida: "Revisión rápida", profunda: "Revisión a fondo", prueba: "Prueba con el simulador" };
let api = null;
let sondeo = null;
let vistaRevisar = "v-inicio";

/* ---------- utilidades ---------- */
function mostrar(id) {
  for (const v of document.querySelectorAll(".vista")) v.classList.toggle("oculto", v.id !== id);
  if (["v-inicio", "v-escaneo", "v-resultado"].includes(id)) vistaRevisar = id;
  const pest = id === "v-historial" ? "historial" : id === "v-acerca" ? "acerca" : "revisar";
  for (const b of document.querySelectorAll(".pestana")) b.classList.toggle("activa", b.dataset.vista === pest);
  window.scrollTo(0, 0);
}
function plural(n, uno, varios) { return `${n} ${n === 1 ? uno : varios}`; }
function duracion(s) {
  s = Math.round(s || 0);
  if (s < 60) return `${s} s`;
  return `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, "0")} s`;
}
function fecha(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  return d.toLocaleString("es-CO", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
}
function haceCuanto(iso) {
  const min = Math.round((Date.now() - new Date(iso).getTime()) / 60000);
  if (min < 1) return "hace un momento";
  if (min < 60) return `hace ${plural(min, "minuto", "minutos")}`;
  const h = Math.round(min / 60);
  if (h < 24) return `hace ${plural(h, "hora", "horas")}`;
  return `hace ${plural(Math.round(h / 24), "día", "días")}`;
}
function segundosEntre(a, b) { return a && b ? (new Date(b) - new Date(a)) / 1000 : 0; }

/* ---------- inicio ---------- */
async function cargarInfo() {
  const i = await api.info();
  $("version").textContent = `v${i.version}`;
  $("acerca-version").textContent = `Versión ${i.version}`;
  $("aviso-admin").classList.toggle("oculto", i.admin);
  $("chk-auto").checked = i.auto_actualizar !== false;
  $("acerca-yara").textContent = i.yara ? "Reglas YARA activas." : "Reglas YARA no disponibles: la revisión a fondo no busca firmas.";
  const u = i.ultimo;
  $("ultimo").textContent = u
    ? `Última revisión ${haceCuanto(u.inicio)}: ${u.veredicto.titulo.toLowerCase()}.`
    : "Todavía no has revisado este equipo.";
}

function modoElegido() { return document.querySelector('input[name="modo"]:checked').value; }

async function empezar(modo) {
  const ok = await api.iniciar(modo);
  if (!ok) return;
  $("esc-modo").textContent = MODOS[modo];
  $("esc-titulo").textContent = modo === "prueba" ? "Lanzando el programa de prueba…" : "Preparando la revisión…";
  $("barra").classList.add("indeterminado");
  $("barra-relleno").style.width = "";
  $("esc-pct").textContent = "";
  $("esc-cuenta").textContent = "";
  $("esc-proceso").textContent = "—";
  $("esc-graves").classList.add("oculto");
  $("btn-cancelar").disabled = false;
  mostrar("v-escaneo");
  sondeo = setInterval(actualizar, 200);
}

async function actualizar() {
  const e = await api.estado();
  if (e.fase === "escaneando" && e.total) {
    const pct = Math.min(100, Math.round((e.hechos / e.total) * 100));
    $("barra").classList.remove("indeterminado");
    $("barra-relleno").style.width = `${pct}%`;
    $("barra").setAttribute("aria-valuenow", pct);
    $("esc-titulo").textContent = e.modo === "profunda" ? "Revisando a fondo la memoria…" : "Revisando la memoria…";
    $("esc-pct").textContent = `${pct} %`;
    $("esc-cuenta").textContent = `${e.hechos} de ${e.total} programas`;
    $("esc-proceso").textContent = e.proceso || "—";
    if (e.graves) {
      $("esc-graves").textContent = `${plural(e.graves, "hallazgo importante", "hallazgos importantes")} hasta ahora`;
      $("esc-graves").classList.remove("oculto");
    }
  }
  $("esc-tiempo").textContent = duracion(e.segundos);
  if (e.fase === "terminado") {
    clearInterval(sondeo); sondeo = null;
    pintarResultado(e.resultado, e.segundos);
    cargarInfo();
  } else if (e.fase === "error") {
    clearInterval(sondeo); sondeo = null;
    pintarError(e.error);
  }
}

/* ---------- resultado ---------- */
function tarjeta(h) {
  const t = $("t-hallazgo").content.firstElementChild.cloneNode(true);
  t.classList.add(h.color);
  t.querySelector(".nivel").textContent = h.simple_nivel;
  t.querySelector(".h-proceso").textContent = `${h.proceso} · PID ${h.pid}`;
  t.querySelector(".h-titulo").textContent = h.simple_titulo;
  t.querySelector(".h-texto").textContent = h.simple_texto;
  t.querySelector(".h-hacer span").textContent = h.que_hacer;
  const dl = t.querySelector("dl");
  const filas = [["Hallazgo", h.titulo], ["Programa", h.ruta], ["Dirección", h.direccion], ["Tamaño", h.tamano ? `${h.tamano.toLocaleString("es-CO")} bytes` : ""],
    ["Protección", h.proteccion], ["MITRE ATT&CK", h.mitre], ["Explicación técnica", h.detalle], ["Evidencia", h.evidencia]];
  for (const [k, v] of filas) {
    if (!v) continue;
    const dt = document.createElement("dt"); dt.textContent = k;
    const dd = document.createElement("dd"); dd.textContent = v;
    dl.append(dt, dd);
  }
  return t;
}

function pintarResultado(r, segundos) {
  const v = r.veredicto;
  const prueba = r.modo === "prueba";
  $("res-modo").textContent = `${MODOS[r.modo] || "Revisión"} · ${fecha(r.inicio)}`;
  if (prueba) {
    $("veredicto").className = `veredicto ${r.prueba_superada ? "verde" : "rojo"}`;
    $("ver-titulo").textContent = r.prueba_superada ? "Prueba superada: Nebula Defender funciona" : "La prueba no detectó el programa de prueba";
    $("ver-texto").textContent = r.prueba_superada
      ? "Lanzamos un programa inofensivo que imita lo que deja un ataque en memoria, y lo encontramos. Abajo ves cómo se presenta un hallazgo real. El programa de prueba ya se cerró."
      : "Algo impidió revisar el programa de prueba (quizá tu antivirus lo bloqueó). Prueba de nuevo o escríbenos.";
  } else {
    $("veredicto").className = `veredicto ${v.color}`;
    $("ver-titulo").textContent = r.cancelado ? "Revisión cancelada" : v.titulo;
    $("ver-texto").textContent = r.cancelado ? `Se alcanzaron a revisar ${r.procesos_revisados} programas. ${v.titulo}.` : v.texto;
  }
  const importantes = r.hallazgos.filter((h) => ["crítica", "alta", "media"].includes(h.gravedad));
  const menores = r.hallazgos.filter((h) => ["baja", "info"].includes(h.gravedad));
  $("c-procesos").textContent = r.procesos_revisados;
  $("c-importantes").textContent = importantes.length;
  $("c-sinacceso").textContent = r.procesos_sin_acceso.length;
  $("c-tiempo").textContent = duracion(segundos ?? segundosEntre(r.inicio, r.fin));
  const li = $("lista-importantes"); li.replaceChildren(...importantes.map(tarjeta));
  const lm = $("lista-menores"); lm.replaceChildren(...menores.map(tarjeta));
  $("menores").classList.toggle("oculto", menores.length === 0);
  $("menores").open = false;
  $("menores-titulo").textContent = `Lo que probablemente es normal (${menores.length})`;
  $("btn-guardar").disabled = false;
  mostrar("v-resultado");
}

function pintarError(msg) {
  $("veredicto").className = "veredicto ambar";
  $("res-modo").textContent = "Error";
  $("ver-titulo").textContent = "No se pudo completar la revisión";
  $("ver-texto").textContent = msg;
  for (const id of ["c-procesos", "c-importantes", "c-sinacceso"]) $(id).textContent = "—";
  $("lista-importantes").replaceChildren();
  $("menores").classList.add("oculto");
  $("btn-guardar").disabled = true;
  mostrar("v-resultado");
}

/* ---------- actualizaciones ---------- */
let sondeoAct = null;
function mb(b) { return (b / 1048576).toLocaleString("es-CO", { maximumFractionDigits: 1 }); }

async function vigilarActualizacion(manual) {
  if (manual) await api.buscar_actualizacion(true);
  else await api.buscar_actualizacion();
  clearInterval(sondeoAct);
  sondeoAct = setInterval(pintarActualizacion, 700);
  pintarActualizacion();
}

async function pintarActualizacion() {
  const a = await api.estado_actualizacion();
  const estado = $("act-estado"), nov = $("novedad");
  const textos = {
    apagado: "Búsqueda automática desactivada.", buscando: "Buscando…", al_dia: `Tienes la versión más reciente (${a.version || ""}).`,
    error: "No se pudo consultar: revisa tu conexión a internet e inténtalo más tarde.",
  };
  if (textos[a.fase] !== undefined) {
    estado.textContent = textos[a.fase];
    nov.classList.add("oculto");
    if (a.fase !== "buscando") clearInterval(sondeoAct);
    return;
  }
  // Hay una versión nueva: descargando, lista o disponible (fuera de Windows)
  nov.classList.remove("oculto");
  $("nov-titulo").textContent = `Hay una versión nueva: Nebula Defender ${a.version}`;
  $("nov-notas").replaceChildren(...(a.notas || []).map((n) => { const li = document.createElement("li"); li.textContent = n; return li; }));
  $("btn-nov-notas").classList.toggle("oculto", !(a.notas || []).length);
  const barra = $("nov-barra");
  if (a.fase === "descargando") {
    const pct = a.total ? Math.min(100, Math.round((a.hechos / a.total) * 100)) : 0;
    $("nov-detalle").textContent = a.total ? `Descargando… ${pct} % (${mb(a.hechos)} de ${mb(a.total)} MB)` : "Descargando…";
    barra.classList.remove("oculto");
    $("nov-relleno").style.width = `${pct}%`;
    $("btn-instalar").disabled = true;
    estado.textContent = `Descargando la versión ${a.version}…`;
  } else if (a.fase === "lista") {
    $("nov-detalle").textContent = "Ya está descargada y verificada. Se instala en unos segundos; tu historial se conserva.";
    barra.classList.add("oculto");
    $("btn-instalar").disabled = false;
    $("btn-instalar").textContent = "Instalar ahora";
    estado.textContent = `Versión ${a.version} lista para instalar.`;
    clearInterval(sondeoAct);
  } else {
    $("nov-detalle").textContent = "Descárgala desde la página de Nebula Defender.";
    barra.classList.add("oculto");
    $("btn-instalar").disabled = false;
    $("btn-instalar").textContent = "Abrir la página";
    $("btn-instalar").dataset.url = a.pagina || "https://vestasecurity.date/aplicaciones/nebula-defender/";
    estado.textContent = `Versión ${a.version} disponible.`;
    clearInterval(sondeoAct);
  }
}

async function instalar() {
  const b = $("btn-instalar");
  if (b.dataset.url) { api.abrir_enlace(b.dataset.url); return; }
  if (sondeo) { $("nov-detalle").textContent = "Espera a que termine la revisión en curso y vuelve a intentarlo."; return; }
  b.disabled = true;
  const ok = await api.instalar_actualizacion();
  $("nov-detalle").textContent = ok ? "Instalando… Nebula Defender se cerrará y se abrirá de nuevo." : "No se pudo abrir el instalador. Inténtalo de nuevo.";
  if (!ok) b.disabled = false;
}

/* ---------- historial ---------- */
async function cargarHistorial() {
  const lista = await api.historial();
  const cont = $("lista-historial");
  if (!lista.length) {
    const p = document.createElement("p"); p.className = "vacio"; p.textContent = "Todavía no hay revisiones guardadas.";
    cont.replaceChildren(p);
    $("btn-borrar-historial").classList.add("oculto");
    return;
  }
  $("btn-borrar-historial").classList.remove("oculto");
  cont.replaceChildren(...lista.map((h) => {
    const b = document.createElement("button");
    b.className = `fila-historial ${h.veredicto.color}`;
    const c = h.conteo || {};
    const imp = (c["crítica"] || 0) + (c.alta || 0) + (c.media || 0);
    for (const [txt, cls] of [[fecha(h.inicio), ""], [MODOS[h.modo] || "Revisión", "tenue"],
      [h.cancelado ? "Cancelada" : h.veredicto.titulo, ""], [`${plural(imp, "hallazgo", "hallazgos")} · ${h.procesos} programas`, "tenue"]]) {
      const s = document.createElement("span"); s.textContent = txt; if (cls) s.className = cls; b.append(s);
    }
    b.addEventListener("click", async () => {
      const r = await api.ver(h.id);
      if (r) pintarResultado(r);
    });
    return b;
  }));
}

/* ---------- eventos ---------- */
function enlazar() {
  for (const b of document.querySelectorAll(".pestana")) {
    b.addEventListener("click", () => {
      if (b.dataset.vista === "historial") { cargarHistorial(); mostrar("v-historial"); }
      else if (b.dataset.vista === "acerca") mostrar("v-acerca");
      else mostrar(vistaRevisar);
    });
  }
  $("btn-revisar").addEventListener("click", () => empezar(modoElegido()));
  $("btn-instalar").addEventListener("click", instalar);
  $("btn-nov-notas").addEventListener("click", () => $("nov-notas").classList.toggle("oculto"));
  $("btn-buscar-act").addEventListener("click", () => vigilarActualizacion(true));
  $("chk-auto").addEventListener("change", async (e) => { await api.ajustar_actualizaciones(e.target.checked); vigilarActualizacion(false); });
  $("btn-probar").addEventListener("click", () => empezar("prueba"));
  $("btn-cancelar").addEventListener("click", () => { api.cancelar(); $("btn-cancelar").disabled = true; $("esc-titulo").textContent = "Cancelando…"; });
  $("btn-otra").addEventListener("click", () => mostrar("v-inicio"));
  $("btn-guardar").addEventListener("click", async () => {
    const ruta = await api.guardar_informe("html");
    if (ruta) $("btn-guardar").textContent = "Informe guardado";
    setTimeout(() => { $("btn-guardar").textContent = "Guardar informe"; }, 2500);
  });
  $("btn-borrar-historial").addEventListener("click", async () => {
    if (confirm("¿Borrar todas las revisiones guardadas en este equipo?")) { await api.borrar_historial(); cargarHistorial(); cargarInfo(); }
  });
  for (const a of document.querySelectorAll("[data-url]")) {
    a.addEventListener("click", (ev) => { ev.preventDefault(); api.abrir_enlace(a.dataset.url); });
  }
}

/* ---------- datos de ejemplo (solo en navegador, para diseñar) ---------- */
function apiDeEjemplo() {
  const ejemplo = {
    modo: "rapida", inicio: new Date().toISOString(), fin: new Date().toISOString(), procesos_revisados: 164, cancelado: false,
    procesos_sin_acceso: Array(18).fill({}), veredicto: { color: "rojo", titulo: "Encontramos señales de un posible ataque", texto: "Hay 2 hallazgos que merecen atención inmediata. No apagues el equipo y revisa los detalles abajo." },
    hallazgos: [
      { gravedad: "crítica", color: "rojo", simple_nivel: "Peligro", simple_titulo: "Un programa escondido dentro de otro", proceso: "svchost.exe", pid: 7728,
        simple_texto: "Encontramos un programa completo metido en la memoria de «svchost.exe», sin ningún archivo en el disco. Así se esconden muchas herramientas de espionaje y control remoto para que el antivirus no las vea.",
        que_hacer: "No apagues ni reinicies el equipo: la memoria se borra y con ella la evidencia. Guarda el informe, desconecta el equipo de internet (cable o WiFi) y pide ayuda a un profesional de seguridad.",
        titulo: "Programa (PE) cargado a mano en memoria", ruta: "C:\\Windows\\System32\\svchost.exe", direccion: "0x1b684680000", tamano: 65536, proteccion: "rwx", mitre: "T1620", detalle: "Carga reflectiva.", evidencia: "4d 5a 00 00 …" },
      { gravedad: "alta", color: "rojo", simple_nivel: "Muy sospechoso", simple_titulo: "Código ejecutándose desde un lugar oculto", proceso: "svchost.exe", pid: 7728,
        simple_texto: "Dentro de «svchost.exe» hay una tarea que arrancó desde memoria que no pertenece a ningún programa instalado.",
        que_hacer: "No apagues ni reinicies el equipo.", titulo: "Hilo que arranca en memoria sin archivo", mitre: "T1055" },
      { gravedad: "baja", color: "gris", simple_nivel: "Probablemente normal", simple_titulo: "Código en una zona de memoria inusual", proceso: "msedge.exe", pid: 4120, simple_texto: "", que_hacer: "", titulo: "Memoria ejecutable sin archivo y escribible (RWX)" },
    ],
  };
  let t0 = 0;
  return {
    info: async () => ({ version: "0.2.0", admin: true, yara: true, windows: true, ultimo: { inicio: new Date(Date.now() - 864e5 * 2).toISOString(), veredicto: { titulo: "No encontramos nada raro" } } }),
    iniciar: async () => { t0 = Date.now(); return true; },
    estado: async () => {
      const s = (Date.now() - t0) / 1000, total = 164, hechos = Math.min(total, Math.floor(s * 40));
      if (hechos >= total) return { fase: "terminado", segundos: s, resultado: ejemplo };
      return { fase: "escaneando", modo: "rapida", hechos, total, proceso: ["chrome.exe", "explorer.exe", "svchost.exe"][hechos % 3], graves: hechos > 90 ? 2 : 0, segundos: s };
    },
    cancelar: async () => {}, historial: async () => [], ver: async () => ejemplo, borrar_historial: async () => 0,
    guardar_informe: async () => "", abrir_enlace: async () => true,
    buscar_actualizacion: async () => true, ajustar_actualizaciones: async (v) => v, instalar_actualizacion: async () => true,
    estado_actualizacion: async () => {
      const s = (Date.now() - t0) / 1000;
      const base = { version: "0.3.0", notas: ["Revisión programada cada semana.", "Informe en PDF."] };
      return s < 3 ? { fase: "descargando", hechos: Math.floor(s * 4e6), total: 12.8e6, ...base } : { fase: "lista", ...base };
    },
  };
}

async function arrancar(a) {
  if (api) return;
  api = a;
  enlazar();
  await cargarInfo();
  // Los botones se activan cuando el puente con Python ya responde (tarda unos segundos al abrir).
  $("btn-revisar").disabled = false;
  $("btn-probar").disabled = false;
  vigilarActualizacion(false);
  const vista = new URLSearchParams(location.search).get("vista");  // solo para capturas de diseño
  if (vista === "resultado") pintarResultado((await api.ver("x")), 4.2);
  else if (vista === "historial") { await cargarHistorial(); mostrar("v-historial"); }
  else if (vista === "acerca") mostrar("v-acerca");
  else if (vista === "escaneo") { empezar("rapida"); }
}

window.addEventListener("pywebviewready", () => arrancar(window.pywebview.api));
window.addEventListener("DOMContentLoaded", () => {
  if (window.pywebview && window.pywebview.api) arrancar(window.pywebview.api);
  else setTimeout(() => { if (!api && !window.pywebview) arrancar(apiDeEjemplo()); }, 600);
});
