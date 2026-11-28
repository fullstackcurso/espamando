// EspaMando: página del móvil de fuera de casa. Mismo formato de mensaje que nucleo.py (v1).
// El SHA-256 y el HMAC van a mano porque son síncronos y funcionan también sin contexto seguro.
(function (raiz) {
  'use strict';
  var K256 = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);

  function sha256(d) {
    var l = d.length, nb = ((l + 9 + 63) >> 6) << 6, m = new Uint8Array(nb);
    m.set(d); m[l] = 0x80;
    var bits = l * 8;
    m[nb - 4] = bits >>> 24; m[nb - 3] = bits >>> 16; m[nb - 2] = bits >>> 8; m[nb - 1] = bits;
    m[nb - 5] = Math.floor(l / 0x20000000);
    var h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                              0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    var w = new Uint32Array(64);
    for (var o = 0; o < nb; o += 64) {
      for (var i = 0; i < 16; i++) {
        w[i] = (m[o + 4 * i] << 24) | (m[o + 4 * i + 1] << 16) | (m[o + 4 * i + 2] << 8) | m[o + 4 * i + 3];
      }
      for (i = 16; i < 64; i++) {
        var a = w[i - 15], b = w[i - 2];
        var s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
        var s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      var A = h[0], B = h[1], C = h[2], D = h[3], E = h[4], F = h[5], G = h[6], H = h[7];
      for (i = 0; i < 64; i++) {
        var S1 = ((E >>> 6) | (E << 26)) ^ ((E >>> 11) | (E << 21)) ^ ((E >>> 25) | (E << 7));
        var t1 = (H + S1 + ((E & F) ^ (~E & G)) + K256[i] + w[i]) | 0;
        var S0 = ((A >>> 2) | (A << 30)) ^ ((A >>> 13) | (A << 19)) ^ ((A >>> 22) | (A << 10));
        var t2 = (S0 + ((A & B) ^ (A & C) ^ (B & C))) | 0;
        H = G; G = F; F = E; E = (D + t1) | 0; D = C; C = B; B = A; A = (t1 + t2) | 0;
      }
      h[0] += A; h[1] += B; h[2] += C; h[3] += D; h[4] += E; h[5] += F; h[6] += G; h[7] += H;
    }
    var r = new Uint8Array(32);
    for (i = 0; i < 8; i++) {
      r[4 * i] = h[i] >>> 24; r[4 * i + 1] = h[i] >>> 16; r[4 * i + 2] = h[i] >>> 8; r[4 * i + 3] = h[i];
    }
    return r;
  }

  function cat(a, b) { var r = new Uint8Array(a.length + b.length); r.set(a); r.set(b, a.length); return r; }

  function hmac(k, msg) {
    if (k.length > 64) k = sha256(k);
    var ki = new Uint8Array(64), ko = new Uint8Array(64);
    for (var i = 0; i < 64; i++) { var x = i < k.length ? k[i] : 0; ki[i] = x ^ 0x36; ko[i] = x ^ 0x5c; }
    return sha256(cat(ko, sha256(cat(ki, msg))));
  }

  var utf8 = function (s) { return new TextEncoder().encode(s); };

  function b64e(b) {
    var s = '';
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function b64d(s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var t = atob(s), r = new Uint8Array(t.length);
    for (var i = 0; i < t.length; i++) r[i] = t.charCodeAt(i);
    return r;
  }

  function claves(K) {
    return [hmac(K, utf8('espamando/cifrar/1')), hmac(K, utf8('espamando/firmar/1'))];
  }

  function flujo(kc, nonce, n) {
    var out = new Uint8Array(n), p = 0, i = 0;
    while (p < n) {
      var ctr = new Uint8Array([i >>> 24, i >>> 16, i >>> 8, i]);
      var bl = hmac(kc, cat(nonce, ctr));
      for (var j = 0; j < 32 && p < n; j++) out[p++] = bl[j];
      i++;
    }
    return out;
  }

  function firma(kf, d, n, ts, c) { return b64e(hmac(kf, utf8('1.' + d + '.' + n + '.' + ts + '.' + c))); }

  function aleatorio(n) { var r = new Uint8Array(n); crypto.getRandomValues(r); return r; }

  function cifrar(K, datos, d, nonce, ts) {
    d = d || 'm2k';
    var ks = claves(K);
    nonce = nonce || aleatorio(12);
    ts = ts === undefined ? Math.floor(Date.now() / 1000) : ts;
    var t = utf8(JSON.stringify(datos)), f = flujo(ks[0], nonce, t.length);
    for (var i = 0; i < t.length; i++) t[i] ^= f[i];
    var n = b64e(nonce), c = b64e(t);
    return JSON.stringify({ v: 1, n: n, ts: ts, c: c, m: firma(ks[1], d, n, ts, c) });
  }

  function descifrar(K, mensaje, d) {
    d = d || 'm2k';
    var o;
    try { o = JSON.parse(mensaje); } catch (e) { return [null, 'forma']; }
    if (!o || o.v !== 1) return [null, 'version'];
    var ks = claves(K);
    if (firma(ks[1], d, o.n, o.ts, o.c) !== o.m) return [null, 'firma'];
    var cb = b64d(o.c), f = flujo(ks[0], b64d(o.n), cb.length);
    for (var i = 0; i < cb.length; i++) cb[i] ^= f[i];
    return [JSON.parse(new TextDecoder().decode(cb)), null];
  }

  function topicRespuestas(K) {
    return 'm' + b64e(hmac(K, utf8('espamando/respuestas/1'))).slice(0, 22);
  }

  // Identificador del móvil: va dentro del saludo para que la tele cuente cuántos móviles usan el
  // enlace. 16 bytes aleatorios en base64url (22 caracteres); la tele solo acepta los que casan
  // con esta misma expresión.
  var ID_MOVIL = /^[A-Za-z0-9_-]{10,40}$/;
  function idMovil() { return b64e(aleatorio(16)); }
  function idMovilValido(d) { return typeof d === 'string' && ID_MOVIL.test(d); }

  // Tiempo igual que en la página de casa: m:ss, o h:mm:ss si pasa de la hora.
  function hms(s) {
    s = Math.max(0, s | 0);
    var h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60), x = s % 60;
    return (h ? h + ':' + (m < 10 ? '0' : '') : '') + m + ':' + (x < 10 ? '0' : '') + x;
  }

  function segundos(n) { return typeof n === 'number' && isFinite(n) && n > 0 ? n : 0; }

  // Lo que se pinta con la respuesta de «¿qué se está viendo?». Como en la página de casa, hay
  // algo reproduciéndose si llega título o duración; si no, devuelve null. Los datos vienen de
  // Kodi: se comprueba el tipo de cada campo y el texto se pinta siempre con textContent.
  function tarjetaEstado(e) {
    if (!e || typeof e !== 'object') return null;
    var titulo = typeof e.titulo === 'string' ? e.titulo : '';
    var pos = segundos(e.pos), total = segundos(e.total);
    if (!titulo && !total) return null;
    return {
      titulo: (e.pausa ? '⏸ ' : '▶ ') + (titulo || 'Reproduciendo'),
      pos: Math.min(pos, total),
      total: total,
      tiempo: hms(pos) + (total ? ' / ' + hms(total) : '')
    };
  }

  var EM = { sha256: sha256, hmac: hmac, b64e: b64e, b64d: b64d, utf8: utf8,
             cifrar: cifrar, descifrar: descifrar, topicRespuestas: topicRespuestas,
             idMovil: idMovil, idMovilValido: idMovilValido, hms: hms,
             tarjetaEstado: tarjetaEstado };
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = EM;
    return;
  }
  raiz.EM = EM;
  if (typeof document !== 'undefined') iniciar(EM);

  function iniciar(EM) {
    var LS = 'espamando_fuera';
    var CUPO = 'espamando_cupo';
    var MOVIL = 'espamando_movil';
    var MAX_HOY = 250;
    var AGRUPAR = 350;
    var MAX_LOTE = 10;
    var REPETIR_TRAS = 400;
    var REPETIR_CADA = 150;
    var REPETIR_MAX = 10;
    var ESPERA = 15000;
    var BLOQUEO_429 = 10000;
    var MARGEN_HORA = 120;
    var NONCES_TTL = 600;

    var $ = function (id) { return document.getElementById(id); };
    var config = null;
    var K = null;
    var fuente = null;
    var lote = [];
    var temporizadorLote = null;
    var bloqueadoHasta = 0;
    var avisoHola = null;
    var pendientes = {};
    var nonces = {};
    var movil = null;
    var textoEstado = $('btn-estado').textContent;

    function hoy() {
      var d = new Date();
      return d.getFullYear() + '-' + ('0' + (d.getMonth() + 1)).slice(-2) + '-'
             + ('0' + d.getDate()).slice(-2);
    }

    function leerCupo() {
      try {
        var v = JSON.parse(localStorage.getItem(CUPO) || 'null');
        if (v && v.d === hoy() && typeof v.n === 'number') return v.n;
      } catch (e) {}
      return 0;
    }

    function textoCupo(n) {
      return 'Hoy has usado ' + n + ' de las ' + MAX_HOY + ' órdenes que se pueden mandar al día';
    }

    function pintarCupo() {
      $('cupo').textContent = textoCupo(leerCupo());
    }

    function contar() {
      var n = leerCupo() + 1;
      try { localStorage.setItem(CUPO, JSON.stringify({ d: hoy(), n: n })); } catch (e) {}
      $('cupo').textContent = textoCupo(n);
    }

    function aviso(texto, tipo) {
      var el = $('aviso');
      el.textContent = texto;
      el.className = tipo || '';
    }

    function conexion(texto, tipo) {
      var c = $('conexion');
      c.hidden = !texto;
      c.textContent = texto || '';
      c.className = tipo || '';
    }

    function vibrar() { if (navigator.vibrate) { try { navigator.vibrate(15); } catch (e) {} } }

    function leerEnlace() {
      if (!location.hash || location.hash.length < 2) return null;
      var p;
      try { p = new URLSearchParams(location.hash.slice(1)); } catch (e) { return null; }
      var t = p.get('t') || '', k = p.get('k') || '', s = p.get('s');
      if (!/^[A-Za-z0-9_-]{10,64}$/.test(t)) return null;
      var clave;
      try { clave = EM.b64d(k); } catch (e) { return null; }
      if (clave.length !== 32) return null;
      if (s && (s.length < 9 || s.indexOf('https://') !== 0 || s.charAt(s.length - 1) === '/'
                || /\s/.test(s))) return null;
      return { t: t, k: EM.b64e(clave), s: s || 'https://ntfy.sh' };
    }

    function leerGuardado() {
      try {
        var v = JSON.parse(localStorage.getItem(LS) || 'null');
        if (!v || typeof v.t !== 'string' || typeof v.k !== 'string' || typeof v.s !== 'string') {
          return null;
        }
        if (!/^[A-Za-z0-9_-]{10,64}$/.test(v.t)) return null;
        if (EM.b64d(v.k).length !== 32) return null;
        if (v.s.indexOf('https://') !== 0 || v.s.charAt(v.s.length - 1) === '/') return null;
        return v;
      } catch (e) {
        return null;
      }
    }

    function guardar(enlace) {
      try { localStorage.setItem(LS, JSON.stringify(enlace)); } catch (e) {}
    }

    function leerMovil() {
      try {
        var v = localStorage.getItem(MOVIL);
        if (EM.idMovilValido(v)) return v;
      } catch (e) {}
      return null;
    }

    // El identificador se crea la primera vez y se conserva: si llega un enlace nuevo es el mismo
    // móvil. Lo mismo si no había (página anterior a este cambio o localStorage borrado). Si
    // localStorage falla, el de esta sesión sigue valiendo y la página funciona igual.
    function asegurarMovil() {
      if (movil) return movil;
      movil = leerMovil();
      if (!movil) {
        movil = EM.idMovil();
        try { localStorage.setItem(MOVIL, movil); } catch (e) {}
      }
      return movil;
    }

    function bloquear() {
      bloqueadoHasta = Date.now() + BLOQUEO_429;
      document.body.className = 'bloqueado';
      lote = [];
      clearTimeout(temporizadorLote);
      temporizadorLote = null;
      // ntfy contesta 429 por dos motivos: muchas órdenes seguidas (se pasa en unos segundos) o
      // el máximo del día agotado. El contador local distingue los dos casos
      if (leerCupo() >= MAX_HOY) {
        aviso('Ya has mandado las ' + MAX_HOY + ' órdenes de hoy. Vuelve a probar más tarde.', 'mal');
      }
      function cuenta() {
        var quedan = Math.ceil((bloqueadoHasta - Date.now()) / 1000);
        if (quedan <= 0) {
          bloqueadoHasta = 0;
          document.body.className = '';
          if (leerCupo() < MAX_HOY) aviso('Ya puedes seguir.', 'ok');
          return;
        }
        if (leerCupo() < MAX_HOY) {
          aviso('Has mandado muchas órdenes seguidas y el servicio que las lleva pide una pausa. '
                + 'Espera ' + quedan + ' s.', 'mal');
        }
        setTimeout(cuenta, 1000);
      }
      cuenta();
    }

    function enviar(datos) {
      if (Date.now() < bloqueadoHasta) return Promise.resolve(0);
      return fetch(config.s + '/' + config.t, {
        method: 'POST',
        body: EM.cifrar(K, datos, 'm2k'),
        referrerPolicy: 'no-referrer',
        cache: 'no-store'
      }).then(function (r) {
        if (r.ok) {
          contar();
          return r.status;
        }
        // Si contesta, la red funciona: el fallo es del servicio (caído, en mantenimiento...)
        if (r.status === 429) bloquear();
        else aviso('El servicio que lleva las órdenes no responde. Prueba en un rato.', 'mal');
        return r.status;
      }, function () {
        aviso('Sin conexión a internet', 'mal');
        return 0;
      });
    }

    function mandarHola() {
      clearTimeout(avisoHola);
      avisoHola = setTimeout(function () {
        conexion('La tele no contesta. ¿Está encendida con Kodi abierto?', 'off');
      }, ESPERA);
      enviar({ hola: 1, d: asegurarMovil() });
    }

    function recibir(bruto) {
      var evento, mensaje;
      try { evento = JSON.parse(bruto); } catch (e) { return; }
      mensaje = evento && evento.message;
      if (typeof mensaje !== 'string') return;
      var descifrado;
      try { descifrado = EM.descifrar(K, mensaje, 'k2m'); } catch (e) { return; }
      if (descifrado[1]) return;
      var firmado;
      try { firmado = JSON.parse(mensaje); } catch (e) { return; }
      var ahora = Date.now() / 1000;
      if (Math.abs(ahora - firmado.ts) > MARGEN_HORA) return;
      for (var n in nonces) {
        if (ahora - nonces[n] > NONCES_TTL) delete nonces[n];
      }
      if (nonces[firmado.n]) return;
      nonces[firmado.n] = ahora;

      var datos = descifrado[0];
      if (datos && datos.hola) {
        clearTimeout(avisoHola);
        avisoHola = null;
        conexion('Conectado con la tele', 'on');
        return;
      }
      var i = datos && datos.i;
      if (i && Object.prototype.hasOwnProperty.call(pendientes, i)) {
        var pendiente = pendientes[i];
        // Las dos respuestas van por el mismo topic: la de «qué se está viendo» trae la clave e
        // y la de un texto trae r. Cada una solo vale para una petición de su tipo.
        var esEstado = Object.prototype.hasOwnProperty.call(datos, 'e');
        if (esEstado !== (pendiente.tipo === 'estado')) return;
        delete pendientes[i];
        clearTimeout(pendiente.temporizador);
        pendiente.listener(esEstado ? datos.e : datos.r);
      }
    }

    function abrirFuente() {
      if (fuente || document.hidden) return;
      fuente = new EventSource(config.s + '/' + EM.topicRespuestas(K) + '/sse');
      fuente.onmessage = function (ev) { recibir(ev.data); };
    }

    function cerrarFuente() {
      if (fuente) {
        fuente.close();
        fuente = null;
      }
    }

    function pulsar(a) {
      if (Date.now() < bloqueadoHasta) return;
      lote.push(a);
      if (lote.length >= MAX_LOTE) {
        enviarLote();
        return;
      }
      clearTimeout(temporizadorLote);
      temporizadorLote = setTimeout(enviarLote, AGRUPAR);
    }

    function enviarLote() {
      clearTimeout(temporizadorLote);
      temporizadorLote = null;
      if (!lote.length) return;
      var acciones = lote;
      lote = [];
      enviar({ a: acciones });
    }

    function limpiarCaja(t) {
      if ($('texto').value.trim() === t) $('texto').value = '';
    }

    function idAleatorio() {
      return EM.b64e(aleatorio(9));
    }

    function avisoEstado(texto, tipo) {
      var el = $('estado-aviso');
      el.textContent = texto;
      el.className = tipo || '';
    }

    function botonEstado(ocupado) {
      var b = $('btn-estado');
      b.disabled = ocupado;
      b.textContent = ocupado ? 'Preguntando…' : textoEstado;
    }

    function limpiarEstado() {
      $('reproduce').hidden = true;
      avisoEstado('', '');
    }

    // La barra es un <progress>: su valor se pone con propiedades del elemento, sin tocar el
    // atributo style, que la política de contenido de la página no admite.
    function pintarEstado(t) {
      $('titulo').textContent = t.titulo;
      $('progreso').max = t.total || 1;
      $('progreso').value = t.pos;
      $('tiempo').textContent = t.tiempo;
      avisoEstado('', '');
      $('reproduce').hidden = false;
    }

    // Pregunta una sola vez; no se actualiza sola para no gastar el cupo de órdenes.
    function preguntarEstado() {
      if (!config || $('btn-estado').disabled || Date.now() < bloqueadoHasta) return;
      var id = idAleatorio();
      var pendiente = { tipo: 'estado', temporizador: null, listener: null };
      pendientes[id] = pendiente;
      limpiarEstado();
      botonEstado(true);
      pendiente.temporizador = setTimeout(function () {
        if (pendientes[id] !== pendiente) return;
        delete pendientes[id];
        botonEstado(false);
        avisoEstado('La tele no ha contestado.', 'mal');
      }, ESPERA);
      pendiente.listener = function (e) {
        botonEstado(false);
        var t = EM.tarjetaEstado(e);
        if (t) pintarEstado(t);
        else avisoEstado('No se está reproduciendo nada.');
      };
      enviar({ e: 1, i: id }).then(function (estado) {
        if (estado >= 200 && estado < 300) return;
        // enviar ya ha dicho arriba por qué (sin red, servicio caído, pausa del 429)
        if (pendientes[id] === pendiente) {
          clearTimeout(pendiente.temporizador);
          delete pendientes[id];
          botonEstado(false);
          avisoEstado('No se ha podido preguntar a la tele.', 'mal');
        }
      });
    }

    function arrancar(enlace) {
      config = enlace;
      K = EM.b64d(enlace.k);
      pintarCupo();
      $('inicio').hidden = true;
      $('mando').hidden = false;
      conexion('Conectando…', '');
      abrirFuente();
      mandarHola();
    }

    $('form-texto').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var t = $('texto').value.trim();
      if (!t || Date.now() < bloqueadoHasta) return;
      var id = idAleatorio();
      var pendiente = { tipo: 'texto', temporizador: null, listener: null };
      pendientes[id] = pendiente;
      pendiente.temporizador = setTimeout(function () {
        if (pendientes[id] !== pendiente) return;
        delete pendientes[id];
        aviso('Enviado, pero la tele no ha contestado.', 'mal');
      }, ESPERA);
      pendiente.listener = function (r) {
        if (r === 'ok') {
          aviso('Escrito en la tele.', 'ok');
          limpiarCaja(t);
          vibrar();
        } else if (r === 'buscando') {
          aviso('Buscando en la tele.', 'ok');
          limpiarCaja(t);
          vibrar();
        } else if (r === 'sin_teclado') {
          aviso('No hay ningún teclado abierto en la tele. Abre un buscador y vuelve a enviar.', 'mal');
        } else if (r === 'ocupado') {
          aviso('La tele está recibiendo otro texto. Prueba otra vez.', 'mal');
        }
      };
      aviso('Enviando…');
      enviar({ t: t, i: id }).then(function (estado) {
        if (estado >= 200 && estado < 300) return;
        if (pendientes[id] === pendiente) {
          clearTimeout(pendiente.temporizador);
          delete pendientes[id];
        }
      });
    });

    $('btn-estado').addEventListener('click', preguntarEstado);

    Array.prototype.forEach.call(document.querySelectorAll('button[data-a]'), function (b) {
      var retardo = null, repite = null;
      function parar() {
        clearTimeout(retardo); clearInterval(repite);
        retardo = repite = null;
        b.classList.remove('pulsado');
      }
      b.addEventListener('pointerdown', function (ev) {
        ev.preventDefault();
        parar();
        b.classList.add('pulsado');
        vibrar();
        pulsar(b.dataset.a);
        if (b.hasAttribute('data-repetir')) {
          var veces = 0;
          retardo = setTimeout(function () {
            repite = setInterval(function () {
              veces += 1;
              if (veces > REPETIR_MAX) {
                parar();
                return;
              }
              pulsar(b.dataset.a);
            }, REPETIR_CADA);
          }, REPETIR_TRAS);
        }
      });
      ['pointerup', 'pointercancel', 'pointerleave'].forEach(function (t) {
        b.addEventListener(t, parar);
      });
      document.addEventListener('visibilitychange', parar);
      b.addEventListener('contextmenu', function (ev) { ev.preventDefault(); });
    });

    document.addEventListener('visibilitychange', function () {
      if (document.hidden) {
        cerrarFuente();
        return;
      }
      if (config) abrirFuente();
    });

    $('btn-desvincular').addEventListener('click', function () {
      $('confirmar').hidden = false;
      // La confirmación queda al final de la página: se baja hasta ella para que se vean los dos botones
      try { $('confirmar').scrollIntoView({ behavior: 'smooth', block: 'center' }); } catch (e) {}
    });
    $('btn-cancelar').addEventListener('click', function () {
      $('confirmar').hidden = true;
    });
    $('btn-si').addEventListener('click', function () {
      cerrarFuente();
      try { localStorage.removeItem(LS); } catch (e) {}
      // Al desvincular se olvida también el identificador: el móvil vuelve a empezar de cero
      try { localStorage.removeItem(MOVIL); } catch (e) {}
      movil = null;
      config = null;
      K = null;
      lote = [];
      clearTimeout(temporizadorLote);
      temporizadorLote = null;
      clearTimeout(avisoHola);
      avisoHola = null;
      pendientes = {};
      nonces = {};
      botonEstado(false);
      limpiarEstado();
      $('mando').hidden = true;
      $('inicio').hidden = false;
      $('enlace-mal').hidden = true;
      $('confirmar').hidden = true;
      conexion('', '');
      aviso('', '');
    });

    // El fragmento (válido o no) se quita siempre de la barra de direcciones: puede llevar la clave
    var traiaEnlace = location.hash.length > 1;
    var enlace = leerEnlace();
    if (location.hash) history.replaceState(null, '', location.pathname);
    if (enlace) guardar(enlace);
    enlace = enlace || leerGuardado();
    if (enlace) arrancar(enlace);
    // Un QR mal leído o un enlace cortado: se dice, en vez de quedarse en la pantalla de inicio sin más
    else if (traiaEnlace) $('enlace-mal').hidden = false;
  }
})(this);
