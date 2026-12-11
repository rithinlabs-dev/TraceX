"""Ambient effects for TraceX SOC: a particle field behind the app, a cursor spotlight on surfaces and the
scroll variable that drives background parallax.

Streamlit cannot run scripts from st.markdown, so a zero-height component injects one <canvas> into the parent
page. It is a singleton (re-running tears the previous instance down), pauses while the tab is hidden, adapts
its particle count to the frame rate, draws a single static frame under prefers-reduced-motion and removes
every listener it added when it is destroyed.
"""
import streamlit as st
import streamlit.components.v1 as components

FX_HTML = r"""<!doctype html><html><body><script>
(function () {
  var P, D;
  try { P = window.parent; D = P.document; } catch (e) { return; }
  if (P.__txFx) { try { P.__txFx.destroy(); } catch (e) {} }

  var root = D.querySelector('.stApp') || D.body;
  var cv = D.createElement('canvas');
  cv.id = 'tx-fx'; cv.setAttribute('aria-hidden', 'true');
  cv.style.cssText = 'position:fixed;inset:0;width:100vw;height:100vh;pointer-events:none;z-index:-1;opacity:0;transition:opacity 1.4s ease';
  root.insertBefore(cv, root.firstChild);
  var ctx = cv.getContext('2d');

  var RM = P.matchMedia && P.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var COARSE = P.matchMedia && P.matchMedia('(pointer: coarse)').matches;
  var W = 0, H = 0, DPR = 1, parts = [], pulses = [], raf = 0, last = 0, alive = true;
  var mouse = { x: -9999, y: -9999 }, slow = 0, scale = 1, sy = 0, syPending = false;
  var LINK = 128, LINK2 = LINK * LINK;

  function rnd(a, b) { return a + Math.random() * (b - a); }
  function make(spawnAnywhere) {
    var z = Math.random();                       // depth: far (0) .. near (1)
    return {
      x: rnd(0, W), y: spawnAnywhere ? rnd(0, H) : H + 10, z: z,
      r: 0.5 + z * 1.5, vx: rnd(-.05, .05) * (0.4 + z), vy: -rnd(.04, .16) * (0.4 + z),
      life: spawnAnywhere ? Math.random() : 0, span: rnd(18, 42), v: Math.random() < .22, a: 0
    };
  }
  function target() {
    var n = Math.round(W * H / 24000);
    if (COARSE) n *= .55;
    return Math.max(22, Math.min(88, Math.round(n * scale)));
  }
  function fit() {
    DPR = Math.min(P.devicePixelRatio || 1, 1.5);
    W = P.innerWidth; H = P.innerHeight;
    cv.width = Math.round(W * DPR); cv.height = Math.round(H * DPR);
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    var n = target();
    while (parts.length < n) parts.push(make(true));
    if (parts.length > n) parts.length = n;
  }

  function frame(t) {
    if (!alive) return;
    raf = 0;
    if (D.hidden) return;                        // paused; visibilitychange restarts the loop
    var dt = last ? Math.min(64, t - last) : 16; last = t;
    // adaptive quality: if frames are slow for ~1s, thin the field once
    if (dt > 30) { slow++; if (slow > 60 && scale > .5) { scale = .6; slow = 0; fit(); } } else if (slow > 0) slow--;
    var k = dt / 16.7;
    ctx.clearRect(0, 0, W, H);

    for (var i = 0; i < parts.length; i++) {
      var p = parts[i];
      p.life += dt / 1000 / p.span;
      p.x += p.vx * k * 16; p.y += p.vy * k * 16;
      var dx = p.x - mouse.x, dy = p.y - mouse.y, d2 = dx * dx + dy * dy;
      if (d2 < 19600) { var f = (1 - d2 / 19600) * .35 * (0.3 + p.z); p.x += dx / (Math.sqrt(d2) + 1) * f * k; p.y += dy / (Math.sqrt(d2) + 1) * f * k; }
      if (p.life >= 1 || p.y < -12 || p.x < -12 || p.x > W + 12) { parts[i] = make(false); parts[i].x = rnd(0, W); continue; }
      p.a = Math.sin(Math.PI * p.life) * (0.16 + p.z * 0.5);
    }
    // links (n is small, so a plain O(n^2) pass is cheap) + occasional signal pulses
    ctx.lineWidth = 1;
    for (var a = 0; a < parts.length; a++) {
      var A = parts[a];
      for (var b = a + 1; b < parts.length; b++) {
        var B = parts[b], lx = A.x - B.x, ly = A.y - B.y, l2 = lx * lx + ly * ly;
        if (l2 < LINK2) {
          var al = (1 - l2 / LINK2) * Math.min(A.a, B.a) * .55;
          if (al > .01) {
            ctx.strokeStyle = 'rgba(99,230,242,' + al.toFixed(3) + ')';
            ctx.beginPath(); ctx.moveTo(A.x, A.y); ctx.lineTo(B.x, B.y); ctx.stroke();
            if (pulses.length < 6 && Math.random() < .00035) pulses.push({ a: A, b: B, t: 0 });
          }
        }
      }
    }
    for (var j = parts.length - 1; j >= 0; j--) {
      var q = parts[j];
      ctx.fillStyle = q.v ? 'rgba(139,123,255,' + q.a.toFixed(3) + ')' : 'rgba(150,236,246,' + q.a.toFixed(3) + ')';
      ctx.beginPath(); ctx.arc(q.x, q.y, q.r, 0, 6.2832); ctx.fill();
    }
    for (var m = pulses.length - 1; m >= 0; m--) {
      var u = pulses[m]; u.t += dt / 900;
      if (u.t >= 1) { pulses.splice(m, 1); continue; }
      var px = u.a.x + (u.b.x - u.a.x) * u.t, py = u.a.y + (u.b.y - u.a.y) * u.t, g = Math.sin(Math.PI * u.t);
      ctx.fillStyle = 'rgba(210,252,255,' + (g * .85).toFixed(3) + ')';
      ctx.beginPath(); ctx.arc(px, py, 1.9, 0, 6.2832); ctx.fill();
    }
    raf = P.requestAnimationFrame(frame);
  }
  function start() { if (alive && !RM && !raf && !D.hidden) { last = 0; raf = P.requestAnimationFrame(frame); } }
  function staticFrame() {                        // reduced motion: one still frame, no loop
    fit(); ctx.clearRect(0, 0, W, H);
    for (var i = 0; i < parts.length; i++) { var p = parts[i]; ctx.fillStyle = 'rgba(150,236,246,' + (0.1 + p.z * .3).toFixed(3) + ')'; ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, 6.2832); ctx.fill(); }
  }

  // ---- listeners (all removed in destroy)
  var rzT = 0;
  function onResize() { P.clearTimeout(rzT); rzT = P.setTimeout(function () { RM ? staticFrame() : fit(); }, 150); }
  function onMove(e) {
    mouse.x = e.clientX; mouse.y = e.clientY;
    var el = e.target && e.target.closest ? e.target.closest('.card,.stButton>button,.stDownloadButton>button') : null;
    if (el && !el.__txRaf) {                      // cursor spotlight on cards and buttons
      el.__txRaf = P.requestAnimationFrame(function () {
        var r = el.getBoundingClientRect();
        el.style.setProperty('--mx', (e.clientX - r.left) + 'px'); el.style.setProperty('--my', (e.clientY - r.top) + 'px');
        el.__txRaf = 0;
      });
    }
  }
  function onLeave() { mouse.x = mouse.y = -9999; }
  function onVis() { if (D.hidden) { if (raf) { P.cancelAnimationFrame(raf); raf = 0; } } else start(); }
  var scroller = D.querySelector('[data-testid="stMain"]') || D.querySelector('section.main');
  function onScroll() {
    if (syPending) return; syPending = true;
    P.requestAnimationFrame(function () { syPending = false; sy = scroller ? scroller.scrollTop : 0; D.documentElement.style.setProperty('--sy', sy); });
  }
  P.addEventListener('resize', onResize);
  D.addEventListener('pointermove', onMove, { passive: true });
  D.addEventListener('pointerleave', onLeave);
  D.addEventListener('visibilitychange', onVis);
  if (scroller) scroller.addEventListener('scroll', onScroll, { passive: true });

  function destroy() {
    alive = false;
    if (raf) P.cancelAnimationFrame(raf);
    P.clearTimeout(rzT);
    P.removeEventListener('resize', onResize);
    D.removeEventListener('pointermove', onMove);
    D.removeEventListener('pointerleave', onLeave);
    D.removeEventListener('visibilitychange', onVis);
    if (scroller) scroller.removeEventListener('scroll', onScroll);
    if (cv.parentNode) cv.parentNode.removeChild(cv);
    if (P.__txFx && P.__txFx.destroy === destroy) P.__txFx = null;
  }
  P.__txFx = { destroy: destroy };
  window.addEventListener('pagehide', destroy);

  fit();
  RM ? staticFrame() : start();
  P.requestAnimationFrame(function () { cv.style.opacity = RM ? '.5' : '1'; });
})();
</script></body></html>"""


def render_fx() -> None:
    """Mount the ambient-effects layer (zero height; the canvas lives in the parent page)."""
    components.html(FX_HTML, height=0)
