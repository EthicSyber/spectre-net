// The pictures on the games page: a small scene for each game, drawn with the same ghosts and devices as the games.
(function () {
  "use strict";
  var CYAN = "#22e6ff", RED = "#ff3d4f", GOLD = "#ffd76b", scenes = {
    shift: function (c, w, h, t) {
      var y = h * 0.62, run = (t / 2600) % 1, x = w * (0.12 + 0.76 * run);
      line(c, 0, y, w, y); line(c, w * 0.5, y, w * 0.5, h);
      patch(c, w * 0.5, y, 30); Wires.icon(c, "switch", w * 0.5, y, 52, "#6fe6fb", 1);
      Wires.spectre(c, x, y - 34, 19, RED, t, 1, Math.min(1, run * 8, (1 - run) * 8), false);
      Wires.spectre(c, x - w * 0.24, y - 36, 23, CYAN, t, 1, Math.min(1, run * 8, (1 - run) * 8), false);
    },
    cold: function (c, w, h, t) {
      var x = w * (0.5 + 0.27 * Math.sin(t / 1900)), y = h * 0.5, g = c.createRadialGradient(x, y, 0, x, y, h * 0.62);
      [["pc", 0.16], ["switch", 0.39], ["router", 0.62], ["server", 0.86]].forEach(function (d, i) {
        if (i) line(c, w * [0.16, 0.39, 0.62][i - 1] + 25, y, w * d[1] - 25, y);
        Wires.icon(c, d[0], w * d[1], y, 46, "#6fe6fb", 1);
      });
      Wires.spectre(c, w * 0.74, y - 26, 15, RED, t, -1, 1, false);
      g.addColorStop(0, "rgba(4,5,13,0)"); g.addColorStop(0.55, "rgba(4,5,13,.35)"); g.addColorStop(1, "rgba(4,5,13,.95)"); c.fillStyle = g; c.fillRect(0, 0, w, h);
      candle(c, x, y + 36, t);
    },
    storm: function (c, w, h, t) {
      var k = t % 3400, flash = k < 160 || k > 260 && k < 330, a = [w * 0.2, h * 0.68], b = [w * 0.52, h * 0.44], d = [w * 0.82, h * 0.72];
      if (flash) { c.fillStyle = "rgba(190,205,255,.16)"; c.fillRect(0, 0, w, h); }
      c.strokeStyle = "rgba(125,150,210,.35)"; c.lineWidth = 1; c.beginPath();
      for (var i = 0; i < 26; i++) { var x = (i * 71 + t * 0.05) % (w + 30), y = (i * 47 + t * 0.32) % h; c.moveTo(x, y); c.lineTo(x - 4, y + 12); } c.stroke();
      line(c, a[0], a[1], b[0], b[1], k < 1700); line(c, b[0], b[1], d[0], d[1]); line(c, a[0], a[1], d[0], d[1]);
      if (flash) bolt(c, (a[0] + b[0]) / 2, (a[1] + b[1]) / 2, 5);
      [[b, "tower", GOLD], [a, "home", "#b9a5ff"], [d, "home", "#b9a5ff"]].forEach(function (n) { patch(c, n[0][0], n[0][1], 28); Wires.icon(c, n[1], n[0][0], n[0][1], 48, n[2], 1); });
    }
  };
  function line(c, x1, y1, x2, y2, cut) { c.setLineDash(cut ? [2, 9] : []); c.strokeStyle = cut ? "rgba(255,110,150,.8)" : "rgba(60,205,235,.75)"; c.lineWidth = 2; c.beginPath(); c.moveTo(x1, y1); c.lineTo(x2, y2); c.stroke(); c.setLineDash([]); }
  function patch(c, x, y, r) { c.fillStyle = "#04050d"; c.beginPath(); c.arc(x, y, r, 0, 7); c.fill(); }
  function candle(c, x, y, t) {
    c.fillStyle = "#e9dcc0"; c.fillRect(x - 5, y, 10, 24); c.fillStyle = GOLD; c.beginPath(); c.ellipse(x, y - 9 + Math.sin(t / 90) * 0.8, 4, 8 + Math.sin(t / 70), 0, 0, 7); c.fill();
  }
  function bolt(c, x, y, seed) {
    c.strokeStyle = "#fff"; c.lineWidth = 2.5; c.shadowColor = "#9db4ff"; c.shadowBlur = 14; c.beginPath(); c.moveTo(x, y);
    for (var i = 1; i < 8; i++) c.lineTo(x + Math.sin(seed * i * 7.3) * 13, y - i * y / 7); c.stroke(); c.shadowBlur = 0;
  }
  window.Scenes = { candle: candle, bolt: bolt };
  var all = [].slice.call(document.querySelectorAll("canvas[data-scene]"));
  if (!all.length) return;
  function paint(t) {
    all.forEach(function (cv) {
      var d = Math.min(window.devicePixelRatio || 1, 2), w = cv.clientWidth, h = cv.clientHeight, c = cv.getContext("2d");
      if (cv.width !== Math.round(w * d)) { cv.width = Math.round(w * d); cv.height = Math.round(h * d); }
      c.setTransform(d, 0, 0, d, 0, 0); c.clearRect(0, 0, w, h); scenes[cv.getAttribute("data-scene")](c, w, h, t);
    });
    if (!Wires.still) requestAnimationFrame(paint);
  }
  requestAnimationFrame(Wires.still ? function () { paint(1000); } : paint);
})();
