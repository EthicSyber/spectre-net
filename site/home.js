// The landing page: the banner's two networks come alive, and recorded traffic from the sample office replays.
(function () {
  "use strict";
  // ---- the hero, laid out like the banner: one network each side, wires reaching for the middle ----
  var SIDE = [["r1", "router", 128, 92], ["r2", "router", 279, 107], ["r3", "router", 128, 281], ["r4", "router", 279, 267],
    ["s1", "switch3", 128, 184], ["s2", "switch", 218, 184], ["s3", "hub", 70, 133], ["srv", "server", 36, 184],
    ["d1", "server", 212, 48], ["d2", "server", 212, 326], ["p1", "pc", 62, 52], ["p2", "laptop", 136, 30], ["p3", "pc", 318, 52],
    ["p4", "pc", 62, 324], ["p5", "laptop", 136, 344], ["p6", "laptop", 318, 322],
    ["e1", "", 390, 145], ["e2", "", 390, 230], ["e3", "", 300, 187]];
  var WIRES = [["p1", "r1"], ["p2", "r1"], ["r1", "d1"], ["d1", "r2"], ["p3", "r2", "v"], ["r1", "s1", "v"], ["r1", "s3"], ["srv", "s1"],
    ["s1", "s2"], ["r1", "s2", "v"], ["s2", "r2"], ["s1", "r3", "v"], ["s2", "r3"], ["s2", "r4", "v"], ["r3", "r4"], ["r3", "d2"], ["d2", "r4", "v"],
    ["p4", "r3"], ["p5", "r3"], ["p6", "r4"], ["r2", "e1"], ["r4", "e2", "v"], ["s2", "e3", "v"]];
  var hero = document.querySelector(".hero-wires canvas");
  if (hero) {
    var nodes = [], links = [];
    ["l", "r"].forEach(function (s) {
      SIDE.forEach(function (n) { nodes.push({ id: s + n[0], kind: n[1], bx: n[2], by: n[3], right: s === "r", on: true, dot: !n[1], tone: /^(p|srv|d2|e2|e3)/.test(n[0]) ? "violet" : "cyan" }); });
      WIRES.forEach(function (w) { links.push({ a: s + w[0], b: s + w[1], state: "", tone: w[2] ? "violet" : "cyan" }); });
    });
    var view = new Wires(hero, { icon: 40, layout: function (v) {
      var narrow = window.innerWidth <= 1000;
      var side = narrow ? v.W / 2 - 4 : Math.min(620, v.W / 2 - 235), top = narrow ? 18 : Math.max(30, v.H / 2 - 290), tall = narrow ? v.H - 44 : Math.min(560, v.H - 90);
      v.icon = narrow ? Math.max(20, Math.min(34, v.W / 22)) : 42;
      nodes.forEach(function (n) {
        var x = 10 + (n.bx - 20) / 370 * (side - 10);
        n.px = n.right ? v.W - x : x; n.py = top + (n.by - 30) / 314 * tall;
      });
    } });
    view.place = function () {};
    view.show({ nodes: nodes, links: links, lab: "hero" });
    view.roam(window.innerWidth < 700 ? 8 : 16);
  }

  // ---- the device rack ----
  var d = Math.min(window.devicePixelRatio || 1, 2);
  document.querySelectorAll(".rack canvas").forEach(function (cv) {
    cv.width = cv.height = 72 * d;
    var c = cv.getContext("2d"); c.scale(d, d);
    Wires.icon(c, cv.getAttribute("data-kind"), 36, 36, 58, cv.getAttribute("data-tone") === "v" ? "#b9a5ff" : "#6fe6fb", 1);
  });
  var lost = document.querySelector(".lost canvas");
  if (lost) { lost.width = lost.height = 180 * d; var lc = lost.getContext("2d"); lc.scale(d, d); Wires.spectre(lc, 90, 80, 42, "#22e6ff", 0, 0, 1, true); }

  // ---- recorded traffic ----
  var scenes = window.SPECTRE_SCENES || [], canvas = document.getElementById("scene");
  if (!canvas || !scenes.length) return;
  var log = document.getElementById("scene-log"), line = document.getElementById("scene-line"), picks = document.getElementById("scenes"), timer = 0;
  var map = new Wires(canvas, { labels: true, longest: 24000, onframe: function (f) { entry(log, f); } });
  function start(i) {
    clearTimeout(timer);
    var s = scenes[i];
    [].forEach.call(picks.children, function (b, k) { b.setAttribute("aria-pressed", k === i); });
    log.textContent = ""; line.textContent = s.line;
    map.show(s.net);
    map.play(s.frames, function () { timer = setTimeout(function () { start(i); }, 3500); });
  }
  scenes.forEach(function (s, i) {
    var b = document.createElement("button");
    b.type = "button"; b.className = "pick"; b.textContent = s.name;
    b.addEventListener("click", function () { start(i); });
    picks.appendChild(b);
  });
  start(0);
  function entry(list, f) {
    var li = document.createElement("li"), b = document.createElement("b"), s = document.createElement("span"), i = document.createElement("i");
    b.textContent = f.kind; b.style.color = Wires.colour(f.kind, f.foe); if (f.foe) li.className = "foe";
    i.textContent = f.from + " \u2192 " + f.to + " ";
    s.appendChild(i); s.appendChild(document.createTextNode(f.text));
    li.appendChild(b); li.appendChild(s);
    var end = list.scrollHeight - list.scrollTop - list.clientHeight < 60;
    list.appendChild(li);
    if (Wires.still || end) list.scrollTop = Wires.still ? 0 : list.scrollHeight;
  }
})();
