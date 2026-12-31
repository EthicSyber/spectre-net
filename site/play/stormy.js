// Storm season: a building game on top of spectre-net. This file has the coins, the weather and the drawing.
// The villages run in ./worker.js. stormy.py says there which cable is hit and which houses still have light.
(function () {
  "use strict";
  var START = 20, HEARTS = 7, GOLD = "#ffd76b", RED = "#ff5b7f";
  var info = null, G = null, from = null, sel = "", busy = false, mouse = null, flash = null, rain = 0, risk = { strikes: 1, risk: [], width: 9 };
  var kit = Kit("stormy", { saved: { best: 0, far: 0 }, ready: function (i) { info = i; kit.call("open_sea", 1).then(function (a) { take(a); title(); }); } });
  var $ = kit.$, el = kit.el, saved = kit.saved, canvas = $("office"), sea = $("sea"), map = new Wires(canvas, { labels: true });
  map.running = true;

  function title() {
    kit.set("title"); $("leave").disabled = true; acts();
    var c = kit.card("Keep the lights on", ["Every village needs a way to the lighthouse, and every storm cuts cables. Click one village and then another to lay a cable between them.",
      "You see beforehand which way a storm will come. It only cuts what it passes over. A house that is dark afterwards costs you patience, and every house with light pays you.",
      saved.best ? "Your best score is " + saved.best + "." : "There are " + info.storms + " storms in a season."]);
    kit.buttons(c, [{ text: "Start the season", main: true, go: begin }]);
  }
  function begin() {
    kit.set("wait");
    kit.call("open_sea", Math.random() * 1e9 | 0).then(function (a) {
      G = { coins: START, hearts: HEARTS, score: 0, storm: 1, lit: [], dark: [], known: false };
      $("notes").textContent = ""; from = null; sel = ""; map.flights = []; take(a); kit.open(); kit.set("build"); $("leave").disabled = false;
      kit.tone([330, 392, 494]); weather(); kit.shout("Click the lighthouse, then a village.");
    });
  }
  function take(a) {  // the network as it is now
    a.net.nodes.forEach(function (n) { n.on = true; n.tone = n.house ? "violet" : ""; });
    a.net.links.forEach(function (l) { if (/^house-|^lamp$/.test(l.a) || /^house-|^lamp$/.test(l.b)) l.state = ""; });
    a.net.nodes = a.net.nodes.filter(function (n) { return n.id !== "lamp"; });
    map.show(a.net); kit.cables = a.cables; kit.path = a.path;
  }
  function weather() { return kit.call("season").then(function (r) { risk = r; hud(); acts(); }); }
  function hud() {
    if (!G) return;
    $("coins").textContent = G.coins; $("score").textContent = G.score; $("storm").textContent = G.storm + (G.storm <= info.storms ? " of " + info.storms : "");
    var box = $("hearts"); box.textContent = ""; for (var i = 0; i < HEARTS; i++) box.appendChild(el("i", i < G.hearts ? "lit" : "")); box.setAttribute("aria-label", G.hearts + " of " + HEARTS + " left");
    var n = risk.risk.length; $("forecast").textContent = "Lightning will strike " + (risk.strikes === 1 ? "once" : risk.strikes + " times") + ", somewhere on its way. " + (n ? n + (n === 1 ? " of your cables is" : " of your cables are") + " in reach." : "None of your cables is in reach.");
    var ul = $("cables"); ul.textContent = "";
    kit.cables.forEach(function (c) {
      var li = el("li"), b = el("button", c.key === sel ? "on" : "", c.a + " to " + c.b), s = el("small", c.cut ? "cut" : risk.risk.indexOf(c.key) >= 0 ? "risk" : "", c.cut ? "cut" : (c.resting ? "resting" : "in use") + (risk.risk.indexOf(c.key) >= 0 ? ", in reach" : ""));
      b.type = "button"; b.appendChild(s); b.addEventListener("click", function () { choose(c.key); }); li.appendChild(b); ul.appendChild(li);
    });
    if (!kit.cables.length) ul.appendChild(el("li", "none", "None yet."));
  }
  function note(text, kind) { var li = el("li", kind || "", text); $("notes").insertBefore(li, $("notes").firstChild); }
  function key(a, b) { return [a, b].sort().join("|"); }
  function cable(k) { return kit.cables.filter(function (c) { return c.key === k; })[0]; }
  function mend(c) { return Math.ceil(c.cost / 2); }
  function ready() { return G && !busy && kit.state === "build"; }

  // ---- building ----
  function choose(k) { if (!ready()) return; sel = sel === k ? "" : k; from = null; hud(); acts(); }
  function village(id) {
    if (!ready()) return;
    sel = "";
    if (!from) { from = id; acts(); hud(); return; }
    if (from === id) { from = null; acts(); return; }
    var a = from, k = key(a, id), old = cable(k); from = null;
    if (old && !old.cut) { choose(k); return; }
    lay(a, id, old ? mend(old) : info.prices[k]);
  }
  function lay(a, b, cost) {
    if (cost > G.coins) { kit.shout("That cable costs " + cost + ", and you have " + G.coins + ".", "bad"); kit.tone([165, 156]); acts(); return; }
    busy = true; acts();
    kit.call("lay", a, b).then(function (r) {
      busy = false; take(r);
      if (r.refused) { kit.shout(r.refused, "bad"); kit.tone([165, 156]); }
      else { G.coins -= cost; kit.float(b, "-" + cost, GOLD); kit.tone([392, 523]); sel = ""; }
      G.known = false; weather();
    });
  }
  function drop(c) {
    var back = c.cut ? 0 : c.new ? c.cost : Math.floor(c.cost / 2); busy = true; acts();
    kit.call("take", c.a, c.b).then(function (r) { busy = false; take(r); G.coins += back; G.known = false; sel = ""; kit.tone([330, 262]); weather(); });
  }
  function test() {
    busy = true; acts();
    kit.call("lights").then(function (r) { show(r); setTimeout(function () { busy = false; acts(); }, kit.fly(map, r.frames, 2600)); });
  }
  function show(r) {
    G.lit = r.lit; G.dark = r.dark; G.known = true; take(r);
    kit.shout(r.dark.length ? "Dark: " + r.dark.join(", ") + "." : "Light in every house.", r.dark.length ? "bad" : "");
  }

  // ---- the storm ----
  function storm() {
    from = null; sel = ""; busy = true; kit.set("storm"); acts(); rain = 1; kit.thunder();
    var left = risk.strikes, hits = [];
    function next() {
      if (!left--) { setTimeout(after, 500); return; }
      kit.call("strike").then(function (r) {
        var ends = r.hit ? r.hit.split("|") : null; hits.push(r.hit);
        flash = { t: performance.now(), a: ends && ends[0], b: ends && ends[1], seed: Math.random() * 9, x: Math.random() };
        kit.thunder(); if (ends) { kit.shout("Lightning cut the cable from " + ends[0] + " to " + ends[1] + ".", "bad"); note("Storm " + G.storm + " cut " + ends[0] + " to " + ends[1] + ".", "bad"); }
        else { kit.shout("Lightning struck the sea."); note("Storm " + G.storm + " struck the sea."); }
        take(r); hud(); setTimeout(next, 1700);
      });
    }
    setTimeout(next, 1300);
    function after() {
      kit.call("lights").then(function (r) {
        show(r); var wait = kit.fly(map, r.frames, 3000);
        setTimeout(function () {
          rain = 0; var pay = G.storm <= 3 ? 3 : 2;
          r.lit.forEach(function (v) { G.coins += pay; G.score += 10; kit.float(v, "+" + pay, GOLD); }); r.dark.forEach(function (v) { G.hearts--; kit.float(v, "dark", RED); });
          G.hearts = Math.max(0, G.hearts);
          if (r.dark.length) kit.tone([220, 185, 147], "sawtooth", 0.05); else { G.score += 20; kit.tone([392, 494, 587, 784]); }
          note("Storm " + G.storm + ": light in " + r.lit.length + " of " + (r.lit.length + r.dark.length) + " houses, " + pay * r.lit.length + " coins.", r.dark.length ? "" : "good");
          saved.far = Math.max(saved.far, G.storm); hud();
          if (!G.hearts) { setTimeout(function () { end(false); }, 1500); return; }
          if (G.storm === info.storms) { setTimeout(function () { end(true); }, 1500); return; }
          setTimeout(morning, 1500);
        }, wait);
      });
    }
  }
  function morning() {
    kit.call("next_storm").then(function (r) {
      G.storm = r.storm; G.known = false; take(r); busy = false; kit.open(); kit.set("build"); weather();
      if (r.joined.length) { kit.shout(r.joined[0] + " wants light too."); note(r.joined[0] + " joined."); kit.tone([494, 587, 659]); }
    });
  }
  function end(good) {
    if (good) G.score += G.coins + G.hearts * 10;
    var best = saved.best, c; saved.best = Math.max(best, G.score); kit.keep(); kit.set("over"); hud(); acts();
    kit.tone(good ? [392, 494, 587, 784, 988] : [294, 262, 220, 165]);
    c = kit.card(good ? "Calm water. The season is over" : "The villages went back to candles",
      [(good ? "Your network came through all " + info.storms + " storms. " : "Too many houses sat in the dark. You got to storm " + G.storm + ". ") + "Score " + G.score + (G.score > best && best ? ", your best yet." : best ? ". Your best is " + saved.best + "." : "."),
        good ? "The cables that rested most of the time are the ones that saved you." : "A village on a single cable goes dark with it. Give each one a second way, and keep the two apart where the storm will pass."]);
    var list = [{ text: "A new season", main: !good, go: begin }];
    if (good) list.unshift({ text: "Sail on", main: true, go: morning });
    kit.buttons(c, list);
  }

  // ---- the buttons under the map ----
  function button(title, small, cost, off, go, name) {
    var b = el("button", "ward"), t = el("b"); b.type = "button"; b.disabled = off; b.setAttribute("data-act", name); t.appendChild(document.createTextNode(title));
    if (cost) t.appendChild(el("i", "", cost)); b.appendChild(t); b.appendChild(el("small", "", small)); b.addEventListener("click", go); $("acts").appendChild(b); return b;
  }
  function acts() {
    var here = $("here"), box = $("acts"), off = !ready(), c = cable(sel); box.textContent = ""; here.textContent = "";
    if (!G || kit.state === "title" || kit.state === "over") { here.textContent = "Click one village and then another to lay a cable."; return; }
    if (kit.state === "storm") here.textContent = "The storm is here. Now it is up to the switches.";
    else if (from) { here.appendChild(document.createTextNode("A cable from ")); here.appendChild(el("b", "", from)); here.appendChild(document.createTextNode(" to where? Click a village, or the same one to stop.")); }
    else if (c) { here.appendChild(document.createTextNode("The cable from ")); here.appendChild(el("b", "", c.a + " to " + c.b)); here.appendChild(document.createTextNode(c.cut ? ". It is cut." : c.resting ? ". It rests until it is needed." : ".")); }
    else here.textContent = "Click one village and then another to lay a cable. Click a cable to repair it or take it down.";
    if (c) {
      if (c.cut) button("Repair it", "Half the price of a new one", mend(c) + " coins", off || mend(c) > G.coins, function () { lay(c.a, c.b, mend(c)); }, "mend");
      button("Take it down", c.cut ? "Frees a socket at both ends" : c.new ? "It is new, so you get everything back" : "You get half of it back", c.cut ? "" : "+" + (c.new ? c.cost : Math.floor(c.cost / 2)), off, function () { drop(c); }, "drop");
    }
    button("Try the lights", "Every house opens a page. It is free", "", off, test, "test");
    button("Let the storm come", "You cannot build again until it is over", "", off || !kit.cables.length, storm, "storm").classList.add("go");
  }

  // ---- drawing ----
  function X(x) { var s = map.icon * 0.75 + 8; return s + x / 100 * (map.W - 2 * s); }
  function Y(y) { var top = map.icon * 0.7, foot = map.icon * 0.6 + 26; return top + y / 100 * (map.H - top - foot); }
  function water(t) {
    var d = Math.min(window.devicePixelRatio || 1, 2), c = sea.getContext("2d"), W = map.W, H = map.H;
    if (sea.width !== Math.round(W * d) || sea.height !== Math.round(H * d)) { sea.width = Math.round(W * d); sea.height = Math.round(H * d); }
    c.setTransform(d, 0, 0, d, 0, 0); c.clearRect(0, 0, W, H);
    c.strokeStyle = "rgba(90,120,200,.13)"; c.lineWidth = 1.2;
    for (var y = 14; y < H; y += 26) { c.beginPath(); for (var x = -20; x <= W + 20; x += 14) c.lineTo(x, y + Math.sin(x / 38 + y + (Wires.still ? 0 : t / 1400)) * 3); c.stroke(); }
    map.nodes.forEach(function (n) {  // an island under each village and its house
      if (n.house) return; var h = map.byId["house-" + n.id] || n, cx = (n.px + h.px) / 2, cy = (n.py + h.py) / 2 + 6, r = Math.hypot(n.px - h.px, n.py - h.py) / 2 + map.icon * 0.85;
      c.fillStyle = "#0d1230"; c.strokeStyle = "rgba(150,140,255,.3)"; c.lineWidth = 1.5; c.beginPath();
      for (var i = 0; i <= 28; i++) { var a = i / 28 * Math.PI * 2, q = r * (1 + 0.07 * Math.sin(a * 3 + n.x) + 0.05 * Math.sin(a * 5 + n.y)); c.lineTo(cx + Math.cos(a) * q * 1.08, cy + Math.sin(a) * q * 0.86); } c.closePath(); c.fill(); c.stroke();
    });
    if (G && kit.path && kit.path.length && kit.state !== "over") {
      var p = kit.path[0], q = kit.path[1], reach = risk.width / 100, wide = reach * 2 * (W * 0.45 + H * 0.45);
      c.save(); c.lineCap = "butt"; c.strokeStyle = "rgba(255,91,127,.1)"; c.lineWidth = wide; c.beginPath(); c.moveTo(X(p[0]), Y(p[1])); c.lineTo(X(q[0]), Y(q[1])); c.stroke();
      c.strokeStyle = "rgba(255,130,155,.6)"; c.lineWidth = 2; c.setLineDash([3, 13]); c.lineDashOffset = Wires.still ? 0 : -t / 40; c.stroke(); c.restore();
      var mx = X(p[0]) + (X(q[0]) - X(p[0])) * 0.07, my = Y(p[1]) + (Y(q[1]) - Y(p[1])) * 0.07; cloud(c, Math.max(34, Math.min(W - 34, mx)), Math.max(26, Math.min(H - 26, my)));
    }
  }
  function cloud(c, x, y) {
    c.fillStyle = "#1c2146"; c.strokeStyle = "#ff8ba4"; c.lineWidth = 1.8; c.beginPath(); c.arc(x - 13, y + 2, 9, Math.PI * 0.5, Math.PI * 1.45); c.arc(x - 1, y - 6, 12, Math.PI * 1.1, Math.PI * 1.9); c.arc(x + 14, y + 2, 9, Math.PI * 1.5, Math.PI * 0.5); c.closePath(); c.fill(); c.stroke();
    c.strokeStyle = GOLD; c.lineWidth = 2; c.beginPath(); c.moveTo(x + 2, y + 6); c.lineTo(x - 4, y + 14); c.lineTo(x + 3, y + 14); c.lineTo(x - 2, y + 22); c.stroke();
  }
  function draw(dt, t) {
    water(t);
    var c = map.c, size = map.icon; map.nodes.forEach(function (n) { n.label = n.house ? "" : n.id; }); map.draw(t);
    if (G) {
      var lamp = map.byId.light;
      if (lamp) { var turn = Wires.still ? 0.6 : t / 1700, g = c.createRadialGradient(lamp.px, lamp.py - size * 0.3, 0, lamp.px, lamp.py - size * 0.3, size * 3.6); g.addColorStop(0, "rgba(255,232,160,.34)"); g.addColorStop(1, "rgba(255,232,160,0)"); c.fillStyle = g; [0, Math.PI].forEach(function (o) { c.beginPath(); c.moveTo(lamp.px, lamp.py - size * 0.3); c.arc(lamp.px, lamp.py - size * 0.3, size * 3.6, turn + o - 0.2, turn + o + 0.2); c.closePath(); c.fill(); }); }
      if (G.known) map.nodes.forEach(function (n) {
        if (!n.house) return; var lit = G.lit.indexOf(n.id.slice(6)) >= 0, r = size * 0.9, g = c.createRadialGradient(n.px, n.py, 0, n.px, n.py, r);
        g.addColorStop(0, lit ? "rgba(255,215,107,.55)" : "rgba(255,61,79,.28)"); g.addColorStop(1, "rgba(0,0,0,0)"); c.fillStyle = g; c.fillRect(n.px - r, n.py - r, 2 * r, 2 * r);
      });
      kit.cables.forEach(function (k) {
        var a = map.byId[k.a], b = map.byId[k.b]; if (!a || !b) return;
        if (k.key === sel) { c.strokeStyle = "rgba(255,215,107,.8)"; c.lineWidth = 5; c.beginPath(); c.moveTo(a.px + (b.px - a.px) * 0.2, a.py + (b.py - a.py) * 0.2); c.lineTo(a.px + (b.px - a.px) * 0.8, a.py + (b.py - a.py) * 0.8); c.stroke(); }
        if (k.cut) { var x = (a.px + b.px) / 2, y = (a.py + b.py) / 2; c.strokeStyle = RED; c.lineWidth = 3; c.beginPath(); c.moveTo(x - 6, y - 6); c.lineTo(x + 6, y + 6); c.moveTo(x + 6, y - 6); c.lineTo(x - 6, y + 6); c.stroke(); }
      });
      if (from && map.byId[from] && ready()) {
        var f = map.byId[from]; c.strokeStyle = "#22e6ff"; c.lineWidth = 2; c.beginPath(); c.arc(f.px, f.py, size * 0.78, 0, 7); c.stroke();
        map.nodes.forEach(function (n) {
          if (n.house || n.id === from) return; var k = key(from, n.id), old = cable(k), cost = old ? old.cut ? mend(old) : 0 : info.prices[k]; if (!cost) return;
          c.font = "700 14px Oxanium, system-ui, sans-serif"; c.textAlign = "center"; c.lineWidth = 5; c.strokeStyle = "#04050d"; c.strokeText(cost, n.px, n.py - size * 0.68); c.fillStyle = cost <= G.coins ? GOLD : "#8a7f9c"; c.fillText(cost, n.px, n.py - size * 0.68);
        });
        if (mouse) { c.setLineDash([6, 7]); c.beginPath(); c.moveTo(f.px, f.py); c.lineTo(mouse[0], mouse[1]); c.stroke(); c.setLineDash([]); }
      }
    }
    if (rain && !Wires.still) { c.strokeStyle = "rgba(160,185,240,.4)"; c.lineWidth = 1; c.beginPath(); for (var i = 0; i < 110; i++) { var rx = (i * 97.3 + t * 0.12) % (map.W + 60), ry = (i * 61.7 + t * (0.7 + i % 5 * 0.08)) % map.H; c.moveTo(rx, ry); c.lineTo(rx - 6, ry + 17); } c.stroke(); }
    if (flash) {
      var age = t - flash.t, p = kit.path, a1 = map.byId[flash.a], b1 = map.byId[flash.b], bx = a1 ? (a1.px + b1.px) / 2 : X(p[0][0] + (p[1][0] - p[0][0]) * (0.25 + flash.x / 2)), by = a1 ? (a1.py + b1.py) / 2 : Y(p[0][1] + (p[1][1] - p[0][1]) * (0.25 + flash.x / 2));
      if (age > 650) flash = null;
      else { if (!Wires.still && age < 110) { c.fillStyle = "rgba(200,215,255,.22)"; c.fillRect(0, 0, map.W, map.H); } c.globalAlpha = Math.max(0, 1 - age / 650); Scenes.bolt(c, bx, by, flash.seed); c.globalAlpha = 1; }
    }
    kit.drawFloats(map, t);
  }
  kit.loop(draw);

  function under(e) {
    var r = canvas.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top, best = null, reach = Math.max(26, map.icon * 0.95);
    map.nodes.forEach(function (n) { var d = Math.hypot(n.px - x, n.py - y); if (d < reach) { reach = d; best = { village: n.house ? n.id.slice(6) : n.id }; } });
    if (best) return best;
    reach = 14;
    (kit.cables || []).forEach(function (k) {
      var a = map.byId[k.a], b = map.byId[k.b], s = Math.max(0, Math.min(1, ((x - a.px) * (b.px - a.px) + (y - a.py) * (b.py - a.py)) / (Math.pow(b.px - a.px, 2) + Math.pow(b.py - a.py, 2)))), d = Math.hypot(a.px + (b.px - a.px) * s - x, a.py + (b.py - a.py) * s - y);
      if (d < reach) { reach = d; best = { cable: k.key }; }
    });
    return best;
  }
  canvas.addEventListener("click", function (e) { var u = under(e); if (u && u.village) village(u.village); else if (u && u.cable) choose(u.cable); else if (ready()) { from = null; sel = ""; hud(); acts(); } });
  canvas.addEventListener("mousemove", function (e) { var r = canvas.getBoundingClientRect(); mouse = [e.clientX - r.left, e.clientY - r.top]; canvas.style.cursor = ready() && under(e) ? "pointer" : ""; });
  canvas.addEventListener("mouseleave", function () { mouse = null; });
  document.addEventListener("keydown", function (e) { if (e.key === "Escape" && ready()) { from = null; sel = ""; hud(); acts(); } });
  $("leave").addEventListener("click", function () { if (ready()) begin(); });
})();
