// Cold wire: a detective game on top of spectre-net. This file has the candles, the notebook and the drawing.
// The hotel runs in ./worker.js. coldwire.py says there what a device answers, and whether a repair was the right one.
(function () {
  "use strict";
  var LOOK = 1, FIX = 2, CYAN = "#22e6ff", GOLD = "#ffd76b", MINT = "#5ff5c8", RED = "#ff3d4f";
  var info = null, G = null, sel = "", busy = false, ghost = null;
  var kit = Kit("coldwire", { saved: { solved: 0, best: {}, streak: 0 }, ready: function (i) {
    info = i;
    kit.call("open_case", 0, 0).then(function (a) { map.show(a.net); title(); });
  } });
  var $ = kit.$, el = kit.el, saved = kit.saved, canvas = $("office"), map = new Wires(canvas, { labels: true });
  map.running = true;

  function title() {
    G = null; sel = ""; ghost = null; map.flights = []; map.here = null; kit.set("title"); $("leave").disabled = true; $("case-name").textContent = ""; $("candles").textContent = ""; acts();
    var c = kit.card("Something was here last night", ["A red ghost has broken one thing in the hotel's network, and hidden it well. Click a device or a cable, ask questions, and put it right.",
      "A question costs one candle and a repair two. Only one thing is broken, and a wrong repair does no harm. Later cases are dark: then you only see frames next to your lantern."]);
    var list = info.cases.map(function (x, i) { return { text: i + 1 + (saved.best[i] ? " " + "\u2605".repeat(stars(i, saved.best[i])) : ""), title: x.title, main: i === saved.solved, off: i > saved.solved, go: function () { begin(i); } }; });
    list.push({ text: "Another night", main: saved.solved >= info.cases.length, off: saved.solved < info.cases.length, go: function () { begin(info.cases.length); } });
    kit.buttons(c, list);
  }
  function stars(n, left) { var all = (info.cases[n] || { candles: 7 }).candles; return left >= all / 2 ? 3 : left >= all / 4 ? 2 : 1; }

  function begin(n) {
    kit.set("wait"); busy = true;
    kit.call("open_case", n, n < info.cases.length ? 0 : Math.random() * 1e9 | 0).then(function (a) {
      G = { n: n, left: a.candles, all: a.candles, dark: a.dark, who: a.who, lantern: a.who, asked: 0, title: a.title };
      busy = false; ghost = null; map.flights = []; map.show(a.net); $("notes").textContent = ""; kit.open(); kit.set("play"); $("leave").disabled = false;
      $("case-name").textContent = (n < info.cases.length ? "Case " + (n + 1) + ": " : "") + a.title;
      $("complaint").textContent = ""; $("complaint").appendChild(el("b", "", a.who + ": ")); $("complaint").appendChild(document.createTextNode("\u201c" + a.what + "\u201d"));
      kit.tone([330, 294, 247]); hud(); pick(a.who);
      kit.shout(a.dark ? "It is dark. You only see frames next to your lantern." : "The lights are on. Watch where the frames go.");
    });
  }
  function hud() {
    var box = $("candles"); box.textContent = "";
    if (G) for (var i = 0; i < G.all; i++) box.appendChild(el("i", i < G.left ? "lit" : ""));
    box.setAttribute("aria-label", G ? G.left + " of " + G.all + " candles left" : "");
    var sum = 0; for (var k in saved.best) sum += saved.best[k] * 10; $("score").textContent = sum;
  }
  function note(line, text, kind) {
    var li = el("li", kind || ""); li.appendChild(el("b", "", line)); if (text) li.appendChild(el("pre", "", text));
    $("notes").insertBefore(li, $("notes").firstChild); $("notes").scrollTop = 0;
  }

  // ---- asking and repairing ----
  function pick(what) { sel = what; map.here = what.indexOf("|") < 0 ? what : null; acts(); }
  function seen(frames) { return G.dark ? frames.filter(function (f) { return f[1] === G.lantern || f[2] === G.lantern; }) : frames; }
  function look(device, command) {
    if (busy || !G || G.left < LOOK) return;
    busy = true; G.left -= LOOK; G.asked++; hud(); acts(); kit.tone([440], "sine", 0.04);
    kit.call("look", device, command).then(function (a) {
      var shown = seen(a.frames), text = a.out.replace(/\s+$/, "") || "(It says nothing at all.)";
      if (G.dark && a.frames.length) text += "\n\nYour lantern at " + G.lantern + (shown.length ? " saw " + shown.length + (shown.length === 1 ? " frame" : " frames") + " go by." : " saw nothing go by.");
      else if (!a.frames.length && /^(ping|trace|curl|nslookup)/.test(command)) text += "\n\nNot one frame left " + device + ".";
      note(a.line, text); $("notes").scrollTop = 0;
      setTimeout(function () { busy = false; acts(); over(); }, Math.max(250, kit.fly(map, shown, 6500) * 0.6));
    });
  }
  function fix(place, what) {
    if (busy || !G || G.left < FIX) return;
    busy = true; G.left -= FIX; hud(); acts(); kit.tone([262, 330], "square", 0.03);
    var name = info.repairs[what].title, at = place.replace("|", " and ");
    kit.call("repair", place, what).then(function (a) {
      busy = false;
      if (a.solved) { won(a, place); return; }
      note(name + ", at " + at, "That was not it. " + G.who + " still complains.", "wrong");
      kit.shout("That was not it.", "bad"); kit.tone([196, 175]); acts(); over();
    });
  }
  function over() {
    if (!G || G.left >= FIX || kit.state !== "play") return;
    busy = true;
    kit.call("give_up").then(function (a) {
      busy = false; saved.streak = 0; kit.keep(); reveal(a.where); kit.set("over"); acts(); kit.tone([294, 262, 220, 165]); var n = G.n;
      setTimeout(function () {
        var c = kit.card("The last candle is out", "Too dark now for another repair. In the morning somebody else found it.");
        kit.ghosts(c, [{ title: a.title, small: a.where.replace("|", " to "), text: a.truth, note: "", bad: true }]);
        kit.buttons(c, [{ text: "Try again", main: true, go: function () { begin(n); } }, { text: "All cases", go: title }]);
      }, 1600);
    });
  }
  function won(a, place) {
    var n = G.n, left = G.left, story = n < info.cases.length;
    kit.set("over"); reveal(place); hud(); acts(); kit.tone([392, 494, 587, 784, 988]);
    note("Case closed", a.truth, "right"); map.flights = [];
    if (story) { saved.best[n] = Math.max(saved.best[n] || 0, left); saved.solved = Math.max(saved.solved, n + 1); } else saved.streak++;
    kit.keep(); hud();
    setTimeout(function () { kit.fly(map, a.frames, 3000); }, 500);
    setTimeout(function () {
      var c = kit.card("Case closed", story ? "\u2605".repeat(stars(n, left)) + "\u2606".repeat(3 - stars(n, left)) + "  You had " + left + (left === 1 ? " candle" : " candles") + " left." : "That makes " + saved.streak + " in a row.");
      kit.ghosts(c, [{ title: "What it was", small: place.replace("|", " to "), text: a.truth, note: "", colour: MINT }]);
      var more = n + 1 < info.cases.length;
      kit.buttons(c, [{ text: more ? "Case " + (n + 2) : "Another night", main: true, go: function () { begin(more ? n + 1 : info.cases.length); } }, { text: "All cases", go: title }]);
    }, 3400);
  }
  function reveal(place) { ghost = { place: place, t: performance.now() }; }

  // ---- the buttons under the map ----
  function button(title, small, cost, off, go, data) {
    var b = el("button", "ward"), t = el("b"); b.type = "button"; b.disabled = off; b.setAttribute("data-act", data);
    t.appendChild(document.createTextNode(title)); if (cost) { var i = el("i", "", cost + (cost > 1 ? " candles" : " candle")); t.appendChild(i); }
    b.appendChild(t); b.appendChild(el("small", "", small)); b.addEventListener("click", go); $("acts").appendChild(b); return b;
  }
  function acts() {
    var here = $("here"), box = $("acts"), picker = $("target"), kept = picker.value; box.textContent = ""; here.textContent = ""; $("target-label").hidden = true;
    if (!G || !sel) { here.textContent = "Click a device or a cable on the plan."; return; }
    var cable = sel.indexOf("|") >= 0, ends = sel.split("|"), off = busy || kit.state !== "play";
    here.appendChild(el("b", "", cable ? "The cable between " + ends[0] + " and " + ends[1] : sel));
    if (cable) here.appendChild(document.createTextNode(". Whether its lights are on, only the switch or router next to it can tell."));
    else {
      var looks = info.looks[sel], pages = looks.some(function (l) { return l[2]; });
      if (pages) {
        $("target-label").hidden = false; picker.textContent = "";
        info.pages.concat(Object.keys(info.places).filter(function (p) { return p !== sel; })).forEach(function (p) { var x = el("option", "", p); x.value = p; picker.appendChild(x); });
        picker.value = kept; if (picker.selectedIndex < 0) picker.value = "server"; if (picker.selectedIndex < 0) picker.selectedIndex = 0;
      }
      if (G.dark) button(G.lantern === sel ? "Your lantern is here" : "Put the lantern here", "Frames that pass " + sel + " can be seen", 0, off || G.lantern === sel, function () { G.lantern = sel; kit.tone([587, 659]); acts(); }, "lantern");
      looks.forEach(function (l) {
        var b = button(l[0], l[1].replace("{}", "..."), LOOK, off, function () { look(sel, l[1].replace("{}", where(l[2]))); }, l[1].split(" ")[0] + (l[2] ? "" : "-" + l[1].split(" ").pop()));
        if (l[2]) b.classList.add("asks");
      });
    }
    (cable ? ["cable"] : info.parts[sel]).forEach(function (r) {
      button(info.repairs[r].title, info.repairs[r].text, FIX, off || G.left < FIX, function () { fix(sel, r); }, "fix-" + r).classList.add("fix");
    });
  }
  function where(kind) {  // names go to pages and look-ups as they are. Everything else goes by address, so that names cannot get in the way
    var v = $("target").value, named = info.pages.indexOf(v) >= 0;
    return kind === "page" ? named ? v : info.places[v] : named ? v : info.places[v];
  }

  // ---- drawing ----
  function draw(dt, t) {
    var c = map.c, size = map.icon; map.draw(t);
    if (G) {
      if (sel.indexOf("|") >= 0) { var a = map.byId[sel.split("|")[0]], b = map.byId[sel.split("|")[1]]; c.strokeStyle = "rgba(255,215,107,.75)"; c.lineWidth = 5; c.beginPath(); c.moveTo(a.px + (b.px - a.px) * 0.22, a.py + (b.py - a.py) * 0.22); c.lineTo(a.px + (b.px - a.px) * 0.78, a.py + (b.py - a.py) * 0.78); c.stroke(); }
      else if (map.byId[sel]) { var n = map.byId[sel]; c.strokeStyle = CYAN; c.lineWidth = 2; c.setLineDash([5, 5]); c.beginPath(); c.arc(n.px, n.py, size * 0.76, 0, 7); c.stroke(); c.setLineDash([]); }
      var w = map.byId[G.who]; if (w && kit.state === "play") { c.textAlign = "center"; c.font = "700 22px Oxanium, sans-serif"; c.fillStyle = GOLD; c.fillText("?", w.px + size * 0.75, w.py - size * 0.35 + (Wires.still ? 0 : Math.sin(t / 300) * 3)); }
      if (G.dark && kit.state === "play") {
        var l = map.byId[G.lantern], r = Math.max(map.W, map.H), g = c.createRadialGradient(l.px, l.py, size * 0.9, l.px, l.py, size * 4.6);
        g.addColorStop(0, "rgba(2,2,8,0)"); g.addColorStop(1, "rgba(2,2,8,.62)"); c.fillStyle = g; c.fillRect(0, 0, map.W, map.H);
        g = c.createRadialGradient(l.px, l.py, 0, l.px, l.py, size * 2.4); g.addColorStop(0, "rgba(255,215,107,.2)"); g.addColorStop(1, "rgba(255,215,107,0)"); c.fillStyle = g; c.fillRect(l.px - r, l.py - r, r * 2, r * 2);
        Scenes.candle(c, l.px - size * 0.72, l.py - size * 0.1, Wires.still ? 0 : t);
      }
    }
    if (ghost) {
      var p = ghost.place.split("|").map(function (x) { return map.byId[x]; }), k = (t - ghost.t) / 3200, x = (p[0].px + p[p.length - 1].px) / 2, y = (p[0].py + p[p.length - 1].py) / 2;
      if (k < 1) Wires.spectre(c, x + (Wires.still ? 0 : Math.sin(t / 60) * 3 * Math.max(0, 0.3 - k)), y - size * 0.3 - (Wires.still ? 0 : Math.max(0, k - 0.35) * map.H), size * 0.6, RED, t, 0, Math.min(1, k * 6, (1 - k) * 3), false);
      else ghost = null;
    }
    kit.drawFloats(map, t);
  }
  kit.loop(draw);

  function under(e) {
    var r = canvas.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top, best = "", reach = map.icon * 0.85;
    map.nodes.forEach(function (n) { var d = Math.hypot(n.px - x, n.py - y); if (d < reach) { reach = d; best = n.id; } });
    if (best) return best;
    reach = 16;
    map.links.forEach(function (l) {
      var a = map.byId[l.a], b = map.byId[l.b], k = Math.max(0, Math.min(1, ((x - a.px) * (b.px - a.px) + (y - a.py) * (b.py - a.py)) / (Math.pow(b.px - a.px, 2) + Math.pow(b.py - a.py, 2)))), d = Math.hypot(a.px + (b.px - a.px) * k - x, a.py + (b.py - a.py) * k - y);
      if (d < reach) { reach = d; best = l.a + "|" + l.b; }
    });
    return best;
  }
  canvas.addEventListener("click", function (e) { var w = under(e); if (w && G && kit.state === "play") pick(w); });
  canvas.addEventListener("mousemove", function (e) { canvas.style.cursor = G && kit.state === "play" && under(e) ? "pointer" : ""; });
  $("leave").addEventListener("click", function () { if (!busy) title(); });
})();
