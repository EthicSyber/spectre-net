// The night shift: a game on top of spectre-net. This file has the clock, the player, the score and the drawing.
// The office runs in ./worker.js, in the real simulator. shift.py says there what an attack or a ward came to.
(function () {
  "use strict";
  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }
  var CYAN = "#22e6ff", RED = "#ff3d4f", MINT = "#5ff5c8", GOLD = "#ffd76b";
  var HOP = 0.5, CAST = 0.6;                          // seconds for one cable, and for one ward
  var LOSS = 34, GRUMBLE = 8;                         // trust lost to a ghost, and to a colleague who cannot work
  var DOORS = ["door", "masks", "slam"], CHECKS = ["ledger", "seal"];  // of these, one replaces another
  var KEY = "spectre-net-shift", ENDLESS = 5;

  var root = $("main"), canvas = $("office"), info = null, worker = null, waiting = {}, serial = 0, saved = { night: 0, best: {}, quiet: false };
  try { Object.assign(saved, JSON.parse(localStorage.getItem(KEY) || "{}")); } catch (e) { /* private mode */ }
  function keep() { try { localStorage.setItem(KEY, JSON.stringify(saved)); } catch (e) { /* private mode */ } }

  var map = new Wires(canvas, { labels: true });
  map.running = true;                                 // this file draws every frame itself
  var G = null, me = { at: "sw1", from: null, to: null, k: 0, path: [], next: null }, state = "loading", floats = [];

  // ---- the worker ----
  function call(what) {
    var args = [].slice.call(arguments, 1), id = ++serial;
    return new Promise(function (resolve) { waiting[id] = resolve; worker.postMessage({ type: "call", id: id, what: what, args: args }); });
  }
  function fail(text) {
    state = "failed"; $("bar").style.width = "0";
    var p = $("wait"); if (!p) { $("card").textContent = ""; p = el("p"); $("card").appendChild(p); $("curtain").hidden = false; }
    p.className = "err"; p.textContent = text;
  }
  function start() {
    try { worker = new Worker(new URL("assets/play/worker.js", document.baseURI), { type: "module", name: "shift" }); }
    catch (e) { fail("This browser cannot start the game. It needs module workers."); return; }
    worker.onerror = function () { fail("Python is not part of this copy of the site. Build it with python scripts/build_site.py --runtime, and open it through a web server, as docs/website.md shows."); };
    worker.onmessage = function (e) {
      var m = e.data;
      if (m.type === "status") { $("wait").textContent = m.text; $("bar").style.width = m.part * 100 + "%"; }
      else if (m.type === "failed") fail("The game could not start: " + m.text);
      else if (m.type === "ready") { info = m.info; call("open_shift").then(function (a) { map.show(a.net); title(); }); }
      else if (waiting[m.id]) {
        var go = waiting[m.id]; delete waiting[m.id];
        if (m.error) { if (window.console) console.error(m.error); fail("Something went wrong inside the simulator. Reload the page to start again."); }
        else go(m.answer);
      }
    };
  }

  // ---- sound: a few short notes, made here ----
  var audio = null;
  function tone(notes, kind, loud) {
    if (saved.quiet || !audio) return;
    notes.forEach(function (n, i) {
      var o = audio.createOscillator(), g = audio.createGain(), t = audio.currentTime + i * 0.085;
      o.type = kind || "triangle"; o.frequency.value = n;
      g.gain.setValueAtTime(0, t); g.gain.linearRampToValueAtTime(loud || 0.07, t + 0.012); g.gain.exponentialRampToValueAtTime(0.0008, t + 0.26);
      o.connect(g); g.connect(audio.destination); o.start(t); o.stop(t + 0.28);
    });
  }
  function wakeAudio() {
    var A = window.AudioContext || window.webkitAudioContext;
    if (!audio && A) { try { audio = new A(); } catch (e) { return; } }
    if (audio && audio.state === "suspended") audio.resume();
  }
  function showSound() { $("sound").setAttribute("aria-pressed", !saved.quiet); $("sound").textContent = saved.quiet ? "Sound off" : "Sound on"; }

  // ---- cards over the map ----
  function card(heading, text) {
    var c = $("card"); c.textContent = ""; $("curtain").hidden = false; $("curtain").scrollTop = 0;
    var h = el("h2", "", heading); h.id = "card-title"; c.appendChild(h);
    [].concat(text || []).forEach(function (t) { c.appendChild(el("p", "", t)); });
    return c;
  }
  function buttons(c, list) {
    var row = el("div", "night-pick"), first = null;
    list.forEach(function (b) {
      var x = el("button", "btn" + (b.main ? " btn-primary" : ""), b.text); x.type = "button"; x.disabled = !!b.off;
      x.addEventListener("click", function () { wakeAudio(); b.go(); });
      row.appendChild(x); if (b.main) first = x;
    });
    c.appendChild(row); if (first) first.focus({ preventScroll: true });
  }
  function set(s) { state = s; root.setAttribute("data-state", s); $("pause").disabled = s !== "play" && s !== "paused"; $("pause").textContent = s === "paused" ? "Go on" : "Pause"; wardButtons(); }
  function ghostList(c, items) {
    var ul = el("ul", "meet"), d = Math.min(window.devicePixelRatio || 1, 2);
    items.forEach(function (i) {
      var li = el("li", i.bad ? "through" : ""), cv = el("canvas"), b = el("b", "", i.title + " "), s = el("span", "", i.text + " ");
      cv.width = cv.height = 44 * d; var g = cv.getContext("2d"); g.scale(d, d); Wires.spectre(g, 22, 21, 11, i.colour || RED, 0, 0, 1, false);
      b.appendChild(el("small", "", i.small || "")); s.appendChild(el("em", "", i.note || ""));
      li.appendChild(cv); li.appendChild(b); li.appendChild(s); ul.appendChild(li);
    });
    c.appendChild(ul);
  }
  function title() {
    set("title");
    var c = card("You are the good ghost", ["The office sleeps, and its network is all yours. Red ghosts come through the wires at night. You see them getting ready: get to the right switch or router in time and put up a ward.",
      "Move with the arrow keys, or click a device. Cast with the number keys, or click a ward. Sparks are limited, so take wards down again when you need them elsewhere."]);
    var list = info.nights.map(function (n, i) {
      return { text: "Night " + (i + 1), main: i === Math.min(saved.night, ENDLESS - 1) && saved.night < ENDLESS, off: i > saved.night, go: function () { brief(i); } };
    });
    list.push({ text: "Endless", main: saved.night >= ENDLESS, off: saved.night < ENDLESS, go: function () { brief(ENDLESS); } });
    buttons(c, list);
  }
  function plan(n) {
    if (n < ENDLESS) return info.nights[n];
    return { title: "Endless", text: "No dawn, and they come faster and faster. How many can you stop?", sparks: 5, wind: 12, meet: [], wards: [], jobs: info.nights[4].jobs, visits: [], names: false };
  }
  function brief(n) {
    var night = plan(n), c;
    set("brief");
    c = card(n < ENDLESS ? "Night " + (n + 1) + ": " + night.title.charAt(0).toLowerCase() + night.title.slice(1) : night.title, night.text);
    ghostList(c, night.meet.map(function (g) {
      var ghost = info.ghosts[g], ward = wardOf(ghost.ward);
      return { title: ghost.title, small: ghost.known_as, text: ghost.clue, note: "Stop it with " + ward.title + " (" + ward.known_as + ")." };
    }));
    buttons(c, [{ text: "Start the shift", main: true, go: function () { begin(n); } }, { text: "Back", go: title }]);
  }

  // ---- a night ----
  function wardOf(name) { return info.wards.filter(function (w) { return w.name === name; })[0]; }
  function begin(n) {
    var night = plan(n), open = [];
    info.nights.slice(0, n + 1).forEach(function (x) { open = open.concat(x.wards); });
    set("wait"); $("typed").textContent = "Every ward is a real configuration. You will see it here."; $("signs").textContent = "";
    call("open_shift").then(function (a) {
      var last = night.visits[night.visits.length - 1];
      G = { n: n, night: night, open: open, t: 0, ends: last ? last[0] + night.wind + 7 : Infinity, visits: night.visits.slice(), signs: [], runs: [], wards: a.wards, socket: a.socket,
        trust: 100, score: 0, streak: 0, held: 0, caught: 0, met: [], job: 2, wind: night.wind, next: 3, casting: null, busy: 0 };
      floats = []; map.flights = []; me = { at: "sw1", from: null, to: null, k: 0, path: [], next: null };
      map.show(a.net); map.here = me.at;
      $("curtain").hidden = true; canvas.focus && canvas.blur(); hud(); set("play"); tone([330, 392, 494]);
      if (window.innerWidth < 860) window.scrollTo(0, $("main").offsetTop - 60);
    });
  }
  function hour() {
    var part = G.n === ENDLESS ? G.t / 100 : Math.min(1, G.t / G.ends), min = Math.floor(23 * 60 + part * 420) % 1440, h = Math.floor(min / 60);
    return (h < 10 ? "0" : "") + h + ":" + (min % 60 < 10 ? "0" : "") + min % 60;
  }
  function spent(wards) {
    var sum = 0; for (var d in wards) wards[d].forEach(function (w) { sum += wardOf(w).cost; }); return sum;
  }
  function hud() {
    if (!G) return;
    var bar = document.querySelector(".trust"), left = G.night.sparks - spent(G.wards), box = $("sparks");
    bar.firstElementChild.style.width = G.trust + "%"; bar.setAttribute("aria-valuenow", Math.round(G.trust));
    bar.className = "trust" + (G.trust <= 25 ? " gone" : G.trust <= 55 ? " low" : "");
    $("score").textContent = G.score; box.textContent = "";
    for (var i = 0; i < G.night.sparks; i++) box.appendChild(el("i", i < left ? "lit" : ""));
    box.setAttribute("aria-label", left + " of " + G.night.sparks + " sparks free");
  }
  var hushAt = 0;
  function shout(text, kind) { var s = $("shout"); s.textContent = text; s.className = "shout on " + (kind || ""); hushAt = performance.now() + 2600 + text.length * 22; }
  function float(node, text, col) { floats.push({ node: node, text: text, col: col, t: performance.now() }); }
  function trust(by) {
    G.trust = Math.max(0, Math.min(100, G.trust + by)); hud();
    if (G.trust <= 0 && state === "play") end(false);
  }

  // ---- red ghosts ----
  function placeOf(ghost) { return ghost === "sleeper" ? "pc2" : ghost === "mask" || ghost === "knock" ? "phantom" : "wraith"; }
  function sign(ghost, socket) {
    var by = placeOf(ghost), first = G.n < ENDLESS && G.night.meet.indexOf(ghost) >= 0 && G.met.indexOf(ghost) < 0;
    if (by === "wraith" && socket && socket !== G.socket && !G.signs.some(function (s) { return s.by === "wraith"; })) {
      G.socket = socket; shout("wraith pulled out its cable, and is on " + socket + " now.", "bad");
      call("move", socket).then(function (a) { map.show(a.net); });
    }
    var s = { ghost: ghost, by: by, left: G.wind, all: G.wind, li: el("li"), night: G }, about = info.ghosts[ghost], ward = wardOf(about.ward);
    G.met.push(ghost);
    s.li.setAttribute("data-ghost", ghost);
    s.li.appendChild(el("b", "", G.night.names ? about.title : by === "wraith" ? "wraith, on " + G.socket : by === "pc2" ? "Inside, on pc2" : "phantom, on the internet"));
    s.li.appendChild(el("span", "", about.clue + (G.night.names && by === "wraith" ? " It comes from " + G.socket + "." : "")));
    if (first) s.li.appendChild(el("em", "", "Go to " + (by === "wraith" ? G.socket : "r1") + " and cast " + ward.title + "."));
    var fuse = el("div", "fuse"); s.fuse = el("i"); fuse.appendChild(s.fuse); s.li.appendChild(fuse);
    $("signs").appendChild(s.li); G.signs.push(s); tone([155, 147], "sawtooth", 0.035);
  }
  function strike(s) {
    var mine = G; s.acting = true; s.fuse.parentNode.remove(); mine.busy++;
    call("attack", s.ghost).then(function (a) {
      if (G !== mine) return;
      map.show(a.net); fly(a.frames, 4200);
      setTimeout(function () { mine.busy--; if (G === mine && (state === "play" || state === "paused")) verdict(s, a); }, Wires.still ? 300 : Math.min(4200, map.lasts || 0));
    });
  }
  function verdict(s, a) {
    var about = info.ghosts[s.ghost], at = s.by === "wraith" ? G.socket : s.by === "pc2" ? "sw2" : "r1";
    G.signs.splice(G.signs.indexOf(s), 1);
    G.runs.push({ ghost: s.ghost, held: !a.worked });
    s.li.textContent = ""; s.li.appendChild(el("b", "", about.title + (a.worked ? " got through" : " was stopped")));
    if (a.worked) {
      G.streak = 0; s.li.appendChild(el("span", "", G.night.names || G.n === ENDLESS ? wardOf(about.ward).title + " would have stopped it." : about.known_as.charAt(0).toUpperCase() + about.known_as.slice(1) + ". " + wardOf(about.ward).title + " would have stopped it."));
      float(at, "-" + LOSS + " trust", "#ff8590"); shout(about.title + " got through.", "bad"); tone([220, 185, 147, 110], "sawtooth", 0.05); shake = performance.now(); trust(-LOSS);
    } else {
      G.held++; G.streak++; s.li.className = "held";
      var won = 40 + 10 * Math.min(6, G.streak); G.score += won;
      s.li.appendChild(el("span", "", a.shut && a.shut.length ? a.shut[0] + " shut itself. Now catch the ghost!" : "It is running. Catch it!"));
      float(at, "+" + won, MINT); tone([392, 494, 587, 784]); G.flee = (G.flee || []); hud();
      G.flee.push({ at: at, to: null, k: 0, left: 9, col: RED });
    }
    setTimeout(function () { s.li.remove(); quiet(); }, 5000);
  }
  function quiet() { $("quiet").hidden = !!$("signs").children.length; }
  function fly(frames, longest) { map.o.longest = longest; map.lasts = 0; map.play(frames, null, true); }

  function work() {
    var jobs = G.night.jobs, name = jobs[Math.random() * jobs.length | 0], mine = G;
    G.busy++;
    call("job", name).then(function (a) {
      mine.busy--;
      if (G !== mine || state !== "play") return;
      var job = info.jobs[name];
      fly(a.frames.filter(function (f) { return f[3] !== "TCP" || !/length 0/.test(f[4]); }), 3600);
      if (a.wrong) { float(job.who, "-" + GRUMBLE + " trust", "#ff8590"); shout(job.who + " cannot " + job.what + ". Is a ward in the way?", "bad"); tone([196, 175]); trust(-GRUMBLE); }
      else { G.score += 10; float(job.who, "+10", CYAN); hud(); }
    });
  }

  function end(dawn) {
    var g = G, n = g.n, best = saved.best[n] || 0, c, total = g.runs.length;
    if (dawn) { g.score += Math.round(g.trust); if (n < ENDLESS) saved.night = Math.max(saved.night, n + 1); }
    var fresh = g.score > best && (dawn || n === ENDLESS);
    if (fresh) saved.best[n] = g.score;
    keep(); hud(); set("over"); g.signs.forEach(function (s) { s.li.remove(); }); g.signs = []; quiet();
    tone(dawn ? [392, 494, 587, 784, 988] : [294, 262, 220, 165]);
    c = card(dawn ? g.held === total ? "Dawn. The office is still yours" : "Dawn. You made it through" : n === ENDLESS ? "You stopped " + g.held : "The office lost its trust",
      [(dawn ? "You stopped " + g.held + " of " + total + " and caught " + g.caught + ". " : n === ENDLESS ? "It took " + Math.round(g.t) + " seconds until nobody trusted the network any more. " : "Too much got through, or too many colleagues could not work. ") +
        "Score " + g.score + (fresh && best ? ", your best yet." : best && !fresh ? ". Your best is " + best + "." : ".")]);
    var seen = {}, list = [];
    g.runs.forEach(function (r) { if (!seen[r.ghost]) { seen[r.ghost] = { ghost: r.ghost, held: 0, all: 0 }; list.push(seen[r.ghost]); } seen[r.ghost].all++; if (r.held) seen[r.ghost].held++; });
    ghostList(c, list.map(function (r) {
      var a = info.ghosts[r.ghost], ward = wardOf(a.ward), bad = r.held < r.all;
      return { title: a.title, small: a.known_as, text: a.defence, note: bad ? "Got through " + (r.all - r.held) + " of " + r.all + ". " + ward.title + " stops it." : "Stopped every time.", bad: bad, colour: bad ? RED : MINT };
    }));
    var more = dawn && n + 1 <= ENDLESS;
    buttons(c, [more ? { text: n + 1 === ENDLESS ? "Endless" : "Night " + (n + 2), main: true, go: function () { brief(n + 1); } } : { text: "Try again", main: true, go: function () { begin(n); } },
      { text: more ? "Play it again" : "All nights", go: more ? function () { begin(n); } : title }]);
  }

  // ---- the player ----
  function next(from) {
    return map.links.filter(function (l) { return l.a === from || l.b === from; }).map(function (l) { return l.a === from ? l.b : l.a; });
  }
  function route(from, to) {
    var came = {}, queue = [from]; came[from] = from;
    while (queue.length) {
      var here = queue.shift(); if (here === to) break;
      next(here).forEach(function (o) { if (!came[o]) { came[o] = here; queue.push(o); } });
    }
    if (!came[to]) return [];
    for (var path = [], n = to; n !== from; n = came[n]) path.unshift(n);
    return path;
  }
  function goTo(id) {
    if (state !== "play" || !map.byId[id]) return;
    me.next = null;
    if (!me.to) { me.path = route(me.at, id); return; }
    var on = route(me.to, id), back = route(me.from, id);  // turn round if that is shorter
    if (back.length < on.length) { var f = me.from; me.from = me.to; me.to = f; me.k = 1 - me.k; on = back; }
    me.path = on;
  }
  function step(dx, dy) {
    var here = map.byId[me.to || me.at], best = null, score = 0.3;
    next(here.id).forEach(function (id) {
      var n = map.byId[id], x = n.px - here.px, y = n.py - here.py, fit = (x * dx + y * dy) / (Math.hypot(x, y) || 1);
      if (fit > score) { score = fit; best = id; }
    });
    if (me.to) {
      var a = map.byId[me.from], b = map.byId[me.to], d = Math.hypot(b.px - a.px, b.py - a.py) || 1;
      if (((a.px - b.px) * dx + (a.py - b.py) * dy) / d > 0.7) { var f = me.from; me.from = me.to; me.to = f; me.k = 1 - me.k; me.path = []; return; }
    }
    if (best) me.path = [best];
  }
  function after(device, name) {  // the wards on a device once this one is switched, as shift.py does it
    var on = G.wards[device] || [];
    if (on.indexOf(name) >= 0) return on.filter(function (w) { return w !== name; });
    var rival = DOORS.indexOf(name) >= 0 ? DOORS : CHECKS.indexOf(name) >= 0 ? CHECKS : [];
    return on.filter(function (w) { return rival.indexOf(w) < 0; }).concat(name);
  }
  function costs(device, name) { var w = Object.assign({}, G.wards); w[device] = after(device, name); return spent(w); }
  function wardsAt(device) {
    return G ? info.wards.filter(function (w) { return w.where.indexOf(device) >= 0 && G.open.indexOf(w.name) >= 0; }) : [];
  }
  function cast(name) {
    var device = me.at, mine = G;
    if (state !== "play" || me.to || G.casting) return;
    if (costs(device, name) > G.night.sparks) { shout("Not enough sparks. Take a ward down first, here or elsewhere.", "bad"); tone([165, 156]); return; }
    me.path = [];
    G.casting = { left: CAST, name: name, sent: false }; wardButtons();
    call("cast", device, name).then(function (a) {
      if (G !== mine) return;
      G.wards = a.wards; map.show(a.net); G.casting = null; hud(); wardButtons();
      tone(a.on ? [523, 659, 880] : [440, 330]); float(device, wardOf(name).title + (a.on ? "" : " down"), a.on ? MINT : GOLD);
      map.pulses[device] = { t: performance.now(), col: a.on ? MINT : GOLD };
      $("typed").textContent = device + "# configure terminal\n" + a.typed; $("typed").scrollTop = 0;
    });
  }
  function wardButtons() {
    var box = $("wards"), here = $("here"), at = me.to || me.at, list = info && G && (state === "play" || state === "paused") ? wardsAt(at) : [];
    box.textContent = ""; here.textContent = "";
    if (!G || state !== "play" && state !== "paused") { here.textContent = "Move with the arrow keys or by clicking a device. Cast with the number keys."; return; }
    here.appendChild(document.createTextNode(me.to ? "On the way to " : "You are at ")); here.appendChild(el("b", "", at));
    here.appendChild(document.createTextNode(list.length ? "." : ". There is nothing to cast here. Try " + (G.open.indexOf("door") >= 0 ? "sw1, sw2 or r1." : "sw1 or sw2.")));
    list.forEach(function (w, i) {
      var b = el("button", "ward"), on = (G.wards[at] || []).indexOf(w.name) >= 0, t = el("b");
      b.type = "button"; b.setAttribute("data-ward", w.name); b.setAttribute("aria-pressed", on); b.disabled = !!me.to || !!G.casting || state !== "play";
      t.appendChild(el("kbd", "", i + 1)); t.appendChild(document.createTextNode(w.title)); t.appendChild(el("i", "", on ? "up" : w.cost + (w.cost > 1 ? " sparks" : " spark")));
      b.appendChild(t); b.appendChild(el("small", "", w.known_as)); b.appendChild(el("span", "", w.text));
      b.addEventListener("click", function () { cast(w.name); });
      box.appendChild(b);
    });
  }

  // ---- one frame ----
  function walk(who, dt, hop, arrived) {
    if (!who.to) return;
    who.k += dt / hop;
    if (who.k >= 1) { who.at = who.to; who.to = null; who.k = 0; arrived(); }
  }
  function spot(who, t) {
    var a = map.byId[who.to ? who.from : who.at], b = map.byId[who.to || who.at], k = who.k * who.k * (3 - 2 * who.k) * 0.5 + who.k * 0.5;
    if (!a || !b) return [0, 0];
    a = map.at(a, t); b = map.at(b, t);
    return [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k, b[0] > a[0] + 4 ? 1 : b[0] < a[0] - 4 ? -1 : 0];
  }
  function leave(who, to) { who.from = who.at; who.to = to; who.k = 0; }
  function tick(dt, t) {
    G.t += dt;
    // the player
    if (!me.to && !G.casting && me.path.length) { leave(me, me.path.shift()); map.here = null; wardButtons(); }
    if (me.to) walk(me, dt, HOP, function () { map.here = me.at; if (me.path.length) leave(me, me.path.shift()); else tone([660], "sine", 0.03); wardButtons(); });
    // red ghosts on their way
    if (G.n === ENDLESS && G.t >= G.next) {
      var all = Object.keys(info.ghosts), g = all[Math.random() * all.length | 0];
      if (!G.signs.some(function (s) { return s.ghost === g; })) sign(g, Math.random() < 0.5 ? "sw1" : "sw2");
      G.next = G.t + Math.max(5.5, 13 - G.t / 22); G.wind = Math.max(7, 12 - G.t / 45);
    }
    while (G.visits.length && G.t >= G.visits[0][0]) { var v = G.visits.shift(); sign(v[1], v[2]); }
    G.signs.slice().forEach(function (s) {
      if (s.acting) return;
      s.left -= dt; s.fuse.style.width = Math.max(0, s.left / s.all * 100) + "%";
      if (s.left <= 0) strike(s);
    });
    quiet();
    // and those running away
    G.flee = (G.flee || []).filter(function (f) {
      f.left -= dt;
      if (!f.to) {
        var mine = me.to || me.at, ways = next(f.at).filter(function (n) { return n !== mine && n !== me.at; });
        if (!ways.length) ways = next(f.at);
        if (ways.length > 1 && f.last) ways = ways.filter(function (n) { return n !== f.last; });
        f.last = f.at; leave(f, ways[Math.random() * ways.length | 0]);
      }
      walk(f, dt, HOP * 1.9, function () {});
      var a = spot(f, t), b = spot(me, t);
      if (f.left < 8.6 && Math.hypot(a[0] - b[0], a[1] - b[1]) < map.icon * 0.5) {
        G.caught++; G.score += 25; float(me.to || me.at, "Caught! +25", GOLD); tone([784, 988, 1175], "square", 0.03); trust(10); return false;
      }
      return f.left > 0;
    });
    // the working day of a night office
    G.job -= dt;
    if (G.job <= 0 && G.busy < 2) { G.job = 3.6 + Math.random() * 2.2; work(); }
    $("hour").textContent = hour();
    if (state === "play" && G.t >= G.ends && !G.signs.length && !G.busy && !G.flee.length) end(true);
  }

  var shake = 0;
  function shield(c, x, y, r, col) {
    c.beginPath(); c.moveTo(x, y - r); c.lineTo(x + r * 0.85, y - r * 0.6); c.lineTo(x + r * 0.8, y + r * 0.25); c.quadraticCurveTo(x + r * 0.5, y + r * 0.8, x, y + r);
    c.quadraticCurveTo(x - r * 0.5, y + r * 0.8, x - r * 0.8, y + r * 0.25); c.lineTo(x - r * 0.85, y - r * 0.6); c.closePath();
    c.fillStyle = "#04120f"; c.fill(); c.lineWidth = 1.8; c.strokeStyle = col; c.stroke();
    c.beginPath(); c.moveTo(x - r * 0.35, y); c.lineTo(x - r * 0.05, y + r * 0.3); c.lineTo(x + r * 0.4, y - r * 0.3); c.stroke();
  }
  function draw(t) {
    var c = map.c, size = map.icon, off = !Wires.still && t - shake < 350 ? Math.sin(t / 18) * 5 * (1 - (t - shake) / 350) : 0;
    c.save(); c.translate(off, 0); map.draw(t);
    if (G) {
      // where the good ghost is headed
      if (state === "play" && me.path.length) { var goal = map.byId[me.path[me.path.length - 1]]; if (goal) { c.strokeStyle = "rgba(34,230,255,.7)"; c.lineWidth = 1.5; c.setLineDash([4, 5]); c.beginPath(); c.arc(goal.px, goal.py, size * 0.72, 0, 7); c.stroke(); c.setLineDash([]); } }
      for (var d in G.wards) {
        var n = map.byId[d]; if (!n) continue;
        G.wards[d].forEach(function (w, i) { shield(c, n.px + size * 0.62, n.py - size * 0.5 + i * 17, 8, w === "slam" || w === "sick" ? GOLD : MINT); });
      }
      var many = {};
      G.signs.forEach(function (s) {  // a red ghost getting ready, with its time running out around it
        var n = map.byId[s.by]; if (!n) return;
        var turn = many[s.by] = (many[s.by] || 0) + 1, x = n.px + (n.px < map.W / 2 ? 1 : -1) * size * (0.5 + 0.6 * (turn - 1)), y = n.py - size * 0.42, part = s.acting ? 1 : 1 - s.left / s.all;
        Wires.spectre(c, x, y, size * (0.26 + 0.12 * part), RED, t, n.px < map.W / 2 ? 1 : -1, 1, false);
        if (!s.acting && turn === 1) { c.strokeStyle = "rgba(255,61,79,.25)"; c.lineWidth = 4; c.beginPath(); c.arc(n.px, n.py, size * 0.78, 0, 7); c.stroke(); c.strokeStyle = RED; c.beginPath(); c.arc(n.px, n.py, size * 0.78, -Math.PI / 2, -Math.PI / 2 + Math.PI * 2 * (1 - part)); c.stroke(); }
      });
      (G.flee || []).forEach(function (f) { var p = spot(f, t); Wires.spectre(c, p[0], p[1], size * 0.34, RED, t * 1.8, p[2], Math.min(1, f.left / 1.5), false); });
      var p = spot(me, t), glow = c.createRadialGradient(p[0], p[1], 0, p[0], p[1], size * 1.7);
      glow.addColorStop(0, "rgba(34,230,255,.3)"); glow.addColorStop(1, "rgba(34,230,255,0)"); c.fillStyle = glow; c.fillRect(p[0] - size * 1.7, p[1] - size * 1.7, size * 3.4, size * 3.4);
      var above = me.to ? 0 : size * 0.72;  // it floats over the device it is at, so that both can be seen
      Wires.spectre(c, p[0], p[1] - above, size * 0.42, CYAN, t, p[2], 1, false);
      if (G.casting) { c.strokeStyle = MINT; c.lineWidth = 3; c.beginPath(); c.arc(p[0], p[1], size * 0.8, t / 120, t / 120 + 4); c.stroke(); }
    }
    c.textAlign = "center"; c.font = "700 15px Oxanium, system-ui, sans-serif"; c.lineJoin = "round";
    floats = floats.filter(function (f) {
      var n = map.byId[f.node], k = (t - f.t) / 1500; if (!n || k >= 1) return false;
      var w = c.measureText(f.text).width / 2 + 6, x = Math.max(w, Math.min(map.W - w, n.px)), y = Math.max(18, n.py - size * 0.8 - (Wires.still ? 0 : k * 30));
      c.globalAlpha = Math.min(1, (1 - k) * 3); c.strokeStyle = "#04050d"; c.lineWidth = 5; c.strokeText(f.text, x, y); c.fillStyle = f.col; c.fillText(f.text, x, y); c.globalAlpha = 1;
      return true;
    });
    c.restore();
  }
  var before = 0;
  requestAnimationFrame(function frame(t) {
    var dt = Math.min(0.1, (t - before) / 1000); before = t;
    if (state === "play" && !document.hidden) tick(dt, t);
    if (hushAt && t > hushAt) { hushAt = 0; $("shout").classList.remove("on"); }
    draw(t);
    requestAnimationFrame(frame);
  });

  // ---- input ----
  canvas.addEventListener("click", function (e) {
    var r = canvas.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top, best = null, reach = Math.max(34, map.icon * 1.1);
    map.nodes.forEach(function (n) { var d = Math.hypot(n.px - x, n.py - y); if (d < reach) { reach = d; best = n.id; } });
    if (best) goTo(best);
  });
  canvas.addEventListener("mousemove", function (e) {
    var r = canvas.getBoundingClientRect(); canvas.style.cursor = state === "play" && map.near(e.clientX - r.left, e.clientY - r.top) ? "pointer" : "";
  });
  function pause(on) {
    if (on && state === "play") { set("paused"); var c = card("Paused", "The ghosts wait as well."); buttons(c, [{ text: "Go on", main: true, go: function () { pause(false); } }, { text: "All nights", go: function () { G = null; map.here = null; $("signs").textContent = ""; quiet(); title(); } }]); }
    else if (!on && state === "paused") { $("curtain").hidden = true; set("play"); }
  }
  $("pause").addEventListener("click", function () { pause(state === "play"); });
  $("sound").addEventListener("click", function () { saved.quiet = !saved.quiet; keep(); showSound(); wakeAudio(); tone([523]); });
  document.addEventListener("visibilitychange", function () { if (document.hidden) pause(true); });
  var ARROWS = { ArrowUp: [0, -1], ArrowDown: [0, 1], ArrowLeft: [-1, 0], ArrowRight: [1, 0], w: [0, -1], s: [0, 1], a: [-1, 0], d: [1, 0] };
  document.addEventListener("keydown", function (e) {
    if (e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|TEXTAREA)$/.test(e.target.tagName)) return;
    if (e.key === "p" || e.key === "Escape") { if (state === "play" || state === "paused") { e.preventDefault(); pause(state === "play"); } return; }
    if (state !== "play") return;
    if (ARROWS[e.key]) { e.preventDefault(); if (!e.repeat) step(ARROWS[e.key][0], ARROWS[e.key][1]); }
    else if (/^[1-9]$/.test(e.key)) { var w = wardsAt(me.at)[e.key - 1]; if (w && !me.to) cast(w.name); }
  });
  showSound(); set("loading"); start();
})();
