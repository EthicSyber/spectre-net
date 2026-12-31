// What the games share: the worker with the simulator in it, sound, cards over the map, and what is remembered.
//   var kit = Kit("shift", {version: 2, saved: {...}, ready: function (info) {...}});   kit.call("cast", "sw1", "seal").then(...)
(function () {
  "use strict";
  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }

  window.Kit = function (name, o) {
    var KEY = "spectre-net-" + name, root = $("main"), worker = null, waiting = {}, serial = 0, audio = null, hush = 0;
    var kit = { el: el, $: $, saved: o.saved, state: "loading", failed: false };
    try { Object.assign(kit.saved, JSON.parse(localStorage.getItem(KEY) || "{}")); } catch (e) { /* private mode */ }
    var sounds = { quiet: !!kit.saved.quiet };
    try { sounds.quiet = localStorage.getItem("spectre-net-quiet") === null ? sounds.quiet : localStorage.getItem("spectre-net-quiet") === "1"; } catch (e) { /* private mode */ }
    kit.keep = function () { try { localStorage.setItem(KEY, JSON.stringify(kit.saved)); } catch (e) { /* private mode */ } };
    kit.set = function (s) { kit.state = s; root.setAttribute("data-state", s); };

    // ---- the worker ----
    kit.call = function (what) {
      var args = [].slice.call(arguments, 1), id = ++serial;
      return new Promise(function (resolve) { waiting[id] = resolve; worker.postMessage({ type: "call", id: id, what: what, args: args }); });
    };
    kit.fail = function (text) {
      kit.failed = true; kit.set("failed");
      var c = $("card"); c.textContent = ""; $("curtain").hidden = false;
      c.appendChild(el("h2", "", "The wires went quiet")); c.appendChild(el("p", "err", text));
    };
    function start() {
      try { worker = new Worker(new URL("assets/play/worker.js", document.baseURI), { type: "module", name: name }); }
      catch (e) { kit.fail("This browser cannot start the game. It needs module workers."); return; }
      worker.onerror = function () { kit.fail("Python is not part of this copy of the site. Build it with python scripts/build_site.py --runtime, and open it through a web server, as docs/website.md shows."); };
      worker.onmessage = function (e) {
        var m = e.data;
        if (m.type === "status") { if ($("wait")) { $("wait").textContent = m.text; $("bar").style.width = m.part * 100 + "%"; } }
        else if (m.type === "failed") kit.fail("The game could not start: " + m.text);
        else if (m.type === "ready") o.ready(m.info);
        else if (waiting[m.id]) {
          var go = waiting[m.id]; delete waiting[m.id];
          if (m.error) { if (window.console) console.error(m.error); kit.fail("Something went wrong inside the simulator. Reload the page to start again."); }
          else go(m.answer);
        }
      };
    }

    // ---- sound: a few short notes, made here ----
    kit.tone = function (notes, kind, loud) {
      if (sounds.quiet || !audio) return;
      notes.forEach(function (n, i) {
        var s = audio.createOscillator(), g = audio.createGain(), t = audio.currentTime + i * 0.085;
        s.type = kind || "triangle"; s.frequency.value = n;
        g.gain.setValueAtTime(0, t); g.gain.linearRampToValueAtTime(loud || 0.07, t + 0.012); g.gain.exponentialRampToValueAtTime(0.0008, t + 0.26);
        s.connect(g); g.connect(audio.destination); s.start(t); s.stop(t + 0.28);
      });
    };
    kit.thunder = function () {
      if (sounds.quiet || !audio) return;
      var n = audio.sampleRate * 1.2 | 0, buffer = audio.createBuffer(1, n, audio.sampleRate), d = buffer.getChannelData(0), low = 0;
      for (var i = 0; i < n; i++) { low += (Math.random() * 2 - 1 - low) * 0.06; d[i] = low * 2.2 * Math.pow(1 - i / n, 2); }
      var s = audio.createBufferSource(), g = audio.createGain(); g.gain.value = 0.3; s.buffer = buffer; s.connect(g); g.connect(audio.destination); s.start();
    };
    kit.wake = function () {
      var A = window.AudioContext || window.webkitAudioContext;
      if (!audio && A) { try { audio = new A(); } catch (e) { return; } }
      if (audio && audio.state === "suspended") audio.resume();
    };
    function showSound() { $("sound").setAttribute("aria-pressed", !sounds.quiet); $("sound").textContent = sounds.quiet ? "Sound off" : "Sound on"; }
    $("sound").addEventListener("click", function () {
      sounds.quiet = !sounds.quiet; try { localStorage.setItem("spectre-net-quiet", sounds.quiet ? "1" : "0"); } catch (e) { /* private mode */ }
      showSound(); kit.wake(); kit.tone([523]);
    });
    showSound();

    // ---- cards over the map, and a line at its foot ----
    kit.card = function (heading, text) {
      var c = $("card"), h = el("h2", "", heading); c.textContent = ""; $("curtain").hidden = false; $("curtain").scrollTop = 0;
      h.id = "card-title"; c.appendChild(h);
      [].concat(text || []).forEach(function (t) { c.appendChild(el("p", "", t)); });
      return c;
    };
    kit.open = function () { $("curtain").hidden = true; };
    kit.buttons = function (c, list) {
      var row = el("div", "night-pick"), first = null;
      list.forEach(function (b) {
        var x = el("button", "btn" + (b.main ? " btn-primary" : ""), b.text); x.type = "button"; x.disabled = !!b.off; if (b.title) x.title = b.title;
        x.addEventListener("click", function () { kit.wake(); b.go(); });
        row.appendChild(x); if (b.main) first = x;
      });
      c.appendChild(row); if (first) first.focus({ preventScroll: true });
    };
    kit.ghosts = function (c, items) {
      var ul = el("ul", "meet"), d = Math.min(window.devicePixelRatio || 1, 2);
      items.forEach(function (i) {
        var li = el("li", i.bad ? "through" : ""), cv = el("canvas"), b = el("b", "", i.title + " "), s = el("span", "", i.text + " ");
        cv.width = cv.height = 44 * d; var g = cv.getContext("2d"); g.scale(d, d); Wires.spectre(g, 22, 21, 11, i.colour || "#ff3d4f", 0, 0, 1, false);
        b.appendChild(el("small", "", i.small || "")); s.appendChild(el("em", "", i.note || ""));
        li.appendChild(cv); li.appendChild(b); li.appendChild(s); ul.appendChild(li);
      });
      c.appendChild(ul);
    };
    kit.shout = function (text, kind) { var s = $("shout"); s.textContent = text; s.className = "shout on " + (kind || ""); hush = performance.now() + 2600 + text.length * 22; };

    // ---- words that float up from a device, and the loop that draws ----
    kit.floats = [];
    kit.float = function (node, text, col) { kit.floats.push({ node: node, text: text, col: col, t: performance.now() }); };
    kit.drawFloats = function (map, t) {
      var c = map.c; c.textAlign = "center"; c.font = "700 15px Oxanium, system-ui, sans-serif"; c.lineJoin = "round";
      kit.floats = kit.floats.filter(function (f) {
        var n = map.byId[f.node], k = (t - f.t) / 1500; if (!n || k >= 1) return false;
        var w = c.measureText(f.text).width / 2 + 6, x = Math.max(w, Math.min(map.W - w, n.px)), y = Math.max(18, n.py - map.icon * 0.8 - (Wires.still ? 0 : k * 30));
        c.globalAlpha = Math.min(1, (1 - k) * 3); c.strokeStyle = "#04050d"; c.lineWidth = 5; c.strokeText(f.text, x, y); c.fillStyle = f.col; c.fillText(f.text, x, y); c.globalAlpha = 1;
        return true;
      });
    };
    kit.loop = function (draw) {
      var before = 0;
      requestAnimationFrame(function frame(t) {
        var dt = Math.min(0.1, (t - before) / 1000); before = t;
        if (hush && t > hush) { hush = 0; $("shout").classList.remove("on"); }
        draw(dt, t); requestAnimationFrame(frame);
      });
    };
    kit.fly = function (map, frames, longest) { map.o.longest = longest; map.lasts = 0; map.play(frames, null, true); return Wires.still ? 300 : Math.min(longest, map.lasts || 0); };
    kit.set("loading"); start();
    return kit;
  };
})();
