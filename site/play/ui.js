// The lab terminal page: prompt, history, Tab, the map, challenges. Python runs in ./worker.js.
(function () {
  "use strict";
  function $(id) { return document.getElementById(id); }
  var term = $("term"), out = $("out"), screen = $("screen"), input = $("line"), prompt = $("prompt");
  var status = document.querySelector(".term-status"), bar = document.querySelector(".progress i"), log = $("log"), says = $("says");
  var KEY = "spectre-net-solved", solved = {}, info = null, worker = null, waiting = {}, serial = 0;
  var lab = "office", state = { at: "", prompt: "lab> " }, history = [], back = 0, python = false, busy = true, last = null;
  try { solved = JSON.parse(localStorage.getItem(KEY) || "{}"); } catch (e) { solved = {}; }

  var map = new Wires($("map"), { labels: true, longest: 14000, onframe: entry, onpick: function (name) {
    if (!busy) type([[name, null]]);
  } });
  if (window.SPECTRE_SCENES) map.show(window.SPECTRE_SCENES[0].net);  // something to look at while Python loads

  // ---- printing ----
  function write(text, cls) {
    var p = document.createElement("pre");
    if (cls) p.className = cls;
    else if (!/\S {2,}\S/.test(text)) p.className = "flow";  // no columns to keep, so long lines may wrap
    p.textContent = text;
    out.appendChild(p);
    down();
    return p;
  }
  function echo(text) {
    var p = write("", "echo"), b = document.createElement("b");
    b.textContent = prompt.textContent;
    p.appendChild(b); p.appendChild(document.createTextNode(text));
  }
  function down() { screen.scrollTop = screen.scrollHeight; screen.scrollLeft = 0; }
  function tell(text, kind) { status.firstElementChild.textContent = text; status.setAttribute("data-state", kind); }
  function setBusy(b) { busy = b; term.classList.toggle("busy", b); [].forEach.call($("tries").querySelectorAll("button"), function (x) { x.disabled = b; }); }
  function setPrompt() {
    prompt.textContent = python ? ">>> " : /\s$/.test(state.prompt) ? state.prompt : state.prompt + (state.cisco ? "" : " ");
    $("python").setAttribute("aria-pressed", python);
    input.classList.toggle("quiet", !!state.hidden && !python);  // a password does not show
    map.here = state.at; map.wake();
  }

  // ---- the frames of the last command ----
  function entry(f) {
    var li = document.createElement("li"), b = document.createElement("b"), s = document.createElement("span"), i = document.createElement("i");
    b.textContent = f.kind; b.style.color = Wires.colour(f.kind, f.foe); if (f.foe) li.className = "foe";
    i.textContent = f.from + " \u2192 " + f.to + (f.lost ? " (lost) " : " ");
    s.appendChild(i); s.appendChild(document.createTextNode(f.text));
    li.appendChild(b); li.appendChild(s);
    log.appendChild(li);
    log.scrollTop = log.scrollHeight;
  }
  function watch(a) {
    log.textContent = "";
    $("replay").hidden = !a.frames.length;
    if (!a.frames.length) { map.play([]); says.textContent = "Nothing crossed a cable. Now at " + a.net.now.toFixed(1) + " s."; return; }
    var n = map.play(a.frames);
    says.textContent = a.count.toLocaleString("en") + (a.count === 1 ? " frame" : " frames") + " sent" + (a.count > n + 5 ? ", showing " + n : "") + ". Now at " + a.net.now.toFixed(1) + " s.";
  }
  $("replay").addEventListener("click", function () { if (last) watch(last); });

  // ---- the worker ----
  function ask(msg) {
    return new Promise(function (resolve) { msg.id = ++serial; waiting[msg.id] = resolve; worker.postMessage(msg); });
  }
  function start() {
    setBusy(true); waiting = {};
    tell("Starting...", "loading"); bar.style.width = "4%";
    try { worker = new Worker(new URL("assets/play/worker.js", document.baseURI), { type: "module" }); }
    catch (e) { fail("This browser cannot start the lab terminal. It needs module workers."); return; }
    worker.onerror = function () { fail("Python is not part of this copy of the site. Build it with\n  python scripts/build_site.py --runtime\nand open it through a web server, as docs/website.md shows."); };
    worker.onmessage = function (e) {
      var m = e.data;
      if (m.type === "status") { tell(m.text, "loading"); bar.style.width = m.part * 100 + "%"; }
      else if (m.type === "failed") fail("The lab terminal could not start: " + m.text);
      else if (m.type === "ready") { info = m.info; if (!info.labs.some(function (l) { return l.name === lab; })) lab = info.labs[0].name; bar.style.width = "100%"; labs(); challenges(); open(lab, true); }
      else if (m.type === "file") offer(m.name, m.bytes);
      else if (waiting[m.id]) { var go = waiting[m.id]; delete waiting[m.id]; go(m.type === "words" ? m.words : m); }
    };
  }
  function fail(text) { tell("Not available", "failed"); bar.style.width = "0"; write(text, "err"); setBusy(true); }

  function open(name, first, dare) {
    lab = name; python = false; setBusy(true); tell("Switching " + name + " on...", "loading");
    return ask({ type: "open", lab: name }).then(function (m) {
      if (m.error) { fail(m.error); return; }
      out.textContent = ""; log.textContent = "";
      var about = info.labs.filter(function (l) { return l.name === name; })[0];
      write(about.text + " It has been on for a minute.\nType help for the lab commands, or click a device. Tab completes, the up arrow repeats.\n" + (name === "haunted" ? "Red ghosts are up to no good. Type haunt to see who is here.\n" : ""), "note");
      if (dare) write("Challenge: " + dare.title + "\n" + dare.task + "\n", "dare");
      done(m.answer); says.textContent = "Run a command to send some spectres.";
      labs(); tries(); bar.style.width = "0";
      if (!first || document.activeElement === document.body) input.focus({ preventScroll: true });
      try { window.history.replaceState(null, "", "#" + name); } catch (e) { /* framed */ }
    });
  }
  function done(a) {
    state = a; last = a;
    if (a.clear) out.textContent = "";
    if (a.out) write(a.out);
    map.show(a.net); watch(a); setPrompt();
    (a.files || []).forEach(function (f) { worker.postMessage({ type: "file", name: f }); });
    (a.solved || []).forEach(win);
    if (a.net.lab === "yours") { $("labname").textContent = "your own network"; labs(); }
    tell(a.net.nodes.length + " devices, spectre-net " + info.version, "ready");
    setBusy(false); down();
  }
  function run(line) {
    if (busy) return Promise.resolve();
    var quiet = state.hidden && !python; echo(quiet ? "" : line); if (line.trim() && !quiet) { history.push(line); } back = history.length;
    if (python && line.trim() === "exit") { python = false; setPrompt(); return Promise.resolve(); }
    setBusy(true); tell("Running...", "loading");
    return ask({ type: python ? "python" : "run", line: line }).then(function (m) {
      if (m.error) { write(m.error, "err"); setBusy(false); } else done(m.answer);
    });
  }
  // Types for the visitor: [["pc1", "ping www.office.lab"], ["", "wait 60"]] sits down where each line belongs first.
  function go(where, tried) {
    tried = tried || 0;
    if (state.at === where) return Promise.resolve(!state.hidden);
    if (tried > 20) return Promise.resolve(false);
    var up = !!state.at;
    return run(up ? "exit" : "use " + where).then(function () { return up ? go(where, tried + 1) : state.at === where; });
  }
  function type(steps) {
    python = false; setPrompt();
    return steps.reduce(function (before, step) {
      return before.then(function () { return go(step[0]); }).then(function (there) {
        if (step[1] !== null) return there ? run(step[1]) : null;
        return there ? null : run("look " + step[0]);  // a click on something without a command line
      });
    }, Promise.resolve()).then(function () { input.focus({ preventScroll: true }); });
  }

  function offer(name, bytes) {
    var p = write("", "note"), a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([bytes])); a.download = name; a.textContent = "Download " + name;
    p.appendChild(a); down();
  }

  // ---- typing ----
  function grow() { input.style.height = "auto"; input.style.height = input.scrollHeight + "px"; }
  input.addEventListener("input", grow);
  input.addEventListener("keydown", function (e) {
    var v = input.value;
    if (e.key === "Enter" && !(python && e.shiftKey)) {
      e.preventDefault();
      if (busy) return;
      input.value = ""; grow(); run(v);
    } else if (e.key === "Tab" && !e.shiftKey && v) {
      e.preventDefault();
      if (state.hidden && !python) return;
      if (python) { input.setRangeText("    ", input.selectionStart, input.selectionEnd, "end"); return; }
      if (!busy) ask({ type: "words", line: v }).then(function (words) {
        if (!words.length || input.value !== v) return;
        var stem = v.slice(0, v.length - v.split(" ").pop().length), common = words[0];
        words.forEach(function (w) { while (w.indexOf(common) !== 0) common = common.slice(0, -1); });
        input.value = stem + (words.length === 1 ? words[0] + (/[=\/]$/.test(words[0]) ? "" : " ") : common.length > v.length - stem.length ? common : v.slice(stem.length));
        if (words.length > 1 && input.value === v) { echo(v); write(words.join("  "), "note"); }
      });
    } else if (e.key === "?" && state.cisco && !python && !busy) {  // as on the real thing, ? answers at once
      e.preventDefault(); run(v + "?").then(function () { history.pop(); back = history.length; input.value = v; });
    } else if (e.key === "ArrowUp" && back > 0 && v.lastIndexOf("\n", input.selectionStart - 1) < 0) {
      e.preventDefault(); input.value = history[--back]; grow();
    } else if (e.key === "ArrowDown" && back < history.length && v.indexOf("\n", input.selectionStart) < 0) {
      e.preventDefault(); input.value = history[++back] || ""; grow();
    } else if (e.key === "l" && e.ctrlKey) { e.preventDefault(); out.textContent = ""; }
  });
  screen.addEventListener("click", function () { if (!String(window.getSelection())) input.focus({ preventScroll: true }); });
  $("clear").addEventListener("click", function () { out.textContent = ""; input.focus(); });
  $("restart").addEventListener("click", function () { if (worker) worker.terminate(); out.textContent = ""; start(); });
  $("python").addEventListener("click", function () {
    if (busy) return;
    python = !python;
    if (python && !term.told) { term.told = true; write("Python. The lab is net, and everything from spectrenet is imported. Shift+Enter adds a line, exit goes back.\nTry: net[\"pc1\"].ping(\"" + (lab === "office" ? "www.office.lab" : "10.0.0.1") + "\")", "note"); }
    setPrompt(); input.focus();
  });

  // ---- labs, things to try, challenges ----
  function labs() {
    var box = $("labs"); box.textContent = "";
    info.labs.forEach(function (l) {
      var b = document.createElement("button");
      b.type = "button"; b.className = "pick"; b.textContent = l.name; b.title = l.text;
      b.setAttribute("aria-pressed", l.name === lab && state.at !== undefined && !(last && last.net.lab === "yours"));
      b.addEventListener("click", function () { if (!busy) open(l.name); });
      box.appendChild(b);
    });
  }
  function tries() {
    var box = $("tries"); box.textContent = ""; $("labname").textContent = lab;
    (info.tours[lab] || []).forEach(function (t) {
      var li = document.createElement("li"), b = document.createElement("button");
      b.type = "button"; b.textContent = t[0]; b.disabled = busy;
      b.addEventListener("click", function () {
        if (busy) return;
        if (window.innerWidth < 1000) term.scrollIntoView({ block: "center" }); else document.querySelector(".play-grid").scrollIntoView({ block: "nearest" });
        type(t[1]);
      });
      li.appendChild(b); box.appendChild(li);
    });
  }
  function win(i) {
    var c = info.challenges[i];
    if (solved[c.title]) return;
    solved[c.title] = true;
    try { localStorage.setItem(KEY, JSON.stringify(solved)); } catch (e) { /* private mode */ }
    write("Challenge solved: " + c.title, "win"); challenges();
  }
  function challenges() {
    pile($("challenges"), $("score"), info.challenges.filter(function (c) { return !c.foe; }));
    pile($("ghosts"), $("caught"), info.challenges.filter(function (c) { return c.foe; }));
  }
  function pile(box, score, list) {
    var n = 0, d = Math.min(window.devicePixelRatio || 1, 2);
    box.textContent = "";
    list.forEach(function (c) {
      var li = document.createElement("li"), ok = solved[c.title];
      if (ok) { n += 1; li.className = "solved"; }
      li.innerHTML = '<canvas aria-hidden="true"></canvas><b></b><button type="button" class="small"></button><p></p><details><summary>Hint</summary><span></span></details>';
      li.querySelector("b").textContent = c.title + (ok ? (c.foe ? " (stopped)" : " (solved)") : "");
      li.querySelector("p").textContent = c.task;
      li.querySelector("details span").textContent = c.hint;
      var b = li.querySelector("button"); b.textContent = "Open " + c.lab;
      b.addEventListener("click", function () { if (!busy) { document.querySelector(".play-grid").scrollIntoView({ block: "nearest" }); open(c.lab, false, c); } });
      var cv = li.querySelector("canvas"); cv.width = cv.height = 34 * d;
      var g = cv.getContext("2d"); g.scale(d, d); Wires.spectre(g, 17, 16, 9, ok ? "#5ff5c8" : c.foe ? Wires.colour("", true) : "#6d769a", 0, 0, 1, false);
      box.appendChild(li);
    });
    score.textContent = n + " of " + list.length + (list[0] && list[0].foe ? " stopped" : " solved");
  }

  var asked = location.hash.slice(1);
  if (/^[a-z]+$/.test(asked)) lab = asked;
  window.addEventListener("hashchange", function () {
    var name = location.hash.slice(1);
    if (!busy && info && name !== lab && info.labs.some(function (l) { return l.name === name; })) open(name);
  });
  start();
})();
