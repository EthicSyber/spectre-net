// spectre-net site: copy buttons, docs menu, section tracking and search.
(function () {
  "use strict";

  // ---- copy buttons ----
  document.addEventListener("click", function (e) {
    var btn = e.target.closest && e.target.closest(".copy");
    if (!btn) return;
    var text = btn.getAttribute("data-copy");
    if (text === null) {
      var code = btn.closest(".code").querySelector("pre code");
      text = code ? code.innerText : "";
    }
    var done = function () {
      btn.classList.add("done");
      btn.textContent = "Copied";
      setTimeout(function () { btn.classList.remove("done"); btn.textContent = "Copy"; }, 1400);
    };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, function () {});
    } else {
      var ta = document.createElement("textarea");
      ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta); ta.select();
      try { document.execCommand("copy"); done(); } catch (err) { /* nothing to do */ }
      document.body.removeChild(ta);
    }
  });

  // ---- docs menu on small screens ----
  var toggle = document.querySelector(".menu-toggle");
  var scrim = document.querySelector(".scrim");
  function setNav(open) {
    document.body.classList.toggle("nav-open", open);
    if (toggle) toggle.setAttribute("aria-expanded", open ? "true" : "false");
    if (scrim) scrim.hidden = !open;
  }
  if (toggle) toggle.addEventListener("click", function () { setNav(!document.body.classList.contains("nav-open")); });
  if (scrim) scrim.addEventListener("click", function () { setNav(false); });

  // ---- highlight the section being read ----
  var tocLinks = Array.prototype.slice.call(document.querySelectorAll(".toc a"));
  if (tocLinks.length && "IntersectionObserver" in window) {
    var byId = {};
    tocLinks.forEach(function (a) { byId[decodeURIComponent(a.hash.slice(1))] = a; });
    var current = null;
    var obs = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (en.isIntersecting && byId[en.target.id]) {
          if (current) current.classList.remove("active");
          current = byId[en.target.id];
          current.classList.add("active");
        }
      });
    }, { rootMargin: "-70px 0px -70% 0px" });
    Object.keys(byId).forEach(function (id) {
      var el = document.getElementById(id);
      if (el) obs.observe(el);
    });
  }

  // ---- search ----
  var dlg = document.querySelector(".search");
  var input = dlg && dlg.querySelector("input");
  var list = dlg && dlg.querySelector(".search-results");
  var sel = -1;
  function esc(s) { return s.replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); }
  function openSearch() {
    if (!dlg) return;
    dlg.hidden = false; input.value = ""; list.innerHTML = ""; sel = -1;
    setTimeout(function () { input.focus(); }, 0);
  }
  function closeSearch() { if (dlg) dlg.hidden = true; }
  function score(item, terms) {
    var t = item.t.toLowerCase(), x = (item.x || "").toLowerCase(), p = item.p.toLowerCase(), s = 0;
    for (var i = 0; i < terms.length; i++) {
      var w = terms[i];
      if (t === w) s += 12;
      else if (t.indexOf(w) === 0) s += 8;
      else if (t.indexOf(w) >= 0) s += 5;
      else if (p.indexOf(w) >= 0) s += 1;
      else if (x.indexOf(w) >= 0) s += 2;
      else return 0;
    }
    return s;
  }
  function render() {
    var q = input.value.trim().toLowerCase();
    sel = -1;
    if (!q) { list.innerHTML = ""; return; }
    var terms = q.split(/\s+/), hits = [];
    (window.SPECTRE_SEARCH || []).forEach(function (item) {
      var s = score(item, terms);
      if (s) hits.push([s, item]);
    });
    hits.sort(function (a, b) { return b[0] - a[0]; });
    if (!hits.length) { list.innerHTML = '<li class="sr-none">Nothing here answers to "' + esc(q) + '".</li>'; return; }
    list.innerHTML = hits.slice(0, 30).map(function (h) {
      var it = h[1];
      return '<li><a href="' + esc(it.u) + '"><span class="sr-page">' + esc(it.p) + '</span><span class="sr-title">' +
        esc(it.t) + '</span>' + (it.x ? '<span class="sr-text">' + esc(it.x) + '</span>' : "") + "</a></li>";
    }).join("");
  }
  function move(d) {
    var links = list.querySelectorAll("a");
    if (!links.length) return;
    if (sel >= 0) links[sel].classList.remove("sel");
    sel = (sel + d + links.length) % links.length;
    links[sel].classList.add("sel");
    links[sel].scrollIntoView({ block: "nearest" });
  }
  if (dlg) {
    input.addEventListener("input", render);
    input.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown") { e.preventDefault(); move(1); }
      else if (e.key === "ArrowUp") { e.preventDefault(); move(-1); }
      else if (e.key === "Enter") {
        var links = list.querySelectorAll("a");
        var target = links[sel >= 0 ? sel : 0];
        if (target) { closeSearch(); window.location.href = target.href; }
      }
    });
    dlg.addEventListener("click", function (e) {
      if (e.target === dlg) closeSearch();
      if (e.target.closest("a")) closeSearch();
    });
  }
  document.querySelectorAll(".search-open").forEach(function (b) { b.addEventListener("click", openSearch); });
  document.addEventListener("keydown", function (e) {
    var typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
    if ((e.key === "/" && !typing) || (e.key.toLowerCase() === "k" && (e.metaKey || e.ctrlKey))) {
      e.preventDefault(); openSearch();
    } else if (e.key === "Escape") {
      closeSearch(); setNav(false);
    }
  });

})();
