// Draws networks and the spectres in their wires. Used by the landing page and the lab terminal.
//   var view = new Wires(canvas, {labels: true});  view.show(net);  view.play(frames);
// `net` and `frames` come from site/play/play.py, so every spectre on a map is a frame the simulator sent.
(function () {
  "use strict";
  var still = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
  var CYAN = "#22e6ff", VIOLET = "#a78bfa", ICE = "#dff9ff", RED = "#ff3d4f", LOST = "#8f9ac0";
  var COLOURS = {
    ARP: "#b48cff", DNS: "#ff9df5", ICMP: CYAN, ICMP6: CYAN, HTTP: "#ffffff", TCP: "#7cc4ff", UDP: "#7cc4ff",
    DHCP: "#5ff5c8", NDP: "#8f7bff", STP: "#5a6f96", CDP: "#5a6f96", LLDP: "#5a6f96", LACP: "#5a6f96",
    OSPF: "#ffb86b", BGP: "#ffd76b", HSRP: "#e0a3ff", VRRP: "#e0a3ff", GRE: "#d3f58a", SIP: "#5ff5c8",
    RTP: "#9dffb0", CAPWAP: "#8ab4ff", RADIUS: "#d3f58a", TFTP: "#5ff5c8"
  };
  function colour(kind) { return COLOURS[kind] || "#9fb8da"; }
  function rgba(hex, a) {
    var n = parseInt(hex.slice(1), 16);
    return "rgba(" + (n >> 16) + "," + (n >> 8 & 255) + "," + (n & 255) + "," + a + ")";
  }

  Object.assign(COLOURS, {  // encrypted, and dialling in
    ESP: "#4be3b0", WIREGUARD: "#4be3b0", IKE: "#c8f56a", PPPOE: "#7f9cff", PPP: "#7f9cff", HDLC: "#7f9cff",
    NTP: "#9fb8da", SYSLOG: "#ffd76b", SNMP: "#ffd76b", ISCSI: "#9dffb0", NFS: "#9dffb0"
  });

  // ---- device icons: line drawings on a 40 by 40 field centred on 0,0 ----
  function path(c, points, close) {
    c.moveTo(points[0], points[1]);
    for (var i = 2; i < points.length; i += 2) c.lineTo(points[i], points[i + 1]);
    if (close) c.closePath();
  }
  function box(c, x, y, w, h, r) { c.roundRect ? c.roundRect(x, y, w, h, r || 0) : c.rect(x, y, w, h); }
  function arrow(c, x1, y1, x2, y2) {
    var a = Math.atan2(y2 - y1, x2 - x1), s = 3.6;
    path(c, [x1, y1, x2, y2]);
    path(c, [x2 - s * Math.cos(a - 0.6), y2 - s * Math.sin(a - 0.6), x2, y2, x2 - s * Math.cos(a + 0.6), y2 - s * Math.sin(a + 0.6)]);
  }
  function screenOn(c, w, h) { box(c, -w / 2, -15, w, h, 2.5); }
  var ICONS = {
    pc: function (c) { screenOn(c, 32, 22); path(c, [-4, 7, -6, 13]); path(c, [4, 7, 6, 13]); path(c, [-10, 13, 10, 13]); path(c, [-11, 2, 11, 2]); },
    laptop: function (c) { box(c, -13, -12, 26, 17, 2); path(c, [-13, 5, -18, 12, 18, 12, 13, 5]); path(c, [-4, 9, 4, 9]); },
    server: function (c) { box(c, -10, -17, 20, 34, 2.5); [-10, -3, 4].forEach(function (y) { path(c, [-6, y, 2, y]); c.moveTo(6.5, y); c.arc(5.5, y, 1, 0, 7); }); path(c, [-10, 10, 10, 10]); },
    router: function (c) {
      c.moveTo(18, -7); c.ellipse(0, -7, 18, 7.5, 0, 0, Math.PI * 2);
      c.moveTo(-18, -7); c.lineTo(-18, 6); c.ellipse(0, 6, 18, 7.5, 0, Math.PI, 0, true); c.lineTo(18, -7);
      arrow(c, -3, -8.5, -11, -10); arrow(c, 3, -5.5, 11, -4); arrow(c, 9, -11, 3, -8.5); arrow(c, -9, -3, -3, -5.5);
    },
    switch: function (c) { box(c, -17, -13, 34, 26, 3); arrow(c, -11, -6, 5, -6); arrow(c, 11, -1, -5, -1); arrow(c, -11, 4, 5, 4); c.moveTo(-10, 9); c.lineTo(-10, 9.5); path(c, [-5, 9, -5, 9.5]); path(c, [0, 9, 0, 9.5]); path(c, [5, 9, 5, 9.5]); },
    switch3: function (c) { box(c, -17, -15, 34, 30, 3); arrow(c, -3, -3, -10, -10); arrow(c, 3, -3, 10, -10); arrow(c, -3, 3, -10, 10); arrow(c, 3, 3, 10, 10); c.moveTo(3, 0); c.arc(0, 0, 3, 0, 7); },
    hub: function (c) { box(c, -17, -8, 34, 16, 3); arrow(c, -11, 0, 11, 0); [-10, -5, 0, 5, 10].forEach(function (x) { path(c, [x, 5, x, 5.5]); }); },
    converter: function (c) { box(c, -13, -9, 26, 18, 2.5); arrow(c, -8, -3, 0, -3); c.moveTo(1, 3); c.bezierCurveTo(4, -3, 6, 9, 9, 3); },
    injector: function (c) { box(c, -13, -9, 26, 18, 2.5); path(c, [2, -7, -4, 1, 3, 0, -2, 7]); },
    firewall: function (c) { box(c, -17, -13, 34, 26, 1.5); path(c, [-17, -4.5, 17, -4.5]); path(c, [-17, 4.5, 17, 4.5]); path(c, [-6, -13, -6, -4.5]); path(c, [7, -13, 7, -4.5]); path(c, [0, -4.5, 0, 4.5]); path(c, [-11, -4.5, -11, 4.5]); path(c, [11, -4.5, 11, 4.5]); path(c, [-6, 4.5, -6, 13]); path(c, [7, 4.5, 7, 13]); },
    home: function (c) { path(c, [-17, 0, 0, -16, 17, 0]); path(c, [-12, -4, -12, 14, 12, 14, 12, -4]); wave(c, 0, 9, 3); },
    ap: function (c) { box(c, -14, 4, 28, 9, 4); c.moveTo(-6, 8.5); c.lineTo(-5.5, 8.5); path(c, [0, 8.5, 6, 8.5]); wave(c, 0, 0, 3); },
    controller: function (c) { box(c, -17, 0, 34, 13, 2.5); path(c, [-11, 6.5, -10.5, 6.5]); path(c, [-5, 6.5, 10, 6.5]); wave(c, 0, -4, 3); },
    phone: function (c) { box(c, -15, -4, 30, 18, 3); c.moveTo(-16, -7); c.bezierCurveTo(-17, -17, 17, -17, 16, -7); path(c, [-16, -7, -9, -7, -8, -10]); path(c, [16, -7, 9, -7, 8, -10]); [-5, 0, 5].forEach(function (x) { [2, 6, 10].forEach(function (y) { path(c, [x, y, x + 0.4, y]); }); }); },
    smartphone: function (c) { box(c, -8.5, -16, 17, 32, 3.5); path(c, [-2.5, -12.5, 2.5, -12.5]); path(c, [-3, 12.5, 3, 12.5]); },
    printer: function (c) { box(c, -16, -4, 32, 14, 2.5); path(c, [-10, -4, -10, -15, 10, -15, 10, -4]); path(c, [-10, 5, -10, 15, 10, 15, 10, 5]); path(c, [11, 0, 11.4, 0]); },
    camera: function (c) { box(c, -16, -9, 24, 15, 3); path(c, [8, -4, 16, -8, 16, 5, 8, 1]); path(c, [-4, 6, -4, 14]); path(c, [-10, 14, 2, 14]); c.moveTo(-2.5, -1.5); c.arc(-6, -1.5, 3.5, 0, 7); },
    microwave: function (c) { box(c, -18, -11, 36, 23, 2.5); box(c, -14, -7, 21, 15, 1.5); path(c, [12, -5, 12.4, -5]); path(c, [12, 0, 12.4, 0]); path(c, [12, 5, 12.4, 5]); },
    loadbalancer: function (c) { box(c, -17, -13, 34, 26, 3); arrow(c, -12, 0, -3, 0); arrow(c, 0, -2, 11, -8); arrow(c, 1, 0, 12, 0); arrow(c, 0, 2, 11, 8); },
    proxy: function (c) { box(c, -10, -17, 20, 34, 2.5); arrow(c, -6, -6, 6, -6); arrow(c, 6, 1, -6, 1); path(c, [-10, 9, 10, 9]); path(c, [5, 13, 5.4, 13]); },
    storage: function (c) { [-11, 0, 11].forEach(function (y) { c.moveTo(14, y); c.ellipse(0, y, 14, 4.5, 0, 0, Math.PI * (y < 0 ? 2 : 1)); }); path(c, [-14, -11, -14, 11]); path(c, [14, -11, 14, 11]); },
    monitor: function (c) { screenOn(c, 32, 22); path(c, [-12, -3, -6, -3, -3, -10, 1, 2, 4, -4, 12, -4]); path(c, [-10, 13, 10, 13]); path(c, [0, 7, 0, 13]); },
    modem: function (c) { box(c, -15, -3, 30, 13, 3); [-9, -3, 3].forEach(function (x) { path(c, [x, 4, x + 0.4, 4]); }); path(c, [10, -3, 10, -14]); path(c, [-15, 14, -19, 14]); },
    headend: function (c) { box(c, -10, -17, 20, 34, 2.5); [-11, -5, 1, 7].forEach(function (y) { path(c, [-6, y, 6, y]); }); [-6, 0, 6].forEach(function (y) { path(c, [10, y, 17, y * 1.8]); }); },
    tower: function (c) { path(c, [-9, 17, 0, -7, 9, 17]); path(c, [-5.5, 8, 5.5, 8]); path(c, [-3, 1, 3, 1]); path(c, [-5.5, 8, 3, 1]); wave(c, 0, -8, 2); },
    mobilemodem: function (c) { box(c, -14, 2, 28, 12, 3); path(c, [-8, 8, -7.6, 8]); path(c, [-3, 8, -2.6, 8]); path(c, [9, 2, 9, -8]); wave(c, 0, -2, 2); },
    vpn: function (c) { path(c, [0, -17, 14, -12, 14, 1, 8, 11, 0, 17, -8, 11, -14, 1, -14, -12], true); box(c, -5.5, -2, 11, 9, 1.5); c.moveTo(-3.5, -2); c.lineTo(-3.5, -5); c.arc(0, -5, 3.5, Math.PI, 0); c.lineTo(3.5, -2); },
    cloud: function (c) { c.moveTo(-10, 11); c.bezierCurveTo(-21, 11, -21, -3, -11, -3); c.bezierCurveTo(-10, -15, 7, -16, 9, -5); c.bezierCurveTo(20, -6, 21, 11, 10, 11); c.closePath(); },
    internet: function (c) { c.moveTo(17, 0); c.arc(0, 0, 17, 0, 7); c.moveTo(7, 0); c.ellipse(0, 0, 7, 17, 0, 0, 7); path(c, [-17, 0, 17, 0]); path(c, [-14.5, -9, 14.5, -9]); path(c, [-14.5, 9, 14.5, 9]); }
  };
  function wave(c, x, y, n) {
    for (var i = 1; i <= n; i++) { var r = i * 4.6; c.moveTo(x - r * 0.75, y - r * 0.66); c.arc(x, y, r, Math.PI * 1.23, Math.PI * 1.77); }
    c.moveTo(x + 1, y); c.arc(x, y, 1, 0, 7);
  }
  function icon(c, kind, x, y, size, line, glow) {
    c.save();
    c.translate(x, y); c.scale(size / 40, size / 40);
    c.lineJoin = c.lineCap = "round";
    if (glow) { c.beginPath(); (ICONS[kind] || ICONS.hub)(c); c.strokeStyle = rgba(line, 0.16 * glow); c.lineWidth = 6; c.stroke(); }
    c.beginPath(); (ICONS[kind] || ICONS.hub)(c);
    c.strokeStyle = line; c.lineWidth = Math.max(1.5, 1.35 * 40 / size); c.stroke();
    c.restore();
  }

  // ---- a spectre: 1 unit is half its width; it looks where it is going ----
  function body(c, t) {
    c.beginPath();
    c.moveTo(-1, 1.05);
    c.lineTo(-1, -0.1);
    c.bezierCurveTo(-1, -1.45, 1, -1.45, 1, -0.1);
    c.lineTo(1, 1.05);
    for (var i = 0; i < 3; i++) {  // the hem ripples
      var x = 1 - i * 2 / 3, sway = Math.sin(t / 130 + i * 1.7) * 0.13;
      c.quadraticCurveTo(x - 0.17, 1.36 + sway, x - 0.335, 1.03 + sway * 0.5);
      if (i < 2) c.quadraticCurveTo(x - 0.5, 0.78 - sway, x - 2 / 3, 1.05);
      else c.quadraticCurveTo(x - 0.5, 0.78 - sway, -1, 1.05);
    }
    c.closePath();
  }
  function spectre(c, x, y, r, col, t, dir, alpha, dead) {
    c.save();
    c.globalAlpha = alpha;
    c.translate(x, y + Math.sin(t / 260 + x * 0.01) * r * 0.14);
    var halo = c.createRadialGradient(0, 0, 0, 0, 0, r * 2.7);
    halo.addColorStop(0, rgba(col, 0.42)); halo.addColorStop(0.45, rgba(col, 0.13)); halo.addColorStop(1, rgba(col, 0));
    c.fillStyle = halo; c.fillRect(-r * 2.7, -r * 2.7, r * 5.4, r * 5.4);
    c.scale(r, r);
    c.lineJoin = "round";
    body(c, t);
    c.fillStyle = "rgba(4,6,16,.9)"; c.fill();
    c.fillStyle = rgba(col, 0.2); c.fill();
    c.strokeStyle = rgba(col, 0.28); c.lineWidth = 0.5; c.stroke();
    c.strokeStyle = col; c.lineWidth = 0.17; c.stroke();
    c.strokeStyle = c.fillStyle = "#fff";
    var look = dir * 0.17;
    if (dead) {
      c.lineWidth = 0.14; c.beginPath();
      [-0.4, 0.4].forEach(function (e) { path(c, [e - 0.17, -0.3, e + 0.17, 0.04]); path(c, [e + 0.17, -0.3, e - 0.17, 0.04]); });
      c.stroke();
    } else if (col === RED) {  // up to no good
      c.beginPath();
      [-1, 1].forEach(function (s) { path(c, [s * 0.62 + look, -0.42, s * 0.14 + look, -0.1, s * 0.2 + look, 0.08, s * 0.54 + look, 0.04], true); });
      c.fill();
    } else {
      c.beginPath(); c.ellipse(-0.36 + look, -0.13, 0.17, 0.23, 0, 0, 7); c.ellipse(0.36 + look, -0.13, 0.17, 0.23, 0, 0, 7); c.fill();
    }
    c.restore();
  }

  // ---- a network ----
  function Wires(canvas, options) {
    var o = this.o = options || {};
    this.canvas = canvas; this.c = canvas.getContext("2d");
    this.nodes = []; this.links = []; this.walls = []; this.byId = {};
    this.flights = []; this.wander = []; this.pulses = {}; this.speed = 1;
    this.queue = 0; this.visible = true; this.running = false;
    var self = this;
    this.size();
    if (window.ResizeObserver) new ResizeObserver(function () { self.size(); self.wake(); }).observe(canvas.parentNode);
    if (window.IntersectionObserver) new IntersectionObserver(function (e) { self.visible = e[0].isIntersecting; self.wake(); }).observe(canvas);
    document.addEventListener("visibilitychange", function () { self.wake(); });
    if (o.onpick) canvas.addEventListener("click", function (e) {
      var r = canvas.getBoundingClientRect(), n = self.near(e.clientX - r.left, e.clientY - r.top);
      if (n) o.onpick(n.id);
    });
    if (o.onpick) canvas.addEventListener("mousemove", function (e) {
      var r = canvas.getBoundingClientRect(), n = self.near(e.clientX - r.left, e.clientY - r.top);
      canvas.style.cursor = n ? "pointer" : ""; canvas.title = n ? n.id + (n.ip ? ", " + n.ip : "") : "";
    });
  }
  Wires.prototype.near = function (x, y) {
    var reach = this.icon * 0.8;
    return this.nodes.filter(function (n) { return Math.hypot(n.px - x, n.py - y) < reach; })[0];
  };
  Wires.prototype.size = function () {
    var box = this.canvas.parentNode.getBoundingClientRect(), d = Math.min(window.devicePixelRatio || 1, 2);
    this.W = Math.max(1, box.width); this.H = Math.max(1, box.height);
    this.canvas.width = this.W * d; this.canvas.height = this.H * d;
    this.c.setTransform(d, 0, 0, d, 0, 0);
    if (this.o.layout) this.o.layout(this);
    this.place();
  };
  Wires.prototype.place = function () {
    var few = this.nodes.length < 5;
    var size = this.icon = this.o.icon || Math.max(24, Math.min(few ? 64 : 48, this.W / 13, this.H / 7.5));
    var W = this.W, H = this.H, close = 1e9;
    for (var i = 0; i < this.nodes.length; i++) for (var j = 0; j < i; j++)
      close = Math.min(close, Math.hypot((this.nodes[i].x - this.nodes[j].x) / 100 * W * 0.88, (this.nodes[i].y - this.nodes[j].y) / 100 * H * 0.8));
    size = this.icon = Math.max(W < 500 ? 22 : 30, Math.min(size, close - 32));  // neighbours need room for their names
    var side = size * 0.75 + 8, top = size * 0.7, foot = size * 0.6 + (this.o.labels ? 26 : 8);
    this.nodes.forEach(function (n) {
      n.px = side + n.x / 100 * (W - 2 * side);
      n.py = top + n.y / 100 * (H - top - foot);
    });
  };
  Wires.prototype.show = function (net) {
    var old = this.byId, self = this;
    this.byId = {};
    this.nodes = net.nodes; this.walls = net.walls || [];
    this.nodes.forEach(function (n) { self.byId[n.id] = n; });
    var pairs = {};
    this.links = net.links.filter(function (l) { return self.byId[l.a] && self.byId[l.b]; });
    this.links.forEach(function (l) {
      var key = [l.a, l.b].sort().join("|");
      l.k = pairs[key] = (pairs[key] || 0) + 1; l.key = key;
    });
    this.links.forEach(function (l) { l.n = pairs[l.key]; });
    this.place();
    if (net.lab === this.lab) this.nodes.forEach(function (n) {  // something that was carried slides to its new place
      var was = old[n.id];
      if (was && !still && Math.hypot(was.px - n.px, was.py - n.py) > 2) { n.fx = was.px; n.fy = was.py; n.slide = performance.now(); }
    });
    this.lab = net.lab;
    this.wake();
  };
  Wires.prototype.at = function (n, t) {
    if (!n.slide) return [n.px, n.py];
    var k = Math.min(1, (t - n.slide) / 1400);
    if (k >= 1) { n.slide = 0; return [n.px, n.py]; }
    k = k * k * (3 - 2 * k);
    return [n.fx + (n.px - n.fx) * k, n.fy + (n.py - n.fy) * k];
  };
  Wires.prototype.ends = function (l, t) {
    var a = this.at(this.byId[l.a], t), b = this.at(this.byId[l.b], t);
    if (l.n > 1) {
      var off = (l.k - (l.n + 1) / 2) * 12, d = Math.hypot(b[0] - a[0], b[1] - a[1]) || 1;
      var nx = -(b[1] - a[1]) / d * off, ny = (b[0] - a[0]) / d * off;
      a = [a[0] + nx, a[1] + ny]; b = [b[0] + nx, b[1] + ny];
    }
    return [a, b];
  };

  // Sets frames flying in the order they were sent. A frame leaves once whatever caused it has arrived.
  // With `join` they fly beside those already under way. `this.lasts` says how many milliseconds it takes.
  Wires.prototype.play = function (frames, done, join) {
    var hop = 560, beat = 0, last = null, at = {}, free = {}, plan = [], end = 0, self = this;
    frames.forEach(function (f) {
      if (!self.byId[f[1]] || !self.byId[f[2]]) return;
      if (last !== null && f[0] - last > 0.02) { beat = end + 140; at = {}; free = {}; }
      last = f[0];
      var start = Math.max(beat, at[f[1]] || 0), way = f[1] + ">" + f[2];
      if (free[way] > start) start = free[way];
      free[way] = start + 150;
      at[f[2]] = start + hop;
      end = Math.max(end, start + hop);
      plan.push({ from: f[1], to: f[2], kind: f[3], text: f[4], lost: f[5], foe: f[6], start: start });
    });
    var rate = Math.max(1, end / (this.o.longest || 15000)), now = performance.now();
    plan.forEach(function (p) { p.start = now + p.start / rate; p.span = Math.max(150, hop / rate); });
    this.lasts = end / rate;
    this.flights = join ? this.flights.concat(plan) : plan; this.done = done || null;
    if (still) { this.flights = []; plan.forEach(function (p) { if (self.o.onframe) self.o.onframe(p); }); if (done) done(); }
    this.wake();
    return plan.length;
  };
  // Lets n spectres wander from device to device, for scenery.
  Wires.prototype.roam = function (n) {
    var kinds = ["ICMP", "ARP", "ICMP", "DNS", "ARP", "TCP"];
    for (var i = 0; i < n; i++) this.wander.push({ kind: kinds[i % kinds.length], link: null, wait: i * 260 });
    this.wake();
  };
  Wires.prototype.step = function (w, t) {
    var from = w.to || null, choices = this.links.filter(function (l) { return !from || l.a === from || l.b === from; });
    if (choices.length > 1 && w.link) choices = choices.filter(function (l) { return l !== w.link; });
    var l = choices[Math.random() * choices.length | 0];
    if (!l) { w.to = null; return; }
    w.link = l; w.from = from || (Math.random() < 0.5 ? l.a : l.b); w.to = w.from === l.a ? l.b : l.a;
    var e = this.ends(l, t);
    w.start = t; w.span = 700 + Math.hypot(e[1][0] - e[0][0], e[1][1] - e[0][1]) * 9;
  };

  Wires.prototype.wake = function () {
    if (this.running || document.hidden) return;
    this.running = true;
    var self = this;
    requestAnimationFrame(function frame(t) {
      self.draw(t);
      if (self.visible && !document.hidden && !still && (self.flights.length || self.wander.length || self.busy(t))) requestAnimationFrame(frame);
      else self.running = false;
    });
  };
  Wires.prototype.busy = function (t) {
    for (var id in this.pulses) if (t - this.pulses[id].t < 700) return true;
    return this.nodes.some(function (n) { return n.slide; });
  };

  Wires.prototype.draw = function (t) {
    var c = this.c, self = this, size = this.icon;
    c.clearRect(0, 0, this.W, this.H);
    c.lineCap = "round";
    this.walls.forEach(function (w) {
      var side = size * 0.75 + 8, top = size * 0.7, foot = size * 0.6 + 26;
      function X(x) { return side + x / 100 * (self.W - 2 * side); }
      function Y(y) { return top + y / 100 * (self.H - top - foot); }
      c.strokeStyle = "rgba(167,139,250,.3)"; c.lineWidth = 7; c.beginPath(); path(c, [X(w[0]), Y(w[1]), X(w[2]), Y(w[3])]); c.stroke();
      c.fillStyle = "rgba(190,175,255,.75)"; c.font = "12px " + FONT; c.textAlign = "left"; c.fillText(w[4], X(w[0]) + 9, Y(w[1]) + 6);
    });
    this.links.forEach(function (l) {
      var e = self.ends(l, t), a = e[0], b = e[1], air = l.state === "air";
      c.beginPath(); path(c, [a[0], a[1], b[0], b[1]]);
      if (l.state === "down") { c.setLineDash([2, 9]); c.strokeStyle = "rgba(255,110,150,.75)"; c.lineWidth = 2; c.stroke(); c.setLineDash([]); return; }
      if (air) { c.setLineDash([1, 7]); c.strokeStyle = "rgba(167,139,250,.75)"; c.lineWidth = 2; c.stroke(); c.setLineDash([]); return; }
      if (l.state === "blocked") { c.setLineDash([9, 8]); c.strokeStyle = "rgba(167,139,250,.55)"; c.lineWidth = 1.6; c.stroke(); c.setLineDash([]); return; }
      c.strokeStyle = l.tone === "violet" ? "rgba(167,139,250,.14)" : "rgba(34,230,255,.12)"; c.lineWidth = 7; c.stroke();
      c.strokeStyle = l.state === "faulty" ? "#ffb86b" : l.tone === "violet" ? "rgba(167,139,250,.75)" : "rgba(60,205,235,.7)"; c.lineWidth = 1.5; c.stroke();
    });
    // icons sit on a dark patch so that wires end at their edge
    this.nodes.forEach(function (n) {
      var p = self.at(n, t), pulse = self.pulses[n.id], k = pulse ? Math.max(0, 1 - (t - pulse.t) / 700) : 0;
      var line = !n.on ? "#46516e" : n.foe ? RED : n.tone === "violet" || /^(pc|laptop|phone|smartphone|printer|camera)$/.test(n.kind) && !n.tone ? "#b9a5ff" : "#6fe6fb";
      if (!n.dot) {
        c.fillStyle = "#04050d"; c.beginPath(); c.arc(p[0], p[1], size * 0.56, 0, 7); c.fill();
      }
      if (k > 0) {
        c.strokeStyle = rgba(pulse.col, k * 0.8); c.lineWidth = 2; c.beginPath(); c.arc(p[0], p[1], size * (0.6 + (1 - k) * 0.45), 0, 7); c.stroke();
      }
      if (n.dot) { c.fillStyle = line; c.beginPath(); c.arc(p[0], p[1], 3.5, 0, 7); c.fill(); return; }
      icon(c, n.kind, p[0], p[1], size, line, n.on ? 1 + k : 0);
    });
    if (this.o.labels) this.nodes.forEach(function (n) {
      var p = self.at(n, t), y = p[1] + size * 0.5 + 13;
      c.textAlign = "center"; c.font = "600 13px " + FONT; c.lineWidth = 5; c.strokeStyle = "#04050d"; c.lineJoin = "round";
      var name = n.label !== undefined ? n.label : n.on ? n.id : n.id + " (off)"; if (!name) return;
      c.strokeText(name, p[0], y); c.fillStyle = n.id === self.here ? "#fff" : n.on ? "#cfdcf5" : "#7f8aa8"; c.fillText(name, p[0], y);
      if (n.id === self.here) { c.fillStyle = CYAN; c.fillRect(p[0] - 12, y + 5, 24, 2); }
      if (n.ip && self.W > 620 && n.id !== self.here) { c.font = "11px " + FONT; c.strokeText(n.ip.split("/")[0], p[0], y + 14); c.fillStyle = "#8494b8"; c.fillText(n.ip.split("/")[0], p[0], y + 14); }
    });
    if (still) {
      if (this.wander.length) this.links.forEach(function (l, i) { if (i % 3 === 0) { var e = self.ends(l, t); spectre(c, (e[0][0] + e[1][0]) / 2, (e[0][1] + e[1][1]) / 2, size * 0.26, i % 2 ? VIOLET : CYAN, 0, 1, 1); } });
      return;
    }
    this.wander.forEach(function (w) {
      if (w.wait > 0) { w.wait -= 16; return; }
      if (!w.link || t - w.start > w.span || !self.byId[w.to]) { if (w.link) self.pulses[w.to] = { t: t, col: colour(w.kind) }; self.step(w, t); }
      if (w.link) self.fly(w, (t - w.start) / w.span, t, colour(w.kind), self.o.spectre || size * 0.24, false);
    });
    var waiting = [];
    this.flights.forEach(function (f) {
      if (t < f.start) { waiting.push(f); return; }
      var k = (t - f.start) / f.span;
      if (!f.told) { f.told = true; if (self.o.onframe) self.o.onframe(f); }
      if (k >= 1) { if (!f.lost) self.pulses[f.to] = { t: t, col: f.foe ? RED : colour(f.kind) }; return; }
      waiting.push(f);
      var dull = /^(STP|CDP|LLDP|LACP)$/.test(f.kind);
      f.link = f.link || self.links.filter(function (l) { return l.a === f.from && l.b === f.to || l.a === f.to && l.b === f.from; })[0];
      self.fly(f, k, t, f.foe ? RED : colour(f.kind), Math.max(8, size * (f.foe ? 0.32 : dull ? 0.17 : 0.27)), f.lost);
    });
    if (this.flights.length && !waiting.length && this.done) { var d = this.done; this.done = null; this.flights = []; d(); }
    else this.flights = waiting;
  };
  Wires.prototype.fly = function (f, k, t, col, r, lost) {
    var a, b, c = this.c;
    if (f.link) { var e = this.ends(f.link, t), flip = f.link.a !== f.from; a = e[flip ? 1 : 0]; b = e[flip ? 0 : 1]; }
    else { a = this.at(this.byId[f.from], t); b = this.at(this.byId[f.to], t); }
    k = Math.max(0, k);
    var ease = k * k * (3 - 2 * k) * 0.6 + k * 0.4;
    if (lost) ease = Math.min(ease, 0.5);
    var x = a[0] + (b[0] - a[0]) * ease, y = a[1] + (b[1] - a[1]) * ease;
    var alpha = lost ? Math.max(0, 1 - Math.max(0, k - 0.45) * 1.9) : Math.min(1, k * 6, (1 - k) * 6);
    var tail = Math.max(0, ease - 0.34), tx = a[0] + (b[0] - a[0]) * tail, ty = a[1] + (b[1] - a[1]) * tail;
    var g = c.createLinearGradient(tx, ty, x, y);
    g.addColorStop(0, rgba(col, 0)); g.addColorStop(1, rgba(col, 0.9 * alpha));
    c.strokeStyle = g; c.lineWidth = 3; c.beginPath(); path(c, [tx, ty, x, y]); c.stroke();
    spectre(c, x, lost ? y - Math.max(0, k - 0.5) * r * 4 : y, r, lost && col !== RED ? LOST : col, t, Math.abs(b[0] - a[0]) < 8 ? 0 : b[0] > a[0] ? 1 : -1, alpha, lost);
  };
  var FONT = "system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif";

  Wires.colour = function (kind, foe) { return foe ? RED : colour(kind); };
  Wires.icon = icon;
  Wires.spectre = spectre;
  Wires.still = still;
  window.Wires = Wires;
})();
