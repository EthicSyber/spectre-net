// The lab terminal's worker: loads Python (WebAssembly) and spectre-net, then runs what the page sends.
// The games use it as well: kit.js starts it under the name of a game, and then talks to that game's own file.
// Everything stays in the browser. The runtime, the package and the labs all come from this site.
import { loadPyodide } from "./runtime/pyodide.mjs";

let P = null, py = null;
const GAMES = { shift: ["warehouse", "shift"], coldwire: ["coldwire"], stormy: ["stormy"] };
const game = GAMES[self.name] ? self.name : "", parts = GAMES[game] || [];
const send = (msg) => postMessage(msg);

const ready = (async () => {
  send({ type: "status", text: "Loading Python...", part: 0.12 });
  py = await loadPyodide({ indexURL: new URL("./runtime/", import.meta.url).href });
  send({ type: "status", text: game ? "Switching the network on..." : "Switching the lab on...", part: 0.75 });
  const [pack, play, ghosts, ...own] = await Promise.all([
    fetch(new URL("./spectrenet.json", import.meta.url)).then((r) => r.json()),
    fetch(new URL("./play.py", import.meta.url)).then((r) => r.text()),
    fetch(new URL("./ghosts.py", import.meta.url)).then((r) => r.text()),
    ...parts.map((name) => fetch(new URL(`./${name}.py`, import.meta.url)).then((r) => r.text())),
  ]);
  const root = "/lib/spectre-lab";
  for (const [name, text] of Object.entries(pack)) {
    py.FS.mkdirTree(`${root}/${name}`.replace(/\/[^/]*$/, ""));
    py.FS.writeFile(`${root}/${name}`, text);
  }
  py.FS.writeFile(`${root}/play.py`, play);
  py.FS.writeFile(`${root}/ghosts.py`, ghosts);
  parts.forEach((name, i) => py.FS.writeFile(`${root}/${name}.py`, own[i]));
  py.runPython(`import sys; sys.path.insert(0, "${root}")`);
  P = py.pyimport(game || "play");
  if (!game) P.home("/home/lab");
  send({ type: "ready", info: JSON.parse(game ? P.about() : P.info()) });
})().catch((err) => send({ type: "failed", text: String((err && err.message) || err) }));

onmessage = async (e) => {
  await ready;
  if (!P) return;
  const m = e.data;
  try {
    if (m.type === "call") { send({ type: "answer", id: m.id, answer: JSON.parse(P[m.what](...m.args)) }); return; }
    if (m.type === "words") { send({ type: "words", id: m.id, words: JSON.parse(P.complete(m.line)) }); return; }
    if (m.type === "file") { send({ type: "file", name: m.name, bytes: py.FS.readFile(`/home/lab/${m.name}`) }); return; }
    const answer = m.type === "open" ? P.open_lab(m.lab) : m.type === "python" ? P.run_python(m.line) : P.run(m.line);
    send({ type: "answer", id: m.id, answer: JSON.parse(answer) });
  } catch (err) {
    send({ type: "answer", id: m.id, error: String((err && err.message) || err) });
  }
};
