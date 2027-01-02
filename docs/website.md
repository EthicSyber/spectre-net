# The website

The site at <https://ethicsyber.github.io/spectre-net/> is built from this repository by `scripts/build_site.py`, with the
standard library only. `.github/workflows/site.yml` builds and publishes it after every push to `main` that changes the
site, the docs or the package.

**One-time setup:** in the repository on GitHub, open Settings, then Pages, and under "Build and deployment" set Source to
"GitHub Actions".

## See it on your computer

```bash
python scripts/build_site.py --runtime
python -m http.server 8000 -d _site
```

Then open <http://localhost:8000>. `--runtime` adds Python for the browser, which the lab terminal needs. It is downloaded
once, about 6 MB, checked against its published hash and kept in `.cache/`. Without it everything else still works.

## Where things come from

| Page | Source |
|---|---|
| Home | `site/home.html`, with labs, hardware, sample output and traffic filled in by running the package |
| Lab terminal | `site/play.html` and `site/play/` |
| The night shift | `site/shift.html`, `site/play/shift.js` (the game) and `site/play/shift.py` (the office, wards and nights) |
| Quick start, Linux, Windows and Mac, Save a configuration, DNS and its logs, Signing in, Red ghosts, In a game, Your own names | `docs/*.md` |
| Labs to try, Use it from Python, What behaves like the real thing, What is not modelled, Inside | the sections of `README.md` |
| Library API, Events, Errors, Commands | the code itself, by `scripts/site_reference.py` |

`python scripts/build_site.py --check` builds into a temporary folder and fails on broken links. The tests do the same, and
also play every challenge and suggestion of the lab terminal.

## The other games

`site/arcade.html` and `site/arcade.js` are the page that leads to all three games. What the games share, such as sound and the
cards over the map, is in `site/play/kit.js`. Each has a page, a half in JavaScript that you see, and a half in Python that
holds the network:

* The night shift also has `site/play/warehouse.py`, its second building.
* Cold wire is `site/coldwire.html`, `site/play/coldwire.js` and `site/play/coldwire.py` (the hotel, its faults and cases).
* Storm season is `site/stormy.html`, `site/play/stormy.js` and `site/play/stormy.py` (the villages and the weather).
