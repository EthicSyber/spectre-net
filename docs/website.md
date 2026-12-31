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
| Quick start, Red ghosts, In a game | `docs/*.md` |
| Labs to try, Use it from Python, What behaves like the real thing, What is not modelled, Inside | the sections of `README.md` |
| Library API, Events, Errors, Commands | the code itself, by `scripts/site_reference.py` |

`python scripts/build_site.py --check` builds into a temporary folder and fails on broken links. The tests do the same, and
also play every challenge and suggestion of the lab terminal.
