# Frontend (dashboard)

Plain HTML, CSS and JavaScript: no build step, no dependencies.

| File | Purpose |
|---|---|
| `index.html` | The live dashboard (feed, service scores, issues, stream and model panel, drawer with fixes) |
| `config.js` | Where the backend API lives (auto-detects the dev setup) |
| `serve.py` | Dev server on http://127.0.0.1:5173 |

```bash
python serve.py            # then open http://127.0.0.1:5173
```

Start the backend first (see the root README). The page also works with no dev server at all: the backend serves this
folder at http://127.0.0.1:8000.
