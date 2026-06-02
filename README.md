# Memory Forensics GUI

Simple browser-hosted GUI for Windows memory forensics using volatility3 as backend.

Quick start

1. Create a Python virtualenv and install dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
# you may also need system packages for volatility3 per its docs
```

2. Run the app:

```bash
python app.py
```

3. Open http://localhost:5000 in your browser.

Notes
- The server tries to locate a volatility3 CLI (`vol.py` or `volatility3`) or falls back to `python -m volatility3`.
- Only two plugins are exposed: `windows.info` and `windows.pslist`.
- Uploaded dumps are saved to the `uploads/` folder.
