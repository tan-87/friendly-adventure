# Memory Forensics GUI

A lightweight, browser-hosted GUI for **Windows memory forensics**, built with Flask and powered by [Volatility 3](https://github.com/volatilityfoundation/volatility3). It gives incident responders, security students, and analysts a friendly front end for running Volatility plugins, exploring process trees, and reviewing results — no terminal required.

![UI layout](UI%20layout.png)

## Features

- **Web-based dashboard** — run forensic plugins from your browser; no Volatility CLI knowledge needed.
- **Dump management** — upload memory dumps (`.raw`, `.dd`, `.img`, `.mem`, `.bin`, `.dump`, `.dmp`), with automatic **SHA-256 hashing**, file size, and modification date shown for every upload.
- **90+ Windows plugins** — organized into categories: OS Info, Processes, Threads, Memory & VAD, Malware Detection, Modules & DLLs, Executables & PE, Network, Registry, File System, Drivers & Kernel, and Services.
- **Interactive process tree** — `windows.pstree` output is rendered as a zoomable, pannable graph with expand/collapse nodes, tooltips, and **suspicious-process highlighting** (e.g. shells spawned under `svchost.exe`/`lsass.exe`, known attack tools).
- **Malware detection helpers** — `windows.malfind` results are parsed into structured rows with a **suspicion score** based on memory protection, hexdump/disassembly presence, and YARA matches.
- **Clean tabular output** — plugin output is parsed into sortable tables instead of raw console text.
- **Self-bootstrapping** — on first run the app clones and installs Volatility 3 automatically if it isn't already present.
- **Docker support** — run the whole thing in a container.

## Requirements

- Python 3.9+ (Python 3.11 used in the Dockerfile)
- `git` on PATH (used to fetch Volatility 3 on first run)
- Flask and Werkzeug (`pip install -r requirements.txt`)

## Quick Start

```bash
git clone https://github.com/tan-87/friendly-adventure.git
cd friendly-adventure
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Then open **http://localhost:5001** in your browser, upload a memory dump, and run a plugin.

### Docker

```bash
docker build -t memory-forensics-gui .
docker run -p 5001:5001 memory-forensics-gui
```

## How it works

1. **Upload** a dump — it is stored in `uploads/` and hashed with SHA-256.
2. **Pick a plugin** from the categorized sidebar (or the plugin explorer).
3. **Run** — the backend invokes Volatility 3, cleans the output, and parses it into a table, graph, or malfind report depending on the plugin.
4. **Review** results in the browser; download raw output when needed.

## Project structure

```
friendly-adventure/
├── app.py                 # Flask app: uploads, plugin execution, API routes
├── parser.py              # Output cleaning + table/CSV/malfind parsing
├── graph.py               # Process-tree graph HTML generation
├── templates/index.html   # Frontend
├── static/main.js         # Plugin catalog + client-side logic
├── requirements.txt
├── Dockerfile
└── uploads/               # Dump storage (git-ignored)
```

## Security notes

- The app is intended for **local, trusted use** during forensic triage. It binds to `0.0.0.0:5001` with Flask debug mode on — do **not** expose it to untrusted networks.
- Uploaded dumps can contain sensitive data from the analyzed machine; `uploads/` is git-ignored to keep them out of version control.
- Only an allow-list of Volatility plugins can be executed.

## License

Released under the [MIT License](LICENSE).
