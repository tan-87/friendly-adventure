import json
import re


def extract_pid(cell: str):
    match = re.search(r'\d+', str(cell))
    return match.group(0) if match else None


def build_pstree_graph_html(table):
    headers = table.get('headers') or []
    rows    = table.get('rows') or []

    pid_index         = headers.index('PID')           if 'PID'           in headers else -1
    ppid_index        = headers.index('PPID')          if 'PPID'          in headers else -1
    name_index        = headers.index('ImageFileName') if 'ImageFileName' in headers else -1
    threads_index     = headers.index('Threads')       if 'Threads'       in headers else -1
    handles_index     = headers.index('Handles')       if 'Handles'       in headers else -1
    session_index     = headers.index('SessionId')     if 'SessionId'     in headers else -1
    wow64_index       = headers.index('Wow64')         if 'Wow64'         in headers else -1
    create_time_index = headers.index('CreateTime')    if 'CreateTime'    in headers else -1
    exit_time_index   = headers.index('ExitTime')      if 'ExitTime'      in headers else -1
    offset_index      = headers.index('Offset(V)')     if 'Offset(V)'     in headers else -1

    if pid_index == -1 or ppid_index == -1 or name_index == -1:
        return None

    def safe(row, idx):
        if idx == -1 or idx >= len(row):
            return ''
        v = row[idx]
        return str(v) if v is not None else ''

    records = []
    for row in rows:
        pid = extract_pid(safe(row, pid_index))
        if not pid:
            continue
        records.append({
            'pid':         pid,
            'ppid':        extract_pid(safe(row, ppid_index)) or '0',
            'name':        safe(row, name_index) or pid,
            'threads':     safe(row, threads_index),
            'handles':     safe(row, handles_index),
            'session':     safe(row, session_index),
            'wow64':       safe(row, wow64_index),
            'create_time': safe(row, create_time_index),
            'exit_time':   safe(row, exit_time_index),
            'offset':      safe(row, offset_index),
        })

    if not records:
        return None

    data_json = json.dumps(records, ensure_ascii=False).replace('</', '<\\/')

    return f'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Process Tree — Volatility 3</title>
<style>
*, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
html, body {{
    width: 100%; height: 100%;
    font-family: "Segoe UI", -apple-system, system-ui, sans-serif;
    font-size: 13px;
    background: #f0f4f8;
    color: #1e293b;
    overflow: hidden;
}}
#app {{ display: flex; flex-direction: column; height: 100vh; }}

/* ── toolbar ── */
#toolbar {{
    display: flex; align-items: center; gap: 10px;
    padding: 8px 16px;
    background: #fff;
    border-bottom: 1px solid #e2e8f0;
    box-shadow: 0 1px 4px rgba(0,0,0,.06);
    flex-shrink: 0;
}}
.brand {{ font-size: 13px; font-weight: 700; color: #1e293b; }}
.brand-sub {{ font-size: 11px; color: #94a3b8; margin-left: 4px; font-weight: 400; }}
.tb-sep {{ width: 1px; height: 20px; background: #e2e8f0; flex-shrink: 0; }}
.tb-spacer {{ flex: 1; }}
#count-badge {{
    padding: 3px 9px; border-radius: 20px;
    background: #f1f5f9; border: 1px solid #e2e8f0;
    font-size: 11px; color: #64748b; flex-shrink: 0;
}}
.tb-btn {{
    display: inline-flex; align-items: center; gap: 5px;
    padding: 5px 11px; border: 1px solid #e2e8f0; border-radius: 6px;
    background: #fff; font-size: 11px; color: #475569;
    cursor: pointer; transition: background .12s, border-color .12s;
    white-space: nowrap; font-family: inherit;
}}
.tb-btn:hover {{ background: #f8fafc; border-color: #cbd5e1; color: #1e293b; }}
#search-wrap {{
    display: flex; align-items: center; gap: 6px;
    padding: 5px 10px; border: 1px solid #e2e8f0;
    border-radius: 6px; background: #f8fafc;
    transition: border-color .15s;
}}
#search-wrap:focus-within {{ border-color: #93c5fd; }}
#search {{
    border: none; background: none; outline: none;
    font-size: 12px; color: #1e293b; width: 180px;
    font-family: inherit;
}}
#search::placeholder {{ color: #94a3b8; }}

/* ── canvas area ── */
#canvas-wrap {{
    flex: 1; overflow: auto; position: relative; cursor: grab;
    background: #f8fafc;
}}
#canvas-wrap.grabbing {{ cursor: grabbing; }}
#main-canvas {{ display: block; }}

/* ── status bar ── */
#statusbar {{
    display: flex; align-items: center;
    padding: 0 16px; height: 36px;
    background: #fff; border-top: 1px solid #e2e8f0;
    font-size: 11px; color: #64748b;
    flex-shrink: 0; overflow: hidden;
}}
#sb-hint {{ color: #94a3b8; white-space: nowrap; }}
#sb-detail {{ display: none; align-items: center; width: 100%; overflow: hidden; }}
.sb-item {{
    display: flex; align-items: center; gap: 4px;
    white-space: nowrap; padding: 0 12px;
    border-right: 1px solid #f1f5f9;
}}
.sb-item:first-child {{ padding-left: 0; }}
.sb-k {{ color: #94a3b8; margin-right: 2px; }}
.sb-v {{ color: #1e293b; font-family: "Consolas", monospace; font-size: 11px; }}

/* ── tooltip ── */
#tooltip {{
    position: fixed; z-index: 9999; display: none; pointer-events: none;
    max-width: 270px; padding: 10px 14px; border-radius: 8px;
    background: #1e293b; color: #f8fafc;
    font-size: 12px; line-height: 1.65;
    box-shadow: 0 8px 28px rgba(0,0,0,.22);
    border: 1px solid #334155;
}}
.tt-name {{ font-weight: 700; font-size: 13px; color: #fff; margin-bottom: 6px; }}
.tt-row {{ display: flex; gap: 8px; }}
.tt-k {{ color: #94a3b8; min-width: 68px; flex-shrink: 0; }}
.tt-v {{ color: #e2e8f0; font-family: "Consolas", monospace; }}
.tt-hint {{ margin-top: 7px; font-size: 11px; color: #64748b; border-top: 1px solid #334155; padding-top: 6px; }}
</style>
</head>
<body>
<div id="app">

<div id="toolbar">
    <span class="brand">Volatility 3<span class="brand-sub">/ windows.pstree</span></span>
    <div class="tb-sep"></div>
    <span id="count-badge">0 processes</span>
    <div class="tb-spacer"></div>
    <div id="search-wrap">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#94a3b8" stroke-width="2.5">
            <circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/>
        </svg>
        <input id="search" placeholder="search name or PID…" autocomplete="off" spellcheck="false"/>
    </div>
    <button class="tb-btn" id="btn-expand">▼ Expand all</button>
    <button class="tb-btn" id="btn-collapse">▶ Collapse all</button>
    <button class="tb-btn" id="btn-fit">⊡ Fit view</button>
</div>

<div id="canvas-wrap">
    <canvas id="main-canvas"></canvas>
</div>

<div id="statusbar">
    <span id="sb-hint">Click a node to inspect &nbsp;·&nbsp; Drag to pan &nbsp;·&nbsp; Double-click to expand / collapse</span>
    <div id="sb-detail"></div>
</div>
</div>
<div id="tooltip"></div>

<script>
/* ═══════════════════════════════════════════
   DATA
═══════════════════════════════════════════ */
const RAW = {data_json};

/* ═══════════════════════════════════════════
   BUILD TREE — PID / PPID relationship
   Each node's ppid points to its parent's pid.
   No parent found → root node.
═══════════════════════════════════════════ */
function buildTree(raw) {{
    const byPid = new Map();
    raw.forEach(r => byPid.set(r.pid, {{
        ...r,
        children: [],
        _parent: null,
        collapsed: false,
        x: 0, y: 0,
    }}));

    const roots = [];
    byPid.forEach(node => {{
        const parent = byPid.get(node.ppid);
        if (parent && parent !== node) {{
            node._parent = parent;
            parent.children.push(node);
        }} else {{
            roots.push(node);
        }}
    }});

    const sortKids = n => {{
        n.children.sort((a, b) => +a.pid - +b.pid);
        n.children.forEach(sortKids);
    }};
    roots.sort((a, b) => +a.pid - +b.pid);
    roots.forEach(sortKids);
    return {{ roots, byPid }};
}}

const {{ roots, byPid }} = buildTree(RAW);
document.getElementById('count-badge').textContent = byPid.size + ' processes';

/* ═══════════════════════════════════════════
   LAYOUT — centres children under parent
═══════════════════════════════════════════ */
const NODE_W = 160;
const NODE_H = 54;
const H_GAP  = 36;
const V_GAP  = 72;
const PAD    = 60;

function subtreeW(node) {{
    if (node.collapsed || !node.children.length) return NODE_W;
    const total = node.children.reduce((s, c) => s + subtreeW(c), 0)
                + (node.children.length - 1) * H_GAP;
    return Math.max(NODE_W, total);
}}

function layoutNode(node, cx, y) {{
    node.x = cx - NODE_W / 2;
    node.y = y;
    if (node.collapsed || !node.children.length) return;
    const total = node.children.reduce((s, c) => s + subtreeW(c), 0)
                + (node.children.length - 1) * H_GAP;
    let cur = cx - total / 2;
    node.children.forEach(child => {{
        const sw = subtreeW(child);
        layoutNode(child, cur + sw / 2, y + NODE_H + V_GAP);
        cur += sw + H_GAP;
    }});
}}

function doLayout() {{
    let cur = PAD;
    roots.forEach(r => {{
        const sw = subtreeW(r);
        layoutNode(r, cur + sw / 2, PAD);
        cur += sw + H_GAP * 2;
    }});
}}

/* ═══════════════════════════════════════════
   CANVAS SETUP
═══════════════════════════════════════════ */
const wrap   = document.getElementById('canvas-wrap');
const canvas = document.getElementById('main-canvas');
const ctx    = canvas.getContext('2d');
const DPR    = window.devicePixelRatio || 1;

let selectedNode = null;
let searchStr    = '';

function canvasBounds() {{
    let minX=Infinity, minY=Infinity, maxX=-Infinity, maxY=-Infinity;
    byPid.forEach(n => {{
        minX = Math.min(minX, n.x);   minY = Math.min(minY, n.y);
        maxX = Math.max(maxX, n.x+NODE_W); maxY = Math.max(maxY, n.y+NODE_H);
    }});
    return {{ minX, minY, maxX, maxY }};
}}

function resizeCanvas() {{
    const b = canvasBounds();
    const W = Math.max(b.maxX + PAD, wrap.clientWidth);
    const H = Math.max(b.maxY + PAD, wrap.clientHeight);
    canvas.style.width  = W + 'px';
    canvas.style.height = H + 'px';
    canvas.width  = W * DPR;
    canvas.height = H * DPR;
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
}}

/* ── rounded rect path ── */
function roundRect(x, y, w, h, r) {{
    ctx.beginPath();
    ctx.moveTo(x+r, y);
    ctx.lineTo(x+w-r, y);   ctx.arcTo(x+w, y,   x+w, y+r,   r);
    ctx.lineTo(x+w, y+h-r); ctx.arcTo(x+w, y+h, x+w-r, y+h, r);
    ctx.lineTo(x+r, y+h);   ctx.arcTo(x,   y+h, x,   y+h-r, r);
    ctx.lineTo(x, y+r);     ctx.arcTo(x,   y,   x+r, y,     r);
    ctx.closePath();
}}

/* ── draw edges (bezier curves with arrowheads) ── */
function drawEdges(node) {{
    if (node.collapsed) return;
    node.children.forEach(child => {{
        const px = node.x  + NODE_W / 2,  py = node.y  + NODE_H;
        const cx = child.x + NODE_W / 2,  cy = child.y;
        const my = (py + cy) / 2;

        ctx.beginPath();
        ctx.moveTo(px, py);
        ctx.bezierCurveTo(px, my, cx, my, cx, cy);
        ctx.strokeStyle = '#94a3b8';
        ctx.lineWidth   = 1.5;
        ctx.stroke();

        /* arrowhead */
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(cx - 5, cy - 9);
        ctx.lineTo(cx + 5, cy - 9);
        ctx.closePath();
        ctx.fillStyle = '#94a3b8';
        ctx.fill();

        drawEdges(child);
    }});
}}

/* ── draw a single node ── */
function drawNode(node) {{
    const isSel    = node === selectedNode;
    const isExited = node.exit_time && node.exit_time.trim()
                  && node.exit_time.trim() !== 'N/A'
                  && node.exit_time.trim() !== '-';

    /* dim non-matching nodes during search */
    const isDimmed = searchStr &&
        !node.name.toLowerCase().includes(searchStr) &&
        !node.pid.includes(searchStr);

    ctx.globalAlpha = isDimmed ? 0.18 : 1;

    /* selection glow */
    if (isSel) {{
        ctx.shadowColor = 'rgba(59,130,246,0.28)';
        ctx.shadowBlur  = 18; ctx.shadowOffsetY = 4;
    }}

    /* fill */
    roundRect(node.x, node.y, NODE_W, NODE_H, 8);
    ctx.fillStyle = isExited ? '#f1f5f9' : isSel ? '#eff6ff' : '#ffffff';
    ctx.fill();

    ctx.shadowColor = 'transparent'; ctx.shadowBlur = 0; ctx.shadowOffsetY = 0;

    /* border */
    roundRect(node.x, node.y, NODE_W, NODE_H, 8);
    ctx.strokeStyle = isSel ? '#2563eb' : isExited ? '#e2e8f0' : '#bfdbfe';
    ctx.lineWidth   = isSel ? 2 : 1.5;
    ctx.stroke();

    /* highlight ring for search match */
    if (searchStr && (node.name.toLowerCase().includes(searchStr) || node.pid.includes(searchStr))) {{
        roundRect(node.x - 2, node.y - 2, NODE_W + 4, NODE_H + 4, 10);
        ctx.strokeStyle = '#f59e0b';
        ctx.lineWidth   = 2;
        ctx.stroke();
    }}

    /* process name */
    ctx.textAlign    = 'left';
    ctx.textBaseline = 'middle';
    ctx.fillStyle    = isExited ? '#94a3b8' : isSel ? '#1d4ed8' : '#1e293b';
    ctx.font         = '500 12px "Segoe UI", system-ui, sans-serif';
    let label = node.name;
    while (label.length > 3 && ctx.measureText(label).width > NODE_W - 20)
        label = label.slice(0, -4) + '…';
    ctx.fillText(label, node.x + 10, node.y + 17);

    /* PID / child count subtitle */
    ctx.font      = '11px "Consolas", monospace';
    ctx.fillStyle = isExited ? '#cbd5e1' : '#94a3b8';
    const kids = node.children.length;
    ctx.fillText(
        kids ? `PID ${{node.pid}}  ·  ${{kids}} child${{kids > 1 ? 'ren' : ''}}` : `PID ${{node.pid}}`,
        node.x + 10, node.y + 34
    );

    /* expand / collapse dot indicator */
    if (node.children.length) {{
        const bx = node.x + NODE_W / 2, by = node.y + NODE_H - 7;
        ctx.beginPath(); ctx.arc(bx, by, 5, 0, Math.PI * 2);
        ctx.fillStyle   = node.collapsed ? '#3b82f6' : '#e2e8f0';
        ctx.fill();
        ctx.strokeStyle = node.collapsed ? '#1d4ed8' : '#cbd5e1';
        ctx.lineWidth   = 1; ctx.stroke();
        /* inner arrow */
        ctx.beginPath();
        if (node.collapsed) {{
            ctx.moveTo(bx-2.5, by-1.5); ctx.lineTo(bx+2.5, by-1.5); ctx.lineTo(bx, by+2);
        }} else {{
            ctx.moveTo(bx-2.5, by+1.5); ctx.lineTo(bx+2.5, by+1.5); ctx.lineTo(bx, by-2);
        }}
        ctx.closePath();
        ctx.fillStyle = node.collapsed ? '#fff' : '#94a3b8';
        ctx.fill();
    }}

    ctx.globalAlpha = 1;
}}

function drawAllNodes(node) {{
    drawNode(node);
    if (!node.collapsed) node.children.forEach(drawAllNodes);
}}

/* ── subtle dot grid ── */
function drawGrid() {{
    ctx.fillStyle = '#dde3ea';
    const gs = 22;
    for (let gx = 0; gx < canvas.width/DPR; gx += gs)
        for (let gy = 0; gy < canvas.height/DPR; gy += gs) {{
            ctx.beginPath(); ctx.arc(gx, gy, 0.9, 0, Math.PI*2); ctx.fill();
        }}
}}

/* ── RENDER (layout → resize canvas → draw) ── */
function render() {{
    doLayout();
    resizeCanvas();
    ctx.clearRect(0, 0, canvas.width/DPR, canvas.height/DPR);
    drawGrid();
    roots.forEach(drawEdges);
    roots.forEach(drawAllNodes);
}}

/* ═══════════════════════════════════════════
   HIT TEST
═══════════════════════════════════════════ */
function nodeAt(mx, my) {{
    let hit = null;
    function check(n) {{
        if (mx >= n.x && mx <= n.x+NODE_W && my >= n.y && my <= n.y+NODE_H) hit = n;
        if (!n.collapsed) n.children.forEach(check);
    }}
    roots.forEach(check);
    return hit;
}}

/* ═══════════════════════════════════════════
   STATUS BAR
═══════════════════════════════════════════ */
function esc(v) {{
    return String(v ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}}

function setStatus(node) {{
    const hint   = document.getElementById('sb-hint');
    const detail = document.getElementById('sb-detail');
    if (!node) {{
        hint.style.display = ''; detail.style.display = 'none'; return;
    }}
    hint.style.display = 'none'; detail.style.display = 'flex';
    const isExited = node.exit_time && node.exit_time.trim()
                  && node.exit_time.trim() !== 'N/A' && node.exit_time.trim() !== '-';
    const fields = [
        ['Process', node.name], ['PID', node.pid], ['PPID', node.ppid],
        ['Threads', node.threads || '—'], ['Handles', node.handles || '—'],
        ['Session', node.session || '—'], ['WOW64',   node.wow64   || '—'],
        ...(node.create_time ? [['Created', node.create_time]] : []),
        ...(isExited         ? [['Exited',  node.exit_time]]   : []),
        ...(node.offset      ? [['Offset',  node.offset]]      : []),
    ];
    detail.innerHTML = fields.map(([k, v]) =>
        `<span class="sb-item"><span class="sb-k">${{k}}</span><span class="sb-v">${{esc(v)}}</span></span>`
    ).join('');
}}

/* ═══════════════════════════════════════════
   TOOLTIP
═══════════════════════════════════════════ */
const tooltip = document.getElementById('tooltip');

function showTip(node, e) {{
    const isExited = node.exit_time && node.exit_time.trim()
                  && node.exit_time.trim() !== 'N/A' && node.exit_time.trim() !== '-';
    const rows = [
        ['PID', node.pid], ['PPID', node.ppid],
        ['Threads', node.threads || '—'], ['Handles', node.handles || '—'],
        ['Session', node.session || '—'], ['WOW64',   node.wow64   || '—'],
        ...(node.create_time ? [['Created', node.create_time]] : []),
        ...(isExited         ? [['Exited',  node.exit_time]]   : []),
        ...(node.offset      ? [['Offset',  node.offset]]      : []),
    ];
    tooltip.innerHTML =
        `<div class="tt-name">${{esc(node.name)}}</div>` +
        rows.map(([k,v]) =>
            `<div class="tt-row"><span class="tt-k">${{k}}</span><span class="tt-v">${{esc(v)}}</span></div>`
        ).join('') +
        (node.children.length
            ? `<div class="tt-hint">Double-click to ${{node.collapsed ? 'expand ▶' : 'collapse ▼'}}</div>`
            : '');
    tooltip.style.display = 'block';
    moveTip(e);
}}
function moveTip(e) {{
    let x = e.clientX+14, y = e.clientY+14;
    if (x + tooltip.offsetWidth  > window.innerWidth  - 8) x = e.clientX - tooltip.offsetWidth  - 10;
    if (y + tooltip.offsetHeight > window.innerHeight - 8) y = e.clientY - tooltip.offsetHeight - 10;
    tooltip.style.left = x+'px'; tooltip.style.top = y+'px';
}}
function hideTip() {{ tooltip.style.display = 'none'; }}

/* ═══════════════════════════════════════════
   MOUSE EVENTS
═══════════════════════════════════════════ */
let dragStart = null, dragged = false;

canvas.addEventListener('mousedown', e => {{
    if (e.button !== 0) return;
    dragStart = {{ mx:e.clientX, my:e.clientY, sx:wrap.scrollLeft, sy:wrap.scrollTop }};
    dragged = false;
    wrap.classList.add('grabbing');
}});

canvas.addEventListener('mousemove', e => {{
    if (dragStart) {{
        const dx = e.clientX - dragStart.mx, dy = e.clientY - dragStart.my;
        if (Math.abs(dx) > 3 || Math.abs(dy) > 3) dragged = true;
        wrap.scrollLeft = dragStart.sx - dx;
        wrap.scrollTop  = dragStart.sy - dy;
    }}
    const rect = canvas.getBoundingClientRect();
    const node = nodeAt(e.clientX - rect.left, e.clientY - rect.top);
    canvas.style.cursor = node ? 'pointer' : (dragStart ? 'grabbing' : 'grab');
    if (node) showTip(node, e); else hideTip();
}});

canvas.addEventListener('mouseup', e => {{
    wrap.classList.remove('grabbing');
    if (!dragged) {{
        const rect = canvas.getBoundingClientRect();
        const node = nodeAt(e.clientX - rect.left, e.clientY - rect.top);
        selectedNode = node && selectedNode !== node ? node : (node ? null : null);
        if (node) selectedNode = selectedNode === node ? null : node;
        /* simpler: */
        selectedNode = (node && node !== selectedNode) ? node : null;
        setStatus(selectedNode);
        render();
    }}
    dragStart = null; dragged = false;
}});

canvas.addEventListener('dblclick', e => {{
    const rect = canvas.getBoundingClientRect();
    const node = nodeAt(e.clientX - rect.left, e.clientY - rect.top);
    if (node && node.children.length) {{
        node.collapsed = !node.collapsed;
        render();
    }}
}});

canvas.addEventListener('mouseleave', () => {{
    hideTip(); dragStart = null; wrap.classList.remove('grabbing');
}});

/* ═══════════════════════════════════════════
   TOOLBAR BUTTONS
   FIX: after changing collapsed state we must
   call render() which runs doLayout() first so
   node positions are recomputed before the
   canvas is resized and repainted.
═══════════════════════════════════════════ */
document.getElementById('btn-expand').addEventListener('click', () => {{
    byPid.forEach(n => {{ n.collapsed = false; }});
    render();   /* render() calls doLayout() + resizeCanvas() internally */
}});

document.getElementById('btn-collapse').addEventListener('click', () => {{
    byPid.forEach(n => {{ if (n.children.length) n.collapsed = true; }});
    /* always keep the root level visible */
    roots.forEach(r => {{ r.collapsed = false; }});
    render();
}});

document.getElementById('btn-fit').addEventListener('click', () => {{
    /* expand everything then scroll to top-left of content */
    byPid.forEach(n => {{ n.collapsed = false; }});
    render();
    setTimeout(() => {{
        const b = canvasBounds();
        wrap.scrollLeft = Math.max(0, b.minX - PAD);
        wrap.scrollTop  = Math.max(0, b.minY - PAD);
    }}, 0);
}});

/* ═══════════════════════════════════════════
   SEARCH
   - dims non-matching nodes (amber ring on match)
   - expands all ancestors so match is visible
   - scrolls viewport to centre on the first match
═══════════════════════════════════════════ */
document.getElementById('search').addEventListener('input', function () {{
    searchStr = this.value.trim().toLowerCase();

    if (searchStr) {{
        /* 1. expand every ancestor path to matching nodes */
        byPid.forEach(n => {{
            if (n.name.toLowerCase().includes(searchStr) || n.pid.includes(searchStr)) {{
                let p = n._parent;
                while (p) {{ p.collapsed = false; p = p._parent; }}
            }}
        }});

        /* 2. render so layout positions are fresh */
        render();

        /* 3. scroll to the first match */
        let firstMatch = null;
        byPid.forEach(n => {{
            if (!firstMatch &&
                (n.name.toLowerCase().includes(searchStr) || n.pid.includes(searchStr))) {{
                firstMatch = n;
            }}
        }});

        if (firstMatch) {{
            /* centre the matched node in the viewport */
            const targetScrollX = firstMatch.x - wrap.clientWidth  / 2 + NODE_W / 2;
            const targetScrollY = firstMatch.y - wrap.clientHeight / 2 + NODE_H / 2;
            wrap.scrollTo({{
                left: Math.max(0, targetScrollX),
                top:  Math.max(0, targetScrollY),
                behavior: 'smooth',
            }});
        }}

        const vis = [...byPid.values()].filter(n =>
            n.name.toLowerCase().includes(searchStr) || n.pid.includes(searchStr)
        ).length;
        document.getElementById('count-badge').textContent = `${{vis}} / ${{byPid.size}} processes`;
    }} else {{
        /* cleared — just redraw without scroll jump */
        render();
        document.getElementById('count-badge').textContent = `${{byPid.size}} processes`;
    }}
}});

/* ═══════════════════════════════════════════
   INIT
═══════════════════════════════════════════ */
render();
</script>
</body>
</html>'''