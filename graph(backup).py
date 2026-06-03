import json
import re


def extract_pid(cell: str):
    match = re.search(r'\d+', str(cell))
    return match.group(0) if match else None


def build_pstree_graph_html(table):
    headers = table.get('headers') or []
    rows = table.get('rows') or []
    pid_index = headers.index('PID') if 'PID' in headers else -1
    ppid_index = headers.index('PPID') if 'PPID' in headers else -1
    name_index = headers.index('ImageFileName') if 'ImageFileName' in headers else -1
    create_time_index = headers.index('CreateTime') if 'CreateTime' in headers else -1
    if pid_index == -1 or ppid_index == -1 or name_index == -1:
        return None

    records = []
    for row in rows:
        pid = extract_pid(row[pid_index])
        ppid = extract_pid(row[ppid_index])
        if not pid:
            continue
        name = row[name_index] if row[name_index] else pid
        create_time = row[create_time_index] if create_time_index != -1 and create_time_index < len(row) else ''
        records.append({
            'pid': pid,
            'ppid': ppid or '0',
            'name': name,
            'create_time': create_time,
        })

    if not records:
        return None

    data_json = json.dumps(records, ensure_ascii=False).replace('</', '<\\/')

    return f'''<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <style>
        *, *::before, *::after {{ box-sizing: border-box; }}
        html, body {{
            margin: 0; width: 100%; height: 100%; overflow: hidden;
            background:
                radial-gradient(circle at top left, rgba(37,99,235,0.08), transparent 34%),
                radial-gradient(circle at bottom right, rgba(245,158,11,0.08), transparent 28%),
                #eef2f7;
            color: #0f172a;
            font-family: Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
        }}
        #app {{ display: grid; grid-template-rows: auto 1fr; height: 100%; min-height: 0; }}
        .bar {{
            display: flex; align-items: center; justify-content: space-between;
            gap: 12px; padding: 14px 18px;
            background: rgba(255,255,255,0.92);
            border-bottom: 1px solid rgba(148,163,184,0.22);
            box-shadow: 0 4px 16px rgba(15,23,42,0.06); z-index: 2;
        }}
        .bar h1 {{ margin: 0; font-size: 16px; letter-spacing: -0.02em; }}
        .bar p  {{ margin: 3px 0 0; font-size: 12px; color: #64748b; }}
        .hint {{
            display: inline-flex; align-items: center; gap: 8px;
            padding: 7px 12px; border-radius: 999px;
            border: 1px solid #d8dee8; background: #fff;
            color: #475569; font-size: 12px; white-space: nowrap;
        }}
        #shell {{
            position: relative; overflow: auto; cursor: grab;
            background:
                linear-gradient(180deg,rgba(255,255,255,0.45),rgba(248,250,252,0.84)),
                repeating-linear-gradient(0deg,rgba(148,163,184,0.05),rgba(148,163,184,0.05) 1px,transparent 1px,transparent 28px),
                repeating-linear-gradient(90deg,rgba(148,163,184,0.05),rgba(148,163,184,0.05) 1px,transparent 1px,transparent 28px);
        }}
        #shell.dragging {{ cursor: grabbing; user-select: none; }}
        #canvas-wrap {{
            transform-origin: 0 0;
            will-change: transform;
        }}
        svg {{ display: block; overflow: visible; }}

        /* links */
        .link {{ fill:none; stroke:#b8c3d3; stroke-width:1.7px; }}
        .link.hl  {{ stroke:#60a5fa; stroke-width:2.4px; }}

        /* nodes */
        .node {{ cursor: pointer; }}
        .node rect {{
            fill:#eef2f5; stroke:#c6ced8; stroke-width:1.5px;
            rx:12px; transition: fill .15s, stroke .15s;
            filter: drop-shadow(0 4px 10px rgba(15,23,42,0.09));
        }}
        .node:hover rect {{ fill:#f8fafc; stroke:#93a4b7; }}
        .node.selected rect {{ fill:#eff6ff; stroke:#2563eb; stroke-width:2.6px; }}
        .node.suspicious rect {{ fill:#fff4df; stroke:#d97706; }}
        .node.suspicious-strong rect {{ fill:#fff1cf; stroke:#f59e0b; }}

        .lbl-name {{
            font-size:13px; font-weight:700; fill:#111827;
            text-anchor:middle; pointer-events:none;
        }}
        .lbl-pid {{
            font-size:11px; font-weight:600; fill:#475569;
            text-anchor:middle; pointer-events:none;
        }}
        .toggle-icon {{
            font-size:12px; font-weight:800; fill:#64748b; pointer-events:none;
        }}
        .badge-rect {{ fill:rgba(255,255,255,0.95); stroke:#cbd5e1; stroke-width:1px; }}
        .badge-text {{
            fill:#475569; font-size:10px; font-weight:800;
            text-anchor:middle; dominant-baseline:middle; pointer-events:none;
        }}

        /* tooltip */
        #tip {{
            position:fixed; z-index:50; display:none; pointer-events:none;
            max-width:300px; padding:10px 13px; border-radius:12px;
            background:rgba(15,23,42,0.96); color:#f8fafc;
            box-shadow:0 14px 28px rgba(15,23,42,0.25);
            font-size:12px; line-height:1.5;
        }}
    </style>
</head>
<body>
<div id="app">
    <div class="bar">
        <div>
            <h1>Process Tree</h1>
            <p>Click a node to expand / collapse &nbsp;•&nbsp; scroll or pinch to zoom &nbsp;•&nbsp; drag to pan</p>
        </div>
        <div class="hint">▶ / ▼ &nbsp; hover for details</div>
    </div>
    <div id="shell">
        <div id="canvas-wrap">
            <svg id="svg" aria-label="Process tree"></svg>
        </div>
    </div>
</div>
<div id="tip"></div>

<script>
/* ── data ──────────────────────────────────────────────────── */
const RAW = {data_json};

const NODE_W    = 260;
const NODE_H    = 34;
const H_GAP     = 120;  // horizontal gap between siblings
const V_GAP     = 100;  // vertical gap between depth levels
const PAD       = 100;  // canvas padding

/* ── helpers ────────────────────────────────────────────────── */
function esc(v) {{
    return String(v ?? '')
        .replace(/&/g,'&amp;').replace(/</g,'&lt;')
        .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}}

const KNOWN_BAD = new Set(['cmd.exe','powershell.exe','wscript.exe','cscript.exe',
    'mshta.exe','rundll32.exe','regsvr32.exe','certutil.exe','bitsadmin.exe',
    'wmic.exe','nc.exe','ncat.exe','mimikatz.exe','procdump.exe','psexec.exe']);

const SUSPICIOUS_PARENTS = {{
    'svchost.exe' : new Set(['cmd.exe','powershell.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe']),
    'services.exe': new Set(['cmd.exe','powershell.exe','wscript.exe','cscript.exe']),
    'winlogon.exe': new Set(['cmd.exe','powershell.exe','wscript.exe','cscript.exe']),
    'lsass.exe'   : new Set(['cmd.exe','powershell.exe','wscript.exe']),
}};

function suspClass(node) {{
    const n = node.name.toLowerCase();
    if (node.flagged || KNOWN_BAD.has(n)) return 'suspicious-strong';
    const parentName = node._parentRef ? node._parentRef.name.toLowerCase() : '';
    const rule = SUSPICIOUS_PARENTS[n];
    if (rule && parentName && !rule.has(parentName)) return 'suspicious';
    return '';
}}

/* ── build tree ─────────────────────────────────────────────── */
function buildTree(raw) {{
    const byId = new Map();
    for (const r of raw) {{
        byId.set(String(r.pid), {{
            pid: String(r.pid), ppid: String(r.ppid||'0'),
            name: String(r.name||r.pid),
            create_time: String(r.create_time||''),
            children: [], _hidden: null,
            flagged: false, _parentRef: null,
        }});
    }}
    const roots = [];
    for (const n of byId.values()) {{
        const p = byId.get(n.ppid);
        if (p && p !== n && n.ppid !== '0') {{
            n._parentRef = p;
            p.children.push(n);
        }} else {{
            roots.push(n);
        }}
    }}
    const sort = n => {{ n.children.sort((a,b)=>Number(a.pid)-Number(b.pid)); n.children.forEach(sort); }};
    roots.sort((a,b)=>Number(a.pid)-Number(b.pid));
    roots.forEach(sort);
    return {{ pid:'__root__', name:'ROOT', children:roots, _hidden:null, synthetic:true }};
}}

const ROOT = buildTree(RAW);

/* ── layout: leaf-counter post-order ───────────────────────── */
function layout(root) {{
    let leaf = 0;
    const SLOT = NODE_W + H_GAP;
    function assignX(node, depth) {{
        node._depth = depth;
        if (!node.children || node.children.length === 0) {{
            node._x = leaf * SLOT;
            leaf++;
        }} else {{
            node.children.forEach(c => assignX(c, depth+1));
            node._x = (node.children[0]._x + node.children[node.children.length-1]._x) / 2;
        }}
    }}
    assignX(root, 0);
    // collect all visible non-synthetic nodes
    const nodes = [];
    const links = [];
    function collect(node) {{
        if (!node.synthetic) nodes.push(node);
        (node.children||[]).forEach(c => {{
            if (!node.synthetic) links.push({{src:node, tgt:c}});
            collect(c);
        }});
    }}
    collect(root);
    return {{ nodes, links }};
}}

/* ── SVG utils ──────────────────────────────────────────────── */
const SVG_NS = 'http://www.w3.org/2000/svg';
function el(tag, attrs, parent) {{
    const e = document.createElementNS(SVG_NS, tag);
    if (attrs) for (const [k,v] of Object.entries(attrs)) e.setAttribute(k,v);
    if (parent) parent.appendChild(e);
    return e;
}}
function linkPath(x1,y1,x2,y2) {{
    const my = (y1+y2)/2;
    return `M${{x1}},${{y1}} C${{x1}},${{my}} ${{x2}},${{my}} ${{x2}},${{y2}}`;
}}

/* ── state ──────────────────────────────────────────────────── */
let selectedPid = null;

/* ── render ─────────────────────────────────────────────────── */
const svgEl   = document.getElementById('svg');
const wrap    = document.getElementById('canvas-wrap');
const tip     = document.getElementById('tip');
const shell   = document.getElementById('shell');

function countHidden(node) {{
    if (!node._hidden) return 0;
    return node._hidden.length + node._hidden.reduce((s,c)=>s+countHidden(c),0);
}}

function render() {{
    // clear
    while (svgEl.firstChild) svgEl.removeChild(svgEl.firstChild);

    const {{ nodes, links }} = layout(ROOT);

    if (!nodes.length) return;

    let minX=Infinity, maxX=-Infinity, maxDepth=0;
    for (const n of nodes) {{
        minX = Math.min(minX, n._x);
        maxX = Math.max(maxX, n._x);
        maxDepth = Math.max(maxDepth, n._depth);
    }}

    const W = (maxX - minX) + NODE_W + PAD*2;
    const H = (maxDepth+1) * (NODE_H + V_GAP) + PAD*2;
    svgEl.setAttribute('width', W);
    svgEl.setAttribute('height', H);

    const ox = PAD + NODE_W/2 - minX;   // x offset so min node starts at PAD
    const oy = PAD;

    const gLinks = el('g', {{}}, svgEl);
    const gNodes = el('g', {{}}, svgEl);

    // draw links
    for (const {{ src, tgt }} of links) {{
        const x1 = src._x + ox,  y1 = src._depth  * (NODE_H+V_GAP) + NODE_H/2 + oy;
        const x2 = tgt._x + ox,  y2 = tgt._depth  * (NODE_H+V_GAP) + NODE_H/2 + oy;
        const hl = selectedPid && (src.pid===selectedPid || tgt.pid===selectedPid);
        el('path', {{
            class: hl ? 'link hl' : 'link',
            d: linkPath(x1, y1+NODE_H/2, x2, y2-NODE_H/2),
        }}, gLinks);
    }}

    // draw nodes
    for (const node of nodes) {{
        const cx = node._x + ox;
        const cy = node._depth * (NODE_H+V_GAP) + NODE_H/2 + oy;

        const g = el('g', {{ class: `node ${{node.pid===selectedPid?'selected':''}} ${{suspClass(node)}}`.trim() }}, gNodes);

        // rect
        el('rect', {{
            x: cx - NODE_W/2, y: cy - NODE_H/2,
            width: NODE_W, height: NODE_H,
            rx: 12, ry: 12,
        }}, g);

        // toggle arrow
        const hasKids = (node.children&&node.children.length) || node._hidden;
        if (hasKids) {{
            const t = el('text', {{
                class:'toggle-icon',
                x: cx - NODE_W/2 + 14,
                y: cy + 4,
            }}, g);
            t.textContent = node.children && node.children.length ? '▼' : '▶';
        }}

        // process name
        const tName = el('text', {{ class:'lbl-name', x:cx, y:cy-4 }}, g);
        tName.textContent = node.name;

        // pid
        const tPid = el('text', {{ class:'lbl-pid', x:cx, y:cy+11 }}, g);
        tPid.textContent = `PID ${{node.pid}}`;

        // hidden-count badge
        const hc = countHidden(node);
        if (hc > 0) {{
            const label  = `+${{hc}}`;
            const bw     = Math.max(26, label.length*7+12);
            const bx     = cx + NODE_W/2 - bw - 4;
            const by     = cy - NODE_H/2 - 1;
            const bg = el('g', {{ class:'badge' }}, g);
            el('rect', {{ class:'badge-rect', x:bx, y:by, width:bw, height:17, rx:999, ry:999 }}, bg);
            const bt = el('text', {{ class:'badge-text', x:bx+bw/2, y:by+9 }}, bg);
            bt.textContent = label;
        }}

        // events
        g.addEventListener('click', e => {{
            e.stopPropagation();
            selectedPid = node.pid;
            if (node.children && node.children.length) {{
                node._hidden = node.children;
                node.children = null;
            }} else if (node._hidden) {{
                node.children = node._hidden;
                node._hidden = null;
            }}
            render();
        }});
        g.addEventListener('mouseenter', e => {{
            tip.innerHTML =
                `<div style="font-weight:800;font-size:13px;margin-bottom:5px">${{esc(node.name)}} (${{esc(node.pid)}})</div>`+
                `<div><b>PID:</b> ${{esc(node.pid)}}</div>`+
                `<div><b>PPID:</b> ${{esc(node.ppid)}}</div>`+
                `<div><b>Start:</b> ${{esc(node.create_time||'—')}}</div>`+
                (node._parentRef ? `<div><b>Parent:</b> ${{esc(node._parentRef.name)}}</div>` : '')+
                (suspClass(node) ? `<div style="color:#fbbf24;margin-top:4px">⚠ suspicious</div>` : '');
            tip.style.display = 'block';
            moveTip(e);
        }});
        g.addEventListener('mousemove', moveTip);
        g.addEventListener('mouseleave', () => {{ tip.style.display='none'; }});
    }}

    svgEl.addEventListener('click', () => {{ selectedPid=null; render(); }}, {{ once:true }});
}}

function moveTip(e) {{
    tip.style.left = Math.min(window.innerWidth-310, e.clientX+14)+'px';
    tip.style.top  = Math.min(window.innerHeight-120, e.clientY+12)+'px';
}}

/* ── pan & zoom (no D3) ─────────────────────────────────────── */
let tx=0, ty=0, scale=1;
function applyTransform() {{
    wrap.style.transform = `translate(${{tx}}px,${{ty}}px) scale(${{scale}})`;
}}

// wheel zoom
shell.addEventListener('wheel', e => {{
    e.preventDefault();
    const rect   = shell.getBoundingClientRect();
    const mx     = e.clientX - rect.left;
    const my     = e.clientY - rect.top;
    const factor = e.deltaY < 0 ? 1.1 : 0.91;
    const ns     = Math.min(3, Math.max(0.2, scale*factor));
    tx = mx - (mx-tx)*(ns/scale);
    ty = my - (my-ty)*(ns/scale);
    scale = ns;
    applyTransform();
}}, {{ passive:false }});

// drag pan
let dragging=false, dragX=0, dragY=0;
shell.addEventListener('pointerdown', e => {{
    if (e.target.closest('.node')) return;
    dragging=true; dragX=e.clientX-tx; dragY=e.clientY-ty;
    shell.classList.add('dragging');
    shell.setPointerCapture(e.pointerId);
}});
shell.addEventListener('pointermove', e => {{
    if (!dragging) return;
    tx=e.clientX-dragX; ty=e.clientY-dragY;
    applyTransform();
}});
shell.addEventListener('pointerup',   () => {{ dragging=false; shell.classList.remove('dragging'); }});
shell.addEventListener('pointercancel',()=> {{ dragging=false; shell.classList.remove('dragging'); }});

render();
</script>
</body>
</html>'''