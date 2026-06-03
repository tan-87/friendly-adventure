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
            margin: 0; width: 100%; height: 100%;
            background: #f5f7fa;
            color: #1a202c;
            font-family: 'Segoe UI', -apple-system, system-ui, sans-serif;
            font-size: 13px;
        }}
        
        #app {{
            display: flex; flex-direction: column; height: 100%;
        }}
        
        .header {{
            padding: 16px 20px;
            background: #fff;
            border-bottom: 1px solid #e2e8f0;
            box-shadow: 0 1px 3px rgba(0,0,0,0.05);
            flex-shrink: 0;
        }}
        
        .header h1 {{
            margin: 0 0 6px; font-size: 16px; font-weight: 600;
        }}
        
        .header p {{
            margin: 0; font-size: 12px; color: #718096;
        }}
        
        .container {{
            flex: 1; overflow: auto; padding: 16px;
        }}
        
        .tree {{
            background: #fff;
            border-radius: 8px;
            border: 1px solid #e2e8f0;
            overflow: hidden;
        }}
        
        .tree-node {{
            border-bottom: 1px solid #f0f3f6;
            transition: background 0.15s;
        }}
        
        .tree-node:hover {{
            background: #fafbfc;
        }}
        
        .tree-node:last-child {{
            border-bottom: none;
        }}
        
        .tree-row {{
            display: flex;
            align-items: center;
            padding: 12px 16px;
            cursor: pointer;
            user-select: none;
            gap: 8px;
        }}
        
        .tree-row.selected {{
            background: #edf2f7;
            border-left: 3px solid #2563eb;
            padding-left: 13px;
        }}
        
        .toggle {{
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 20px;
            height: 20px;
            font-size: 12px;
            color: #718096;
            flex-shrink: 0;
            cursor: pointer;
            transition: transform 0.2s;
        }}
        
        .toggle.collapsed {{
            transform: rotate(-90deg);
        }}
        
        .toggle.empty {{
            visibility: hidden;
        }}
        
        .indent {{
            display: inline-block;
            width: 20px;
            flex-shrink: 0;
        }}
        
        .node-label {{
            flex: 1;
            display: flex;
            align-items: center;
            gap: 12px;
            min-width: 0;
        }}
        
        .node-icon {{
            width: 18px;
            height: 18px;
            border-radius: 4px;
            background: #e2e8f0;
            flex-shrink: 0;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 10px;
            font-weight: 600;
            color: #4a5568;
        }}
        
        .node-info {{
            flex: 1;
            min-width: 0;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        
        .node-name {{
            font-weight: 500;
            color: #2d3748;
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }}
        
        .node-pid {{
            font-size: 11px;
            color: #718096;
            margin-left: 12px;
            flex-shrink: 0;
        }}
        
        .node-suspicious {{
            background: #fed7aa !important;
        }}
        
        .node-suspicious-strong {{
            background: #fecaca !important;
        }}
        
        .badge {{
            display: inline-flex;
            align-items: center;
            justify-content: center;
            min-width: 24px;
            height: 20px;
            padding: 0 6px;
            border-radius: 4px;
            background: #edf2f7;
            color: #4a5568;
            font-size: 11px;
            font-weight: 600;
            flex-shrink: 0;
            margin-left: 8px;
        }}
        
        .children {{
            max-height: 9999px;
            overflow: hidden;
            transition: max-height 0.2s ease;
        }}
        
        .children.collapsed {{
            max-height: 0;
        }}
        
        #tooltip {{
            position: fixed;
            z-index: 1000;
            display: none;
            pointer-events: none;
            max-width: 320px;
            padding: 10px 13px;
            border-radius: 8px;
            background: rgba(26, 32, 44, 0.96);
            color: #f7fafc;
            font-size: 12px;
            line-height: 1.5;
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.2);
        }}
    </style>
</head>
<body>
<div id="app">
    <div class="header">
        <h1>Process Tree</h1>
        <p>Click the arrow to expand/collapse branches. Hover for details.</p>
    </div>
    <div class="container">
        <div class="tree" id="tree"></div>
    </div>
</div>
<div id="tooltip"></div>

<script>
const RAW = {data_json};

const KNOWN_BAD = new Set(['cmd.exe','powershell.exe','wscript.exe','cscript.exe',
    'mshta.exe','rundll32.exe','regsvr32.exe','certutil.exe','bitsadmin.exe',
    'wmic.exe','nc.exe','ncat.exe','mimikatz.exe','procdump.exe','psexec.exe']);

const SUSPICIOUS_PARENTS = {{
    'svchost.exe' : new Set(['cmd.exe','powershell.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe']),
    'services.exe': new Set(['cmd.exe','powershell.exe','wscript.exe','cscript.exe']),
    'winlogon.exe': new Set(['cmd.exe','powershell.exe','wscript.exe','cscript.exe']),
    'lsass.exe'   : new Set(['cmd.exe','powershell.exe','wscript.exe']),
}};

function esc(v) {{
    return String(v ?? '')
        .replace(/&/g,'&amp;').replace(/</g,'&lt;')
        .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}}

function buildTree(raw) {{
    const byId = new Map();
    for (const r of raw) {{
        byId.set(String(r.pid), {{
            pid: String(r.pid),
            ppid: String(r.ppid||'0'),
            name: String(r.name||r.pid),
            create_time: String(r.create_time||''),
            children: [],
            expanded: true,
            _parent: null,
        }});
    }}
    const roots = [];
    for (const n of byId.values()) {{
        const p = byId.get(n.ppid);
        if (p && p !== n && n.ppid !== '0') {{
            n._parent = p;
            p.children.push(n);
        }} else {{
            roots.push(n);
        }}
    }}
    const sort = n => {{ n.children.sort((a,b)=>Number(a.pid)-Number(b.pid)); n.children.forEach(sort); }};
    roots.sort((a,b)=>Number(a.pid)-Number(b.pid));
    roots.forEach(sort);
    return roots;
}}

function suspClass(node) {{
    const n = node.name.toLowerCase();
    if (KNOWN_BAD.has(n)) return 'node-suspicious-strong';
    const parentName = node._parent ? node._parent.name.toLowerCase() : '';
    const rule = SUSPICIOUS_PARENTS[n];
    if (rule && parentName && !rule.has(parentName)) return 'node-suspicious';
    return '';
}}

const roots = buildTree(RAW);
let selectedPid = null;
const tooltip = document.getElementById('tooltip');

function render() {{
    const tree = document.getElementById('tree');
    tree.innerHTML = '';
    
    function renderNode(node, depth) {{
        const nodeEl = document.createElement('div');
        nodeEl.className = `tree-node ${{suspClass(node)}}`;
        
        const rowEl = document.createElement('div');
        rowEl.className = `tree-row ${{selectedPid === node.pid ? 'selected' : ''}}`;
        rowEl.style.paddingLeft = (16 + depth * 20) + 'px';
        
        // toggle
        const toggleEl = document.createElement('div');
        toggleEl.className = `toggle ${{node.children.length ? (node.expanded ? '' : 'collapsed') : 'empty'}}`;
        toggleEl.textContent = node.children.length ? (node.expanded ? '▼' : '▶') : '';
        toggleEl.addEventListener('click', (e) => {{
            e.stopPropagation();
            node.expanded = !node.expanded;
            render();
        }});
        rowEl.appendChild(toggleEl);
        
        // node label
        const labelEl = document.createElement('div');
        labelEl.className = 'node-label';
        
        const iconEl = document.createElement('div');
        iconEl.className = 'node-icon';
        iconEl.textContent = node.children.length ? '📁' : '⚙️';
        labelEl.appendChild(iconEl);
        
        const infoEl = document.createElement('div');
        infoEl.className = 'node-info';
        
        const nameEl = document.createElement('div');
        nameEl.className = 'node-name';
        nameEl.textContent = node.name;
        infoEl.appendChild(nameEl);
        
        const pidEl = document.createElement('div');
        pidEl.className = 'node-pid';
        pidEl.textContent = `PID ${{node.pid}}`;
        infoEl.appendChild(pidEl);
        
        labelEl.appendChild(infoEl);
        
        if (node.children.length) {{
            const badge = document.createElement('div');
            badge.className = 'badge';
            badge.textContent = node.children.length;
            labelEl.appendChild(badge);
        }}
        
        rowEl.appendChild(labelEl);
        
        // events
        rowEl.addEventListener('click', () => {{
            selectedPid = selectedPid === node.pid ? null : node.pid;
            render();
        }});
        
        rowEl.addEventListener('mouseenter', (e) => {{
            tooltip.innerHTML =
                `<div style="font-weight:600;margin-bottom:6px">${{esc(node.name)}} (PID ${{esc(node.pid)}})</div>`+
                `<div style="font-size:11px;color:#cbd5e1">PPID: ${{esc(node.ppid)}}</div>`+
                (node.create_time ? `<div style="font-size:11px;color:#cbd5e1">Started: ${{esc(node.create_time)}}</div>` : '')+
                (suspClass(node) ? `<div style="color:#fbbf24;margin-top:6px;font-weight:500">⚠️ Suspicious</div>` : '');
            tooltip.style.display = 'block';
            tooltip.style.left = e.clientX + 12 + 'px';
            tooltip.style.top = e.clientY + 12 + 'px';
        }});
        
        rowEl.addEventListener('mousemove', (e) => {{
            tooltip.style.left = e.clientX + 12 + 'px';
            tooltip.style.top = e.clientY + 12 + 'px';
        }});
        
        rowEl.addEventListener('mouseleave', () => {{
            tooltip.style.display = 'none';
        }});
        
        nodeEl.appendChild(rowEl);
        
        // children
        if (node.expanded && node.children.length) {{
            for (const child of node.children) {{
                nodeEl.appendChild(renderNode(child, depth + 1));
            }}
        }}
        
        return nodeEl;
    }}
    
    for (const root of roots) {{
        tree.appendChild(renderNode(root, 0));
    }}
}}

render();
document.addEventListener('click', () => {{ selectedPid = null; render(); }}, {{ capture: true }});
</script>
</body>
</html>'''