import os
import sys
import shutil
import subprocess
import re
import json
import hashlib
import csv
from flask import Flask, request, jsonify, render_template, send_from_directory
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
ALLOWED_EXTENSIONS = {'.raw', '.dd', '.img', '.mem', '.bin', '.dump', '.dmp'}
ALLOWED_PLUGINS = {'windows.info', 'windows.pslist', 'windows.malfind', 'windows.pstree'}
TABLE_PLUGINS = {'windows.pslist', 'windows.pstree'}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER


def allowed_file(filename: str) -> bool:
    _, ext = os.path.splitext(filename.lower())
    return ext in ALLOWED_EXTENSIONS


def file_sha256(filepath: str) -> str:
    digest = hashlib.sha256()
    with open(filepath, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def clean_volatility_output(output: str) -> str:
    filtered_lines = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith('Progress:'):
            continue
        if stripped.startswith('Volatility 3 Framework'):
            continue
        filtered_lines.append(line.rstrip())
    return '\n'.join(filtered_lines).strip()


def parse_table_output(output: str):
    lines = [line.rstrip() for line in output.splitlines() if line.strip()]
    if not lines:
        return None

    candidate_index = None
    headers = None
    for idx, line in enumerate(lines):
        parts = [part.strip() for part in re.split(r'\t+|\s{2,}', line.strip()) if part.strip()]
        if len(parts) >= 2:
            headers = parts
            candidate_index = idx
            break

    if headers is None:
        return None

    rows = []
    for line in lines[candidate_index + 1:]:
        parts = [part.strip() for part in re.split(r'\t+|\s{2,}', line.strip()) if part.strip()]
        if len(parts) < len(headers):
            continue
        if len(parts) > len(headers):
            row = parts[:len(headers) - 1] + ['  '.join(parts[len(headers) - 1:])]
        else:
            row = parts
        rows.append(row)

    if not rows:
        return None

    return {'headers': headers, 'rows': rows}


def parse_csv_table_output(output: str):
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines:
        return None

    reader = csv.reader(lines)
    rows = [row for row in reader if row]
    if len(rows) < 2:
        return None

    headers = [cell.strip() for cell in rows[0]]
    data_rows = []
    for row in rows[1:]:
        cleaned_row = [cell.strip() for cell in row]
        if len(cleaned_row) < len(headers):
            cleaned_row.extend([''] * (len(headers) - len(cleaned_row)))
        elif len(cleaned_row) > len(headers):
            cleaned_row = cleaned_row[:len(headers) - 1] + [', '.join(cleaned_row[len(headers) - 1:]).strip()]
        data_rows.append(cleaned_row)

    if not data_rows:
        return None

    return {'headers': headers, 'rows': data_rows}


def extract_pid(cell: str):
        match = re.search(r'\d+', str(cell))
        return match.group(0) if match else None


def build_pstree_pyvis_html(table):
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
        html, body {{
            margin: 0;
            width: 100%;
            height: 100%;
            overflow: hidden;
            background:
                radial-gradient(circle at top left, rgba(37, 99, 235, 0.08), transparent 34%),
                radial-gradient(circle at bottom right, rgba(245, 158, 11, 0.08), transparent 28%),
                #eef2f7;
            color: #0f172a;
            font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        }}

        #app {{
            display: grid;
            grid-template-rows: auto 1fr;
            height: 100%;
            min-height: 0;
        }}

        .bar {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            padding: 14px 18px;
            background: rgba(255, 255, 255, 0.9);
            border-bottom: 1px solid rgba(148, 163, 184, 0.22);
            box-shadow: 0 10px 24px rgba(15, 23, 42, 0.05);
            z-index: 2;
        }}

        .bar h1 {{
            margin: 0;
            font-size: 16px;
            letter-spacing: -0.02em;
        }}

        .bar p {{
            margin: 4px 0 0;
            font-size: 12px;
            color: #64748b;
        }}

        .hint {{
            display: inline-flex;
            align-items: center;
            gap: 8px;
            padding: 8px 12px;
            border-radius: 999px;
            border: 1px solid #d8dee8;
            background: #fff;
            color: #475569;
            font-size: 12px;
            white-space: nowrap;
        }}

        .shell {{
            position: relative;
            overflow: auto;
            background:
                linear-gradient(180deg, rgba(255, 255, 255, 0.45), rgba(248, 250, 252, 0.84)),
                repeating-linear-gradient(0deg, rgba(148, 163, 184, 0.05), rgba(148, 163, 184, 0.05) 1px, transparent 1px, transparent 26px),
                repeating-linear-gradient(90deg, rgba(148, 163, 184, 0.05), rgba(148, 163, 184, 0.05) 1px, transparent 1px, transparent 26px);
        }}

        svg {{
            display: block;
            min-width: 100%;
            min-height: 100%;
            overflow: visible;
        }}

        .link {{
            fill: none;
            stroke: #b8c3d3;
            stroke-width: 1.7px;
            transition: stroke 160ms ease, stroke-width 160ms ease, opacity 160ms ease;
        }}

        .link.active-link {{
            stroke: #60a5fa;
            stroke-width: 2.3px;
        }}

        .node {{
            cursor: pointer;
            filter: drop-shadow(0 7px 14px rgba(15, 23, 42, 0.08));
        }}

        .node .node-rect {{
            fill: #eef2f5;
            stroke: #c6ced8;
            stroke-width: 1.5px;
            transition: fill 160ms ease, stroke 160ms ease, stroke-width 160ms ease;
        }}

        .node:hover .node-rect {{
            fill: #f8fafc;
            stroke: #93a4b7;
        }}

        .node.selected .node-rect {{
            stroke: #2563eb;
            stroke-width: 2.6px;
            fill: #eff6ff;
        }}

        .node.suspicious .node-rect {{
            fill: #fff4df;
            stroke: #d97706;
        }}

        .node.suspicious-strong .node-rect {{
            fill: #fff1cf;
            stroke: #f59e0b;
        }}

        .node .label-name {{
            font-size: 13px;
            font-weight: 700;
            fill: #111827;
            text-anchor: middle;
            pointer-events: none;
        }}

        .node .label-pid {{
            font-size: 11px;
            font-weight: 600;
            fill: #475569;
            text-anchor: middle;
            pointer-events: none;
        }}

        .node .toggle {{
            font-size: 13px;
            font-weight: 800;
            fill: #334155;
            pointer-events: none;
        }}

        .badge rect {{
            fill: rgba(255, 255, 255, 0.95);
            stroke: #cbd5e1;
            stroke-width: 1px;
        }}

        .badge text {{
            fill: #475569;
            font-size: 10px;
            font-weight: 800;
            text-anchor: middle;
            dominant-baseline: middle;
            pointer-events: none;
        }}
    </style>
</head>
<body>
    <div id="app">
        <div class="bar">
            <div>
                <h1>Process Tree</h1>
                <p>Click a node to expand or collapse only its direct children.</p>
            </div>
            <div class="hint">▶ / ▼ toggles • hover for details • scroll to zoom</div>
        </div>
        <div class="shell" id="shell">
            <svg id="svg" aria-label="Interactive process tree"></svg>
        </div>
    </div>

    <script src="https://d3js.org/d3.v7.min.js"></script>
    <script>
        const records = {data_json};
        const state = {{
            selectedId: null
        }};

        const svg = d3.select('#svg');
        const shell = document.getElementById('shell');
        const rootMargins = {{ top: 48, right: 60, bottom: 50, left: 60 }};
        const nodeWidth = 180;
        const nodeHeight = 30;
        const xGap = 236;
        const yGap = 14;
        const rootGap = 24;

        const knownBad = new Set(['cmd.exe','powershell.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe','certutil.exe','bitsadmin.exe','wmic.exe','nc.exe','ncat.exe','mimikatz.exe','procdump.exe','psexec.exe']);
        const suspiciousParents = {{
            'svchost.exe': new Set(['cmd.exe','powershell.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe']),
            'services.exe': new Set(['cmd.exe','powershell.exe','wscript.exe','cscript.exe']),
            'winlogon.exe': new Set(['cmd.exe','powershell.exe','wscript.exe','cscript.exe']),
            'lsass.exe': new Set(['cmd.exe','powershell.exe','wscript.exe'])
        }};

        const tooltip = document.createElement('div');
        tooltip.style.cssText = 'position:fixed;z-index:40;display:none;pointer-events:none;max-width:320px;padding:10px 12px;border-radius:12px;background:rgba(15,23,42,.96);color:#f8fafc;box-shadow:0 16px 30px rgba(15,23,42,.22);font-size:12px;line-height:1.45;';
        document.body.appendChild(tooltip);

        function esc(v) {{
            return String(v ?? '').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');
        }}

        function parsePid(value) {{
            const match = String(value ?? '').match(/\d+/);
            return match ? match[0] : String(value ?? '').trim();
        }}

        function buildTree(records) {{
            const byId = new Map();
            for (const row of records) {{
                const pid = String(row.pid);
                byId.set(pid, {{
                    id: pid,
                    pid,
                    ppid: String(row.ppid || '0'),
                    name: String(row.name || pid),
                    create_time: String(row.create_time || ''),
                    children: [],
                    _children: null,
                    manualFlagged: false,
                    reviewed: false
                }});
            }}

            const roots = [];
            for (const node of byId.values()) {{
                const parent = byId.get(node.ppid);
                if (parent && parent !== node && node.ppid !== '0') {{
                    parent.children.push(node);
                }} else {{
                    roots.push(node);
                }}
            }}

            const sortRecursively = (node) => {{
                node.children.sort((a, b) => Number(a.pid) - Number(b.pid));
                node.children.forEach(sortRecursively);
            }};
            roots.sort((a, b) => Number(a.pid) - Number(b.pid));
            roots.forEach(sortRecursively);

            return {{
                id: '__root__',
                pid: '__root__',
                name: 'Processes',
                children: roots,
                _children: null,
                synthetic: true,
            }};
        }}

        function collapse(node) {{
            if (node.children && node.children.length) {{
                node._children = node.children;
                node.children = null;
                node._children.forEach(collapse);
            }}
        }}

        function countHidden(node) {{
            if (!node._children) return 0;
            return node._children.length + node._children.reduce((sum, child) => sum + countHidden(child), 0);
        }}

        function countVisible(node) {{
            return node.children ? node.children.length : 0;
        }}

        function getProcessName(node) {{
            return String(node.name || node.pid || 'Unknown');
        }}

        function isSuspicious(node, parent) {{
            if (!node || node.synthetic) return false;
            const name = getProcessName(node).toLowerCase();
            const parentName = parent ? getProcessName(parent).toLowerCase() : '';
            if (node.manualFlagged || knownBad.has(name)) return true;
            const rule = suspiciousParents[name];
            if (rule && parentName && !rule.has(parentName)) return true;
            return false;
        }}

        function suspicionClass(node, parent) {{
            if (!isSuspicious(node, parent)) return '';
            const name = getProcessName(node).toLowerCase();
            if (node.manualFlagged || knownBad.has(name)) return 'suspicious-strong';
            return 'suspicious';
        }}

        function tooltipHtml(node, parent) {{
            const parts = [
                `<div style="font-size:13px;font-weight:800;margin-bottom:6px;">${{esc(getProcessName(node))}} (${{esc(node.pid)}})</div>`,
                `<div><strong>PID:</strong> ${{esc(node.pid)}}</div>`,
                `<div><strong>PPID:</strong> ${{esc(node.ppid || '0')}}</div>`,
                `<div><strong>Start:</strong> ${{esc(node.create_time || '—')}}</div>`,
            ];
            if (parent) parts.push(`<div><strong>Parent:</strong> ${{esc(getProcessName(parent))}}</div>`);
            if (isSuspicious(node, parent)) parts.push(`<div><strong>Flag:</strong> suspicious</div>`);
            return parts.join('');
        }}

        const syntheticRoot = buildTree(records);
        syntheticRoot.children.forEach(collapse);

        const zoomLayer = svg.append('g');
        const canvas = zoomLayer.append('g');

        const zoom = d3.zoom()
            .scaleExtent([0.25, 2.8])
            .on('zoom', (event) => zoomLayer.attr('transform', event.transform));
        svg.call(zoom);

        function toggleNode(d) {{
            if (d.synthetic) return;
            if (d.children) {{
                d._children = d.children;
                d.children = null;
            }} else if (d._children) {{
                d.children = d._children;
                d._children = null;
            }}
            render();
        }}

        function render() {{
            const root = d3.hierarchy(syntheticRoot, d => d.children);
            const tree = d3.tree().nodeSize([yGap, xGap]);
            tree(root);
            root.each(d => d.y = d.depth * xGap);

            const nodes = root.descendants().filter(d => !d.data.synthetic);
            const links = root.links().filter(d => !d.source.data.synthetic && !d.target.data.synthetic);

            let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
            for (const d of nodes) {{
                minX = Math.min(minX, d.x);
                maxX = Math.max(maxX, d.x);
                minY = Math.min(minY, d.y);
                maxY = Math.max(maxY, d.y);
            }}

            const width = Math.max(shell.clientWidth, (maxX - minX) + rootMargins.left + rootMargins.right + nodeWidth);
            const height = Math.max(shell.clientHeight, (maxY - minY) + rootMargins.top + rootMargins.bottom + nodeHeight);
            svg.attr('width', width).attr('height', height).attr('viewBox', `0 0 ${{width}} ${{height}}`);

            canvas.attr('transform', `translate(${{rootMargins.left + nodeWidth / 2 - minX}}, ${{rootMargins.top + nodeHeight / 2}})`);

            const linkGen = d3.linkVertical().x(d => d.x).y(d => d.y);
            canvas.selectAll('path.link')
                .data(links, d => `${{d.source.data.pid}}__${{d.target.data.pid}}`)
                .join('path')
                .attr('class', d => `link ${{state.selectedId && (d.source.data.pid === state.selectedId || d.target.data.pid === state.selectedId) ? 'active-link' : ''}}`)
                .attr('d', d => linkGen({{ source: {{ x: d.source.x + 0, y: d.source.y + 0 }}, target: {{ x: d.target.x + 0, y: d.target.y + 0 }} }}));

            const node = canvas.selectAll('g.node')
                .data(nodes, d => d.data.pid)
                .join(
                    enter => {{
                        const g = enter.append('g').attr('class', 'node').attr('transform', d => `translate(${{d.x}}, ${{d.y}})`);
                        g.append('rect')
                            .attr('class', 'node-rect')
                            .attr('x', -nodeWidth / 2)
                            .attr('y', -nodeHeight / 2)
                            .attr('width', nodeWidth)
                            .attr('height', nodeHeight)
                            .attr('rx', 12)
                            .attr('ry', 12);
                        g.append('text').attr('class', 'toggle').attr('x', -nodeWidth / 2 + 16).attr('y', 4);
                        const label = g.append('text').attr('text-anchor', 'middle').attr('x', 0).attr('y', -2);
                        label.append('tspan').attr('class', 'label-name').attr('x', 0).attr('dy', 0);
                        label.append('tspan').attr('class', 'label-pid').attr('x', 0).attr('dy', 16);
                        const badge = g.append('g').attr('class', 'badge');
                        badge.append('rect').attr('rx', 999).attr('ry', 999);
                        badge.append('text').attr('x', 0).attr('y', 9);
                        g.on('click', (event, d) => {{
                            event.stopPropagation();
                            state.selectedId = d.data.pid;
                            toggleNode(d.data);
                        }})
                         .on('mouseenter', (event, d) => {{
                             const parent = d.parent && !d.parent.data.synthetic ? d.parent.data : null;
                             tooltip.innerHTML = tooltipHtml(d.data, parent);
                             tooltip.style.display = 'block';
                             tooltip.style.left = `${{Math.min(window.innerWidth - 20, event.clientX + 14)}}px`;
                             tooltip.style.top = `${{Math.min(window.innerHeight - 20, event.clientY + 14)}}px`;
                         }})
                         .on('mousemove', (event) => {{
                             tooltip.style.left = `${{Math.min(window.innerWidth - 20, event.clientX + 14)}}px`;
                             tooltip.style.top = `${{Math.min(window.innerHeight - 20, event.clientY + 14)}}px`;
                         }})
                         .on('mouseleave', () => {{ tooltip.style.display = 'none'; }})
                         .on('contextmenu', (event, d) => {{
                             event.preventDefault();
                             state.selectedId = d.data.pid;
                             render();
                         }});
                        return g;
                    }},
                    update => update,
                    exit => exit.remove()
                )
                .attr('class', d => {{
                    const parent = d.parent && !d.parent.data.synthetic ? d.parent.data : null;
                    return `node ${{state.selectedId === d.data.pid ? 'selected' : ''}} ${{suspicionClass(d.data, parent)}}`.trim();
                }})
                .attr('transform', d => `translate(${{d.x}}, ${{d.y}})`);

            node.select('.toggle')
                .text(d => countVisible(d.data) || d.data._children ? (d.data.children ? '▼' : '▶') : '')
                .attr('x', -nodeWidth / 2 + 16)
                .attr('y', 4);

            node.select('.label-name').text(d => getProcessName(d.data)).attr('x', 0).attr('y', -2);
            node.select('.label-pid').text(d => `PID ${{d.data.pid}}`).attr('x', 0).attr('y', 0);

            node.select('.badge')
                .style('display', d => countHidden(d.data) > 0 ? null : 'none')
                .attr('transform', d => `translate(${{nodeWidth / 2 - 52}}, ${{-nodeHeight / 2 + 7}})`);

            node.select('.badge rect')
                .attr('width', d => Math.max(28, (`+${{countHidden(d.data)}}`.length * 7) + 12))
                .attr('height', 18)
                .attr('x', 0)
                .attr('y', 0);

            node.select('.badge text')
                .text(d => `+${{countHidden(d.data)}}`)
                .attr('x', d => Math.max(28, (`+${{countHidden(d.data)}}`.length * 7) + 12) / 2)
                .attr('y', 10);

            svg.on('click', () => {{
                state.selectedId = null;
                render();
            }});
        }}

        render();
    </script>
</body>
</html>'''


def find_volatility_cmd():
    # Check for a `vol` console script in the same bin directory as the Python executable (common in venvs)
    venv_bin = os.path.dirname(sys.executable)
    vol_candidate = os.path.join(venv_bin, 'vol')
    if os.path.exists(vol_candidate) and os.access(vol_candidate, os.X_OK):
        return [vol_candidate]

    # Prefer the `vol` console script on PATH, then other common entry points.
    for name in ('vol', 'vol.py', 'volatility3'):
        path = shutil.which(name)
        if path:
            return [path]

    # Fallback to python -m volatility3 (may not be runnable in some installs)
    return [sys.executable, '-m', 'volatility3']


@app.route('/')
def index():
    uploads = []
    for filename in sorted(os.listdir(app.config['UPLOAD_FOLDER'])):
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        if not os.path.isfile(filepath):
            continue
        uploads.append({
            'filename': filename,
            'hash': file_sha256(filepath),
        })
    return render_template('index.html', uploads=uploads)


@app.route('/upload', methods=['POST'])
def upload():
    if 'dump' not in request.files:
        return jsonify({'error': 'no file part'}), 400
    file = request.files['dump']
    if file.filename == '':
        return jsonify({'error': 'no selected file'}), 400
    filename = secure_filename(file.filename)
    dest = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    file.save(dest)
    return jsonify({'filename': filename, 'hash': file_sha256(dest)})


@app.route('/uploads/<path:filename>')
def uploaded_file(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename, as_attachment=True)


@app.route('/run-plugin', methods=['POST'])
def run_plugin():
    data = request.get_json() or {}
    filename = data.get('filename')
    plugin = data.get('plugin')
    if not filename or not plugin:
        return jsonify({'error': 'filename and plugin required'}), 400
    if plugin not in ALLOWED_PLUGINS:
        return jsonify({'error': 'plugin not allowed'}), 400
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    if not os.path.exists(filepath):
        return jsonify({'error': 'file not found'}), 404

    base_cmd = find_volatility_cmd()
    if plugin == 'windows.pstree':
        cmd = base_cmd + ['-r', 'csv', '-f', filepath, plugin]
    else:
        cmd = base_cmd + ['-f', filepath, plugin]

    def run_cmd(cmd_list):
        try:
            proc = subprocess.run(cmd_list, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
            return proc.returncode, proc.stdout
        except subprocess.TimeoutExpired:
            return None, 'plugin timed out (300s)'
        except FileNotFoundError:
            return None, 'executable not found: ' + ' '.join(cmd_list)
        except Exception as e:
            return None, str(e)

    returncode, output = run_cmd(cmd)

    # If running via `python -m volatility3` produced the specific module/package error,
    # try the `vol` console script if available.
    if returncode == 1 and output and ('No module named volatility3.__main__' in output or 'is a package and cannot be directly executed' in output):
        vol_path = shutil.which('vol')
        if vol_path:
            returncode, output = run_cmd([vol_path, '-f', filepath, plugin])

    if returncode is None:
        # run_cmd reported an exception-like message in output
        return jsonify({'error': output}), 500

    clean_output = clean_volatility_output(output)
    response = {'returncode': returncode, 'output': clean_output}
    if returncode == 0 and plugin in TABLE_PLUGINS:
        table = parse_csv_table_output(clean_output) if plugin == 'windows.pstree' else parse_table_output(clean_output)
        if table:
            response['table'] = table
            if plugin == 'windows.pstree':
                graph_html = build_pstree_pyvis_html(table)
                if graph_html:
                    response['graph_html'] = graph_html

    return jsonify(response)


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
