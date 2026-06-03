import os
import sys
import shutil
import subprocess
import hashlib
from flask import Flask, request, jsonify, render_template, send_from_directory
from werkzeug.utils import secure_filename
from graph import build_pstree_graph_html
from parser import clean_volatility_output, parse_table_output, parse_csv_table_output

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
ALLOWED_EXTENSIONS = {'.raw', '.dd', '.img', '.mem', '.bin', '.dump', '.dmp'}
ALLOWED_PLUGINS = {
    'windows.cmdline', 'windows.envars', 'windows.handles', 'windows.privileges',
    'windows.pslist', 'windows.psscan', 'windows.pstree', 'windows.psxview',
    'windows.sessions', 'windows.suspended_threads', 'windows.suspicious_threads',
    'windows.thrdscan', 'windows.dlllist', 'windows.ldrmodules', 'windows.malfind',
    'windows.memmap', 'windows.pe_symbols', 'windows.pedump', 'windows.strings',
    'windows.vadinfo', 'windows.vadyarascan', 'windows.verinfo', 'windows.virtmap',
    'windows.netscan', 'windows.netstat', 'windows.registry.amcache',
    'windows.registry.cachedump', 'windows.registry.certificates',
    'windows.registry.getcellroutine', 'windows.registry.hashdump',
    'windows.registry.hivelist', 'windows.registry.hivescan',
    'windows.registry.lsadump', 'windows.registry.printkey',
    'windows.registry.scheduled_tasks', 'windows.registry.userassist',
    'windows.joblinks', 'windows.scheduled_tasks', 'windows.svcdiff',
    'windows.svclist', 'windows.svcscan', 'windows.bigpools',
    'windows.callbacks', 'windows.devicetree', 'windows.driverirp',
    'windows.drivermodule', 'windows.driverscan', 'windows.gditimers',
    'windows.moddump', 'windows.modules', 'windows.modscan', 'windows.poolscanner',
    'windows.ssdt', 'windows.direct_system_calls', 'windows.hollowprocesses',
    'windows.iat', 'windows.processghosting', 'windows.skeleton_key_check',
    'windows.dumpfiles', 'windows.filescan', 'windows.mftscan',
    'windows.symlinkscan', 'windows.cmdscan', 'windows.consoles',
    'windows.desktops', 'windows.deskscan', 'windows.windowstations',
    'windows.crashinfo', 'windows.debugregisters', 'windows.getservicesids',
    'windows.getsids', 'windows.info', 'windows.kpcrs', 'windows.shimcachemem',
    'windows.statistics'
}
TABLE_PLUGINS = {
    'windows.cmdline', 'windows.envars', 'windows.handles', 'windows.privileges',
    'windows.pslist', 'windows.psscan', 'windows.pstree', 'windows.psxview',
    'windows.sessions', 'windows.suspended_threads', 'windows.suspicious_threads',
    'windows.thrdscan', 'windows.dlllist', 'windows.ldrmodules', 'windows.malfind',
    'windows.memmap', 'windows.pedump', 'windows.strings', 'windows.vadinfo',
    'windows.vadyarascan', 'windows.verinfo', 'windows.virtmap', 'windows.netscan',
    'windows.netstat', 'windows.registry.amcache', 'windows.registry.cachedump',
    'windows.registry.certificates', 'windows.registry.hashdump',
    'windows.registry.hivelist', 'windows.registry.hivescan',
    'windows.registry.lsadump', 'windows.registry.printkey',
    'windows.registry.scheduled_tasks', 'windows.registry.userassist',
    'windows.joblinks', 'windows.svcdiff', 'windows.svclist', 'windows.svcscan',
    'windows.bigpools', 'windows.callbacks', 'windows.devicetree',
    'windows.driverirp', 'windows.drivermodule', 'windows.driverscan',
    'windows.moddump', 'windows.modules', 'windows.modscan', 'windows.poolscanner',
    'windows.ssdt', 'windows.iat', 'windows.dumpfiles', 'windows.filescan',
    'windows.mftscan', 'windows.symlinkscan', 'windows.cmdscan', 'windows.consoles',
    'windows.desktops', 'windows.deskscan', 'windows.windowstations',
    'windows.getservicesids', 'windows.getsids', 'windows.info', 'windows.statistics'
}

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
                graph_html = build_pstree_graph_html(table)
                if graph_html:
                    response['graph_html'] = graph_html

    return jsonify(response)


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
