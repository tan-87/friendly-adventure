import os
import sys
import shutil
import subprocess
from flask import Flask, request, jsonify, render_template, send_from_directory
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
ALLOWED_EXTENSIONS = {'.raw', '.dd', '.img', '.mem', '.bin', '.dump', '.dmp'}
ALLOWED_PLUGINS = {'windows.info', 'windows.pslist', 'windows.malfind', 'windows.pstree'}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER


def allowed_file(filename: str) -> bool:
    _, ext = os.path.splitext(filename.lower())
    return ext in ALLOWED_EXTENSIONS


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
    uploads = os.listdir(app.config['UPLOAD_FOLDER'])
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
    return jsonify({'filename': filename})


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

    return jsonify({'returncode': returncode, 'output': output})


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
