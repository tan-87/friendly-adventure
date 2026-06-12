import os
import sys
import shutil
import subprocess
import hashlib
from datetime import datetime
from flask import Flask, request, jsonify, render_template, send_from_directory
from werkzeug.utils import secure_filename
from graph import build_pstree_graph_html
from parser import clean_volatility_output, parse_table_output, parse_csv_table_output, parse_malfind_output

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
ALLOWED_EXTENSIONS = {'.raw', '.dd', '.img', '.mem', '.bin', '.dump', '.dmp'}
ALLOWED_PLUGINS = {
    'windows.pslist', 'windows.pstree', 'windows.psscan', 'windows.malware.psxview.PsXView',
    'windows.cmdline', 'windows.cmdscan.CmdScan', 'windows.consoles.Consoles', 'windows.envars.Envars',
    'windows.handles.Handles', 'windows.joblinks.JobLinks', 'windows.privileges.Privs',
    'windows.sessions.Sessions', 'windows.threads.Threads', 'windows.thrdscan.ThrdScan',
    'windows.suspended_threads.SuspendedThreads', 'windows.dlllist.DllList', 'windows.ldrmodules.LdrModules',
    'windows.modules.Modules', 'windows.modscan.ModScan', 'windows.unloadedmodules.UnloadedModules',
    'windows.verinfo.VerInfo', 'windows.pedump.PEDump', 'windows.pe_symbols.PESymbols', 'windows.memmap.Memmap',
    'windows.vadinfo.VadInfo', 'windows.vadwalk.VadWalk', 'windows.vadregexscan.VadRegExScan',
    'windows.vadyarascan.VadYaraScan', 'windows.virtmap.VirtMap', 'windows.malware.malfind.Malfind',
    'windows.malfind.Malfind', 'windows.malware.hollowprocesses.HollowProcesses',
    'windows.malware.processghosting.ProcessGhosting', 'windows.malware.direct_system_calls.DirectSystemCalls',
    'windows.malware.indirect_system_calls.IndirectSystemCalls', 'windows.etwpatch.EtwPatch',
    'windows.malware.pebmasquerade.PebMasquerade', 'windows.malware.suspicious_threads.SuspiciousThreads',
    'windows.malware.unhooked_system_calls.UnhookedSystemCalls', 'windows.malware.skeleton_key_check.Skeleton_Key_Check',
    'windows.svcdiff.SvcDiff', 'windows.registry.hivelist.HiveList', 'windows.registry.hivescan.HiveScan',
    'windows.registry.printkey.PrintKey', 'windows.registry.userassist.UserAssist', 'windows.registry.amcache.Amcache',
    'windows.shimcachemem.ShimcacheMem', 'windows.registry.scheduled_tasks.ScheduledTasks', 'windows.registry.hashdump.Hashdump',
    'windows.registry.cachedump.Cachedump', 'windows.registry.lsadump.Lsadump', 'windows.registry.certificates.Certificates',
    'windows.netscan.NetScan', 'windows.netstat.NetStat', 'windows.svclist.SvcList', 'windows.svcscan.SvcScan',
    'windows.filescan.FileScan', 'windows.dumpfiles.DumpFiles', 'windows.mftscan.MFTScan', 'windows.mftscan.ADS',
    'windows.mftscan.ResidentData', 'windows.symlinkscan.SymlinkScan', 'windows.callbacks.Callbacks',
    'windows.devicetree.DeviceTree', 'windows.driverirp.DriverIrp', 'windows.driverscan.DriverScan',
    'windows.ssdt.SSDT', 'windows.timers.Timers', 'windows.kpcrs.KPCRs', 'windows.bigpools.BigPools',
    'windows.poolscanner.PoolScanner', 'windows.hashdump.Hashdump', 'windows.truecrypt.Passphrase',
    'windows.info.Info', 'windows.crashinfo.Crashinfo', 'windows.statistics.Statistics', 'windows.strings.Strings',
    'windows.windows.Windows', 'windows.windowstations.WindowStations', 'windows.desktops.Desktops',
    'windows.deskscan.DeskScan', 'windows.vadyarascan.VadYaraScan', 'yarascan.YaraScan', 'regexscan.RegExScan' , 'windows.debugregisters.DebugRegisters', 'windows.getservicesids.GetServiceSIDs', 'windows.getsids.GetSIDs',
}

# Treat these plugins as table-producing by default so their CSV output gets parsed
TABLE_PLUGINS = set(ALLOWED_PLUGINS)
MALFIND_PLUGINS = {'windows.malfind.Malfind', 'windows.malware.malfind.Malfind'}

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
    repo_dir = os.path.join(BASE_DIR, "volatility3")
    vol_py = os.path.join(repo_dir, "vol.py")
 
    # 1. Check local clone
    if os.path.isfile(vol_py):
        return [sys.executable, vol_py]
 
    # 2. Check installed Volatility3
    vol_cmd = shutil.which("vol")
    if vol_cmd:
        return [vol_cmd]
 
    # 3. Fallback: clone Volatility3
    print("[*] Volatility3 not found. Cloning repository...")
 
    subprocess.run(
        [
            "git",
            "clone",
            "https://github.com/volatilityfoundation/volatility3.git",
            repo_dir,
        ],
        check=True,
    )
 
    print("[*] Installing Volatility3...")
 
    subprocess.run(
        [sys.executable, "-m", "pip", "install", "-e", "."],
        cwd=repo_dir,
        check=True,
    )
 
    if not os.path.isfile(vol_py):
        raise RuntimeError(
            "Volatility3 installation failed: vol.py not found."
        )
 
    return [sys.executable, vol_py]

@app.route('/')
def index():
    uploads = []
    for filename in sorted(os.listdir(app.config['UPLOAD_FOLDER'])):
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        if not os.path.isfile(filepath):
            continue
        stat = os.stat(filepath)
        uploads.append({
            'filename': filename,
            'hash': file_sha256(filepath),
            'size': stat.st_size,
            'mtime': datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d'),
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


@app.route('/delete-upload', methods=['POST'])
def delete_upload():
    data = request.get_json() or {}
    filename = data.get('filename')
    if not filename:
        return jsonify({'error': 'filename required'}), 400
    # Prevent path traversal - only allow deleting files that resolve inside UPLOAD_FOLDER
    safe_name = secure_filename(filename)
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], safe_name)
    if not os.path.isfile(filepath):
        return jsonify({'error': 'file not found'}), 404
    try:
        os.remove(filepath)
    except OSError as e:
        return jsonify({'error': str(e)}), 500
    return jsonify({'deleted': safe_name})

@app.route('/plugins')
def get_plugins():
    return jsonify(sorted(list(ALLOWED_PLUGINS)))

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
    
      # DEBUG
    print("=" * 80)
    print("PLUGIN:", plugin)
    print("FILENAME:", filename)
    print("FILEPATH:", filepath)
    print("=" * 80)


    base_cmd = find_volatility_cmd()
    if plugin == 'windows.pstree':
        cmd = base_cmd + ['-r', 'csv', '-f', filepath, plugin]
    else:
        cmd = base_cmd + ['-f', filepath, plugin]
    print("BASE CMD:", base_cmd) #added
    print("FINAL CMD:", " ".join(cmd))  #added
    def run_cmd(cmd_list):
        #print("RUNNING:", " ".join(cmd_list)) #added
        try:
            proc = subprocess.run(cmd_list, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=900)
            #print("RETURN CODE:", proc.returncode) #added
            return proc.returncode, proc.stdout
        except subprocess.TimeoutExpired:
            return None, 'plugin timed out (900s)'
        except FileNotFoundError:
            return None, 'executable not found: ' + ' '.join(cmd_list)
        except Exception as e:
            return None, str(e)
    
    returncode, output = run_cmd(cmd)
    #print("=" * 80)
    #print("RETURNCODE:", returncode)
    #print("OUTPUT FIRST 2000 CHARS:")
    #print(output[:2000] if output else "NO OUTPUT")
    #print("=" * 80) #added for debugging

    if returncode is None:
        # run_cmd reported an exception-like message in output
        return jsonify({'error': output}), 500

    clean_output = clean_volatility_output(output)
    response = {'returncode': returncode, 'output': clean_output}
    if returncode == 0 and plugin in MALFIND_PLUGINS:
        malfind = parse_malfind_output(clean_output)
        if malfind:
            response['malfind'] = malfind
        else:
            table = parse_csv_table_output(clean_output) if plugin == 'windows.pstree' else parse_table_output(clean_output)
            if table:
                response['table'] = table
    elif returncode == 0 and plugin in TABLE_PLUGINS:
        table = parse_csv_table_output(clean_output) if plugin == 'windows.pstree' else parse_table_output(clean_output)
        if table:
            response['table'] = table
            if plugin == 'windows.pstree':
                graph_html = build_pstree_graph_html(table)
                if graph_html:
                    response['graph_html'] = graph_html

    return jsonify(response)

if __name__ == '__main__':
    find_volatility_cmd()
    app.run(host='0.0.0.0', port=5001, debug=True)