const PLUGIN_CATEGORIES = {
  'OS Info': [
    { plugin: 'windows.info.Info', desc: 'Display core Windows image and kernel information' },
    { plugin: 'windows.crashinfo.Crashinfo', desc: 'Extract crash dump information' },
    { plugin: 'windows.debugregisters.DebugRegisters', desc: 'Show debug register contents' },
    { plugin: 'windows.getservicesids.GetServiceSIDs', desc: 'Extract SIDs for system services' },
    { plugin: 'windows.getsids.GetSIDs', desc: 'Extract SIDs from process structures' },
    { plugin: 'windows.kpcrs.KPCRs', desc: 'Display kernel processor control regions' },
    { plugin: 'windows.shimcachemem.ShimcacheMem', desc: 'Display Shim Cache data for application tracking' },
    { plugin: 'windows.statistics.Statistics', desc: 'Show various memory and system statistics' }
  ],
  'Processes': [
    { plugin: 'windows.pslist', desc: 'List all active processes in the dump' },
    { plugin: 'windows.pstree', desc: 'Show process tree hierarchy with parent-child relationships' },
    { plugin: 'windows.psscan', desc: 'Scan for process structures in memory' },
    { plugin: 'windows.malware.psxview.PsXView', desc: 'Cross-view of process structures from multiple sources' },
    { plugin: 'windows.cmdline', desc: 'Extract command line arguments for each process' },
    { plugin: 'windows.envars', desc: 'Display environment variables for processes' },
    { plugin: 'windows.handles.Handles', desc: 'List open handles for each process' },
    { plugin: 'windows.privileges.Privs', desc: 'Show privileges for each process' },
    { plugin: 'windows.sessions.Sessions', desc: 'Display user session information' },
    { plugin: 'windows.joblinks.JobLinks', desc: 'Show job object linkages for processes' }
  ],
  'Threads': [
    { plugin: 'windows.thrdscan.ThrdScan', desc: 'Scan for thread structures in memory' },
    { plugin: 'windows.suspended_threads.SuspendedThreads', desc: 'Find suspended threads that may indicate injection' },
    { plugin: 'windows.malware.suspicious_threads.SuspiciousThreads', desc: 'Identify threads with suspicious characteristics' }
  ],
  'Memory & VAD': [
    { plugin: 'windows.memmap.Memmap', desc: 'Display virtual address space memory map for processes' },
    { plugin: 'windows.vadinfo.VadInfo', desc: 'Show Virtual Address Descriptors and memory regions' },
    { plugin: 'windows.vadyarascan.VadYaraScan', desc: 'Scan VAD regions with YARA rules for malware patterns' },
    { plugin: 'windows.strings.Strings', desc: 'Extract strings from memory dump' },
    { plugin: 'windows.malfind.Malfind', desc: 'Find injected or suspicious memory regions' },
    { plugin: 'windows.virtmap.VirtMap', desc: 'Display virtual memory map information' },
    { plugin: 'windows.cmdscan.CmdScan', desc: 'Recover command history from console screen buffers' },
    { plugin: 'windows.consoles.Consoles', desc: 'Extract console screen buffers to recover command history' },
    { plugin: 'yarascan.YaraScan', desc: 'Scan for YARA rules matching memory regions' },
  ],
  'Malware Detection': [
    { plugin: 'windows.malware.malfind.Malfind', desc: 'Find injected or suspicious memory regions' },
    { plugin: 'windows.malware.hollowprocesses.HollowProcesses', desc: 'Detect hollowed or replaced process images' },
    { plugin: 'windows.malware.processghosting.ProcessGhosting', desc: 'Detect process ghosting malware technique' },
    { plugin: 'windows.malware.skeleton_key_check.Skeleton_Key_Check', desc: 'Check for Skeleton Key rootkit presence' },
    { plugin: 'windows.malware.direct_system_calls.DirectSystemCalls', desc: 'Check for direct system calls (rootkit detection)' }
  ],
  'Modules & DLLs': [
    { plugin: 'windows.dlllist.DllList', desc: 'List DLLs loaded by each process' },
    { plugin: 'windows.ldrmodules.LdrModules', desc: 'Check DLL list visibility across multiple loader structures' },
    { plugin: 'windows.modules.Modules', desc: 'List kernel-loaded modules' },
    { plugin: 'windows.modscan.ModScan', desc: 'Scan for kernel module structures in memory' },
    { plugin: 'windows.moddump.ModDump', desc: 'Extract kernel modules from memory' },
    { plugin: 'windows.iat.IAT', desc: 'Display Import Address Table entries' }
  ],
  'Executables & PE': [
    { plugin: 'windows.pedump.PEDump', desc: 'Dump and analyze PE file headers and sections' },
    { plugin: 'windows.pe_symbols.PESymbols', desc: 'Extract PE symbols and debug information' },
    { plugin: 'windows.verinfo.VerInfo', desc: 'Display PE version information' }
  ],
  'Network': [
    { plugin: 'windows.netscan.NetScan', desc: 'Scan for network connections and listening ports' },
    { plugin: 'windows.netstat.NetStat', desc: 'Display network connections similar to netstat command' }
  ],
  'Registry': [
    { plugin: 'windows.registry.hivelist.HiveList', desc: 'List registry hives in memory' },
    { plugin: 'windows.registry.hivescan.HiveScan', desc: 'Scan for registry hive structures' },
    { plugin: 'windows.registry.printkey.PrintKey', desc: 'Print registry key contents' },
    { plugin: 'windows.registry.hashdump.Hashdump', desc: 'Extract SAM registry hashes' },
    { plugin: 'windows.registry.lsadump.Lsadump', desc: 'Extract LSA secrets from registry' },
    { plugin: 'windows.registry.cachedump.Cachedump', desc: 'Extract cached domain credentials' },
    { plugin: 'windows.registry.userassist.UserAssist', desc: 'Display UserAssist registry data for user activity' },
    { plugin: 'windows.registry.amcache.Amcache', desc: 'Parse Application Compatibility Cache' },
    { plugin: 'windows.registry.certificates.Certificates', desc: 'Extract certificates from registry' },
    { plugin: 'windows.registry.scheduled_tasks.ScheduledTasks', desc: 'List scheduled tasks from registry' },
    { plugin: 'windows.registry.getcellroutine', desc: 'Get registry cell routine information' }
  ],
  'File System': [
    { plugin: 'windows.filescan.FileScan', desc: 'Scan for file object structures in memory' },
    { plugin: 'windows.dumpfiles.DumpFiles', desc: 'Extract files from memory based on file objects' },
    { plugin: 'windows.mftscan.MFTScan', desc: 'Scan for Master File Table entries' },
    { plugin: 'windows.symlinkscan.SymlinkScan', desc: 'Scan for symbolic link structures' }
  ],
  'Drivers & Kernel': [
    { plugin: 'windows.driverscan.DriverScan', desc: 'Scan for driver structures in kernel memory' },
    { plugin: 'windows.drivermodule.DriverModule', desc: 'Display loaded driver modules' },
    { plugin: 'windows.driverirp.DriverIrp', desc: 'Show driver IRP dispatch tables' },
    { plugin: 'windows.poolscanner.PoolScanner', desc: 'Scan kernel pool memory for structures' },
    { plugin: 'windows.bigpools.BigPools', desc: 'Display big pool allocations' },
    { plugin: 'windows.callbacks.Callbacks', desc: 'List kernel callbacks' },
    { plugin: 'windows.devicetree.DeviceTree', desc: 'Display device tree structure' },
    { plugin: 'windows.gditimers', desc: 'List GDI timer objects' },
    { plugin: 'windows.ssdt.SSDT', desc: 'Display System Service Descriptor Table' },
    { plugin: 'windows.malware.direct_system_calls.DirectSystemCalls', desc: 'Check for direct system calls' }
  ],
  'Services': [
    { plugin: 'windows.svclist.SvcList', desc: 'List Windows services' },
    { plugin: 'windows.svcscan.SvcScan', desc: 'Scan for service structures in memory' },
    { plugin: 'windows.malware.svcdiff.SvcDiff', desc: 'Compare service list across multiple sources' },
    { plugin: 'windows.registry.scheduled_tasks.ScheduledTasks', desc: 'List scheduled tasks from the dump' }
  ]    
};


const COMMAND_DESCRIPTIONS = {
  'windows.info': { name: 'windows.info', description: 'Displays core Windows image and kernel information to confirm the dump can be interpreted correctly.' },
  'windows.pslist': { name: 'windows.pslist', description: 'Lists active processes and their IDs from the memory image.' },
  'windows.pstree': { name: 'windows.pstree', description: 'Shows the parent-child process hierarchy so you can trace process lineage.' },
  'windows.malfind': { name: 'windows.malfind', description: 'Searches for suspicious or injected memory regions that may indicate malware activity.' },
  'windows.cmdline': { name: 'windows.cmdline', description: 'Extracts command line arguments passed to each process at execution time.' },
  'windows.envars': { name: 'windows.envars', description: 'Displays environment variables associated with each process.' },
  'windows.handles': { name: 'windows.handles', description: 'Lists all open handles (files, keys, events, etc.) for each process.' },
  'windows.privileges': { name: 'windows.privileges', description: 'Shows privilege information for each process including enabled and disabled privileges.' },
  'windows.psscan.PsScan': { name: 'windows.psscan.PsScan', description: 'Scans the entire memory dump for process structures, finding hidden or terminated processes.' },
  'windows.psxview': { name: 'windows.psxview', description: 'Cross-references process structures across multiple data sources to detect process hiding.' },
  'windows.sessions': { name: 'windows.sessions', description: 'Displays user session information including session IDs and connected users.' },
  'windows.suspended_threads': { name: 'windows.suspended_threads', description: 'Identifies suspended threads which may indicate code injection or malware activity.' },
  'windows.suspicious_threads': { name: 'windows.suspicious_threads', description: 'Detects threads with suspicious characteristics like unusual start addresses.' },
  'windows.thrdscan': { name: 'windows.thrdscan', description: 'Scans for thread structures in memory, finding all threads regardless of visibility.' },
  'windows.dlllist': { name: 'windows.dlllist', description: 'Lists all DLLs loaded by each process including base addresses and paths.' },
  'windows.ldrmodules': { name: 'windows.ldrmodules', description: 'Checks DLL visibility across multiple loader structures to detect DLL injection.' },
  'windows.memmap': { name: 'windows.memmap', description: 'Displays the virtual address space memory map including page protections for each process.' },
  'windows.pe_symbols': { name: 'windows.pe_symbols', description: 'Extracts PE symbols and debug information from executables in memory.' },
  'windows.pedump': { name: 'windows.pedump', description: 'Dumps and analyzes PE file headers, sections, and import/export tables.' },
  'windows.strings': { name: 'windows.strings', description: 'Extracts readable ASCII and Unicode strings from the memory dump.' },
  'windows.vadinfo': { name: 'windows.vadinfo', description: 'Shows Virtual Address Descriptors detailing memory regions and their protection levels.' },
  'windows.vadyarascan': { name: 'windows.vadyarascan', description: 'Scans VAD regions with YARA rules to detect malware patterns and signatures.' },
  'windows.verinfo': { name: 'windows.verinfo', description: 'Displays version information from PE files including product and file versions.' },
  'windows.virtmap': { name: 'windows.virtmap', description: 'Shows the virtual memory map and address space layout for processes.' },
  'windows.netscan': { name: 'windows.netscan', description: 'Scans for network connections and listening ports in the memory dump.' },
  'windows.netstat': { name: 'windows.netstat', description: 'Displays network connections similar to the Windows netstat command.' },
  'windows.registry.amcache': { name: 'windows.registry.amcache', description: 'Parses Application Compatibility Cache to track recently executed programs.' },
  'windows.registry.cachedump': { name: 'windows.registry.cachedump', description: 'Extracts cached domain credentials from registry hives.' },
  'windows.registry.certificates': { name: 'windows.registry.certificates', description: 'Extracts certificates stored in the Windows registry.' },
  'windows.registry.getcellroutine': { name: 'windows.registry.getcellroutine', description: 'Gets registry cell routine information for advanced analysis.' },
  'windows.registry.hashdump': { name: 'windows.registry.hashdump', description: 'Extracts password hashes from the SAM registry hive.' },
  'windows.registry.hivelist': { name: 'windows.registry.hivelist', description: 'Lists all registry hives present in the memory dump.' },
  'windows.registry.hivescan': { name: 'windows.registry.hivescan', description: 'Scans memory for registry hive structures.' },
  'windows.registry.lsadump': { name: 'windows.registry.lsadump', description: 'Extracts LSA secrets including cached credentials and system keys.' },
  'windows.registry.printkey': { name: 'windows.registry.printkey', description: 'Prints the contents of a specified registry key.' },
  'windows.registry.scheduled_tasks': { name: 'windows.registry.scheduled_tasks', description: 'Lists scheduled tasks stored in the registry.' },
  'windows.registry.userassist': { name: 'windows.registry.userassist', description: 'Displays UserAssist registry data showing user application execution history.' },
  'windows.joblinks': { name: 'windows.joblinks', description: 'Displays job object linkage information for process groups.' },
  'windows.scheduled_tasks': { name: 'windows.scheduled_tasks', description: 'Lists scheduled tasks from the dump.' },
  'windows.svcdiff': { name: 'windows.svcdiff', description: 'Compares service lists across multiple sources to detect service manipulation.' },
  'windows.svclist': { name: 'windows.svclist', description: 'Lists all Windows services including their display names and statuses.' },
  'windows.svcscan': { name: 'windows.svcscan', description: 'Scans for service structures in kernel memory.' },
  'windows.bigpools': { name: 'windows.bigpools', description: 'Displays big pool allocations from kernel memory.' },
  'windows.callbacks': { name: 'windows.callbacks', description: 'Lists kernel callbacks including shutdown, thread, and module load callbacks.' },
  'windows.devicetree': { name: 'windows.devicetree', description: 'Displays the Windows device tree structure.' },
  'windows.driverirp': { name: 'windows.driverirp', description: 'Shows driver IRP (I/O Request Packet) dispatch table entries.' },
  'windows.drivermodule': { name: 'windows.drivermodule', description: 'Displays loaded kernel driver modules.' },
  'windows.driverscan': { name: 'windows.driverscan', description: 'Scans for driver structures in kernel memory to find all loaded drivers.' },
  'windows.gditimers': { name: 'windows.gditimers', description: 'Lists GDI timer objects.' },
  'windows.moddump': { name: 'windows.moddump', description: 'Extracts kernel modules from memory to disk.' },
  'windows.modules': { name: 'windows.modules', description: 'Lists kernel-loaded modules and their base addresses.' },
  'windows.modscan': { name: 'windows.modscan', description: 'Scans for kernel module structures in memory.' },
  'windows.poolscanner': { name: 'windows.poolscanner', description: 'Scans kernel pool memory for specific structures.' },
  'windows.ssdt': { name: 'windows.ssdt', description: 'Displays the System Service Descriptor Table for system call detection.' },
  'windows.direct_system_calls': { name: 'windows.direct_system_calls', description: 'Checks for direct system calls which may indicate rootkit activity.' },
  'windows.hollowprocesses': { name: 'windows.hollowprocesses', description: 'Detects processes that may be hollowed or have replaced image sections.' },
  'windows.iat': { name: 'windows.iat', description: 'Displays Import Address Table entries for process analysis.' },
  'windows.processghosting': { name: 'windows.processghosting', description: 'Detects the process ghosting malware evasion technique.' },
  'windows.skeleton_key_check': { name: 'windows.skeleton_key_check', description: 'Checks for Skeleton Key rootkit presence and infection indicators.' },
  'windows.dumpfiles': { name: 'windows.dumpfiles', description: 'Extracts files from memory based on file object structures.' },
  'windows.filescan': { name: 'windows.filescan', description: 'Scans for file object structures in memory.' },
  'windows.mftscan': { name: 'windows.mftscan', description: 'Scans for Master File Table entries from NTFS filesystem.' },
  'windows.symlinkscan': { name: 'windows.symlinkscan', description: 'Scans for symbolic link structures in memory.' },
  'windows.cmdscan': { name: 'windows.cmdscan', description: 'Recovers command history from console screen buffers.' },
  'windows.consoles': { name: 'windows.consoles', description: 'Extracts console screen buffers to recover command history.' },
  'windows.desktops': { name: 'windows.desktops', description: 'Lists desktop objects and window stations.' },
  'windows.deskscan': { name: 'windows.deskscan', description: 'Scans for desktop structures in memory.' },
  'windows.windowstations': { name: 'windows.windowstations', description: 'Displays window station objects in the dump.' },
  'windows.crashinfo': { name: 'windows.crashinfo', description: 'Extracts crash dump information from memory.' },
  'windows.debugregisters': { name: 'windows.debugregisters', description: 'Shows debug register contents for processor analysis.' },
  'windows.getservicesids': { name: 'windows.getservicesids', description: 'Extracts Security Identifiers (SIDs) for system services.' },
  'windows.getsids': { name: 'windows.getsids', description: 'Extracts Security Identifiers from process structures.' },
  'windows.kpcrs': { name: 'windows.kpcrs', description: 'Displays kernel processor control regions for each CPU.' },
  'windows.shimcachemem': { name: 'windows.shimcachemem', description: 'Displays Shim Cache data for application compatibility tracking.' },
  'windows.statistics': { name: 'windows.statistics', description: 'Shows various memory and system statistics from the dump.' }
};

// ── STATE ────────────────────────────────────────────────────
let lastOutput = '';
let lastTable = null;
let lastPlugin = null;
let lastGraphHtml = '';
let treeExpanded = new Set();
let treeOverlayVisible = false;
let currentCategory = 'Processes';
let activeFilename = null;
let allFiles = [];
let currentView = 'workspace';
const HISTORY_KEY = 'mfg_analysis_history';

const TREE_NODE_WIDTH = 180;
const TREE_NODE_HEIGHT = 30;
const TREE_X_GAP = 236;
const TREE_Y_GAP = 14;
const TREE_PADDING_X = 16;
const TREE_PADDING_Y = 16;
const TREE_ROOT_GAP = 24;

// ── HELPERS ──────────────────────────────────────────────────
function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function setStatus(state, text) {
  const dot = document.getElementById('statusDot');
  const label = document.getElementById('statusText');
  dot.className = 'status-dot ' + state;
  label.textContent = text;
}

function formatFileSize(bytes) {
  if (!bytes) return '';
  const gb = bytes / (1024 ** 3);
  if (gb >= 1) return gb.toFixed(2) + ' GB';
  const mb = bytes / (1024 ** 2);
  return mb.toFixed(1) + ' MB';
}

// ── ACTIVE DUMP CARD ─────────────────────────────────────────
function updateActiveDumpCard(filename) {
  const card = document.getElementById('activeDumpCard');
  if (!filename) {
    card.innerHTML = '<div class="dump-card-empty">No dump loaded</div>';
    return;
  }
  card.innerHTML = `
    <div class="dump-card">
      <div class="dump-card-name">${escapeHtml(filename)}</div>
      <div class="dump-card-badges">
        <span class="badge">Unknown OS</span>
      </div>
    </div>
  `;
}

// ── CATEGORY NAV ─────────────────────────────────────────────
function renderCategoryNav() {
  const nav = document.getElementById('categoryNav');
  if (!nav) return;
  nav.innerHTML = '';
  Object.keys(PLUGIN_CATEGORIES).forEach(cat => {
    const btn = document.createElement('button');
    btn.className = 'catbar-tab' + (cat === currentCategory ? ' active' : '');
    btn.textContent = cat;
    btn.addEventListener('click', () => selectCategory(cat));
    nav.appendChild(btn);
  });
}

function selectCategory(category) {
  currentCategory = category;
  renderCategoryNav();
  renderPluginList();
}

// ── PLUGIN LIST ──────────────────────────────────────────────
function renderPluginList() {
  const list = document.getElementById('pluginList');
  const title = document.getElementById('categoryTitle');
  const countBadge = document.getElementById('pluginCountBadge');
  if (!list) return;

  const plugins = PLUGIN_CATEGORIES[currentCategory] || [];
  title.textContent = currentCategory + ' Plugins';
  countBadge.textContent = plugins.length;
  list.innerHTML = '';

  if (!plugins.length) {
    list.innerHTML = '<div class="plugin-empty">No plugins in this category.</div>';
    return;
  }

  plugins.forEach(({ plugin, desc }) => {
    const btn = document.createElement('button');
    btn.className = 'plugin-item';
    btn.innerHTML = `
      <span class="plugin-item-name">${escapeHtml(plugin)}</span>
      <span class="plugin-item-desc">${escapeHtml(desc)}</span>
    `;
    btn.addEventListener('click', () => {
      document.querySelectorAll('.plugin-item').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      showCommandDescription(plugin);
      runPlugin(plugin);
    });
    list.appendChild(btn);
  });
}

// ── COMMAND DESCRIPTION ──────────────────────────────────────
function showCommandDescription(plugin) {
  const info = plugin ? COMMAND_DESCRIPTIONS[plugin] : null;
  const nameEl = document.getElementById('commandName');
  const descEl = document.getElementById('commandDescription');
  if (!info) {
    nameEl.textContent = 'No plugin selected';
    descEl.textContent = 'Pick a plugin from the list to see what it does.';
    return;
  }
  nameEl.textContent = `vol -f <dump> ${info.name}`;
  descEl.textContent = info.description;
}

// ── FILE LIST ────────────────────────────────────────────────
function readServerFileList() {
  const items = Array.from(document.querySelectorAll('#serverFileList li'));
  return items.map(li => ({
    filename: li.getAttribute('data-filename') || '',
    hash: li.getAttribute('data-hash') || '',
    size: parseInt(li.getAttribute('data-size') || '0', 10),
    mtime: li.getAttribute('data-mtime') || '',
  })).filter(f => f.filename);
}

function refreshFileList() {
  // Read from server-rendered hidden list (no extra fetch needed on load)
  const files = readServerFileList();
  allFiles = files;

  const sel = document.getElementById('selectedFile');
  const row = document.getElementById('fileSelectRow');
  sel.innerHTML = '';

  if (!files.length) {
    row.style.display = 'none';
    return;
  }

  row.style.display = 'flex';
  files.forEach(({ filename }) => {
    const opt = document.createElement('option');
    opt.value = filename;
    opt.textContent = filename;
    sel.appendChild(opt);
  });

  // Set active dump to first file
  activeFilename = files[0].filename;
  sel.value = activeFilename;
  updateActiveDumpCard(activeFilename);

  sel.addEventListener('change', () => {
    activeFilename = sel.value;
    updateActiveDumpCard(activeFilename);
    if (currentView === 'dumps') renderDumpsPage();
  });
}

async function refreshFileListFromServer() {
  const resp = await fetch('/');
  const text = await resp.text();
  const parser = new DOMParser();
  const doc = parser.parseFromString(text, 'text/html');
  const lis = Array.from(doc.querySelectorAll('#serverFileList li'));
  const files = lis.map(li => ({
    filename: li.getAttribute('data-filename') || '',
    hash: li.getAttribute('data-hash') || '',
    size: parseInt(li.getAttribute('data-size') || '0', 10),
    mtime: li.getAttribute('data-mtime') || '',
  })).filter(f => f.filename);

  allFiles = files;

  const sel = document.getElementById('selectedFile');
  const row = document.getElementById('fileSelectRow');
  sel.innerHTML = '';

  if (!files.length) { row.style.display = 'none'; activeFilename = null; updateActiveDumpCard(null); }
  else {
    row.style.display = 'flex';
    files.forEach(({ filename }) => {
      const opt = document.createElement('option');
      opt.value = filename;
      opt.textContent = filename;
      sel.appendChild(opt);
    });
    if (!activeFilename || !files.some(f => f.filename === activeFilename)) {
      activeFilename = files[0].filename;
    }
    sel.value = activeFilename;
    updateActiveDumpCard(activeFilename);
  }

  if (currentView === 'dumps') renderDumpsPage();
}

// ── RUN PLUGIN ───────────────────────────────────────────────
async function runPlugin(plugin) {
  const sel = document.getElementById('selectedFile');
  if (!sel || !sel.value) {
    alert('Select a memory image first.');
    return;
  }
  showCommandDescription(plugin);
  lastPlugin = plugin;
  if (plugin === 'windows.pstree') treeExpanded = new Set();
  closeTreeOverlay();
  setStatus('running', 'Running ' + plugin + '…');
  showOutputText('Running ' + plugin + '…');

  let data;
  try {
    const res = await fetch('/run-plugin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filename: sel.value, plugin })
    });
    data = await res.json();
  } catch (err) {
    setStatus('error', 'Network error');
    showOutputText('Network error: ' + err.message);
    return;
  }

  setStatus('ready', 'Done');
  recordHistoryEntry(plugin, data);
  if (data.graph_html) renderOutput(data.output, data.table, data.graph_html);
  else if (data.table) renderOutput(data.output, data.table);
  else if (data.output) renderOutput(data.output);
  else renderOutput(JSON.stringify(data, null, 2));
}

// ── OUTPUT RENDERING ─────────────────────────────────────────
function showEmptyState(show) {
  document.getElementById('emptyState').style.display = show ? 'flex' : 'none';
  document.getElementById('outputView').style.display = show ? 'none' : 'block';
}

function showOutputText(text) {
  showEmptyState(false);
  const view = document.getElementById('outputView');
  view.innerHTML = `<pre class="output-pre">${escapeHtml(text)}</pre>`;
}

function renderOutput(text, table, graphHtml = '') {
  const outputView = document.getElementById('outputView');
  const treeToggle = document.getElementById('treeToggle');

  lastOutput = text || '';
  lastTable = table || null;
  lastGraphHtml = graphHtml || '';

  if (lastPlugin === 'windows.pstree' && lastTable) {
    treeToggle.disabled = false;
    treeToggle.textContent = treeOverlayVisible ? 'Close Graph' : 'Fullscreen Graph';
  } else {
    treeToggle.disabled = true;
    treeToggle.textContent = 'Fullscreen Graph';
    treeExpanded = new Set();
    treeOverlayVisible = false;
    closeTreeOverlay();
  }

  showEmptyState(false);

  if (table && table.headers && table.rows) {
    const thead = `<thead><tr>${table.headers.map(h => `<th>${escapeHtml(h)}</th>`).join('')}</tr></thead>`;
    const treeDepthIndex = table.headers.indexOf('TreeDepth');

const tbody = `<tbody>${table.rows.map(row =>
  `<tr>${
    row.map((cell, idx) => {

      if (idx === treeDepthIndex) {

        const depth = parseInt(cell, 10);

        if (!isNaN(depth)) {
          return `<td>${depth === 0 ? '' : '*'.repeat(depth)}</td>`;
        }
      }

      return `<td>${escapeHtml(cell)}</td>`;

    }).join('')
  }</tr>`
).join('')}</tbody>`;      //add star indentation for tree depth if TreeDepth column exists           

    const graphBlock = graphHtml  
      ? `<div class="pstree-graph-block">
           <div class="pstree-graph-title">Interactive Process Graph</div>
           <iframe class="pyvis-frame" sandbox="allow-scripts allow-popups" srcdoc="${graphHtml.replaceAll('&', '&amp;').replaceAll('"', '&quot;')}"></iframe>
         </div>`
      : '';

    outputView.innerHTML = `
      <div class="pstree-result">
        ${graphBlock}
        <div class="output-table-wrap">
          <table class="output-table">${thead}${tbody}</table>
        </div>
      </div>`;
    return;
  }

  outputView.innerHTML = `<pre class="output-pre">${escapeHtml(text || '')}</pre>`;
}

function renderHtmlFrame(container, html, className) {
  container.innerHTML = '';
  const frame = document.createElement('iframe');
  frame.className = className;
  frame.setAttribute('sandbox', 'allow-scripts allow-popups');
  frame.srcdoc = html;
  container.appendChild(frame);
}

// ── TREE OVERLAY ─────────────────────────────────────────────
function closeTreeOverlay() {
  treeOverlayVisible = false;
  const overlay = document.getElementById('treeOverlay');
  if (overlay) { overlay.classList.remove('is-visible'); overlay.setAttribute('aria-hidden', 'true'); }
  const btn = document.getElementById('treeToggle');
  if (btn) btn.textContent = 'Fullscreen Graph';
}

function openTreeOverlay() {
  if (!lastTable || lastPlugin !== 'windows.pstree') return;
  treeOverlayVisible = true;
  const overlay = document.getElementById('treeOverlay');
  if (overlay) { overlay.classList.add('is-visible'); overlay.setAttribute('aria-hidden', 'false'); }
  const btn = document.getElementById('treeToggle');
  if (btn) btn.textContent = 'Close Graph';
  if (lastGraphHtml) {
    renderHtmlFrame(document.getElementById('treeOverlayPanel'), lastGraphHtml, 'pyvis-frame pyvis-frame-overlay');
  }
}

// ── PSTREE LAYOUT (unchanged logic) ─────────────────────────
function renderTreeView(table, containerOrId = 'outputView') {
  const outputView = typeof containerOrId === 'string' ? document.getElementById(containerOrId) : containerOrId;
  if (!outputView) return;
  const headers = table.headers || [];
  const pidIndex = headers.indexOf('PID');
  const ppidIndex = headers.indexOf('PPID');
  const nameIndex = headers.indexOf('ImageFileName');
  const createTimeIndex = headers.indexOf('CreateTime');

  if (pidIndex === -1 || ppidIndex === -1 || nameIndex === -1) {
    outputView.innerHTML = `<pre class="output-pre">Tree view unavailable for this result.</pre>`;
    return;
  }

  const nodes = new Map();
  const children = new Map();

  table.rows.forEach(row => {
    const pid = String(row[pidIndex]);
    const ppid = String(row[ppidIndex]);
    const name = row[nameIndex] || 'unknown';
    const createTime = createTimeIndex !== -1 ? row[createTimeIndex] : '';
    nodes.set(pid, { pid, ppid, name, createTime });
    if (!children.has(ppid)) children.set(ppid, []);
    children.get(ppid).push(pid);
  });

  const roots = Array.from(nodes.values()).filter(n => n.ppid === '0' || n.ppid === 'N/A' || n.ppid === '' || n.ppid === null);
  const rootPids = roots.length ? roots.map(n => n.pid) : Array.from(nodes.keys()).slice(0, 1);

  if (treeExpanded.size === 0) {
    nodes.forEach((node, pid) => { if ((children.get(pid) || []).length > 0) treeExpanded.add(pid); });
  }

  const tree = buildPstreeTree(nodes, children, rootPids);
  outputView.innerHTML = `
    <div class="pstree-shell">
      <div class="pstree-canvas" style="width:${tree.canvasWidth}px; height:${tree.canvasHeight}px;">
        ${renderPstreeMarkup(tree)}
      </div>
    </div>`;

  outputView.querySelectorAll('.pstree-node.is-clickable').forEach(card => {
    const pid = card.getAttribute('data-pid');
    const toggle = () => {
      if (!pid) return;
      if (treeExpanded.has(pid)) treeExpanded.delete(pid);
      else treeExpanded.add(pid);
      renderTreeView(table, outputView);
    };
    card.addEventListener('click', toggle);
    card.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } });
  });
}

function buildPstreeTree(nodes, children, rootPids) {
  const heights = new Map();
  const depths = new Map();
  const visibleChildren = (pid, isRoot = false) => (isRoot || treeExpanded.has(pid)) ? (children.get(pid) || []) : [];

  const measure = (pid, isRoot = false, depth = 0) => {
    const childList = visibleChildren(pid, isRoot);
    depths.set(pid, depth);
    if (!childList.length) { heights.set(pid, TREE_NODE_HEIGHT); return TREE_NODE_HEIGHT; }
    const total = childList.reduce((sum, childPid, idx) => sum + measure(childPid, false, depth + 1) + (idx < childList.length - 1 ? TREE_Y_GAP : 0), 0);
    const h = Math.max(TREE_NODE_HEIGHT, total);
    heights.set(pid, h);
    return h;
  };

  let totalHeight = 0;
  rootPids.forEach((pid, idx) => { totalHeight += measure(pid, true, 0); if (idx < rootPids.length - 1) totalHeight += TREE_ROOT_GAP; });

  const positions = new Map();
  const edges = [];
  let maxDepth = 0;

  const place = (pid, startY, isRoot = false) => {
    const depth = depths.get(pid) || 0;
    const childList = visibleChildren(pid, isRoot);
    const subtree = heights.get(pid) || TREE_NODE_HEIGHT;
    const x = TREE_PADDING_X + depth * TREE_X_GAP;
    const y = startY + ((subtree - TREE_NODE_HEIGHT) / 2);
    positions.set(pid, { x, y });
    if (depth > maxDepth) maxDepth = depth;
    let cursor = startY;
    childList.forEach(childPid => {
      edges.push({ parentPid: pid, childPid });
      place(childPid, cursor, false);
      cursor += (heights.get(childPid) || TREE_NODE_HEIGHT) + TREE_Y_GAP;
    });
  };

  let yCursor = TREE_PADDING_Y;
  rootPids.forEach((pid, idx) => {
    place(pid, yCursor, true);
    yCursor += (heights.get(pid) || TREE_NODE_HEIGHT);
    if (idx < rootPids.length - 1) yCursor += TREE_ROOT_GAP;
  });

  const canvasWidth = Math.max(980, Math.ceil((maxDepth * TREE_X_GAP) + TREE_NODE_WIDTH + (TREE_PADDING_X * 2) + 60));
  const canvasHeight = Math.max(600, Math.ceil(yCursor + TREE_PADDING_Y));

  const graphNodes = Array.from(nodes.values()).map(node => {
    const pos = positions.get(node.pid) || { x: TREE_PADDING_X, y: TREE_PADDING_Y };
    return { pid: node.pid, ppid: node.ppid, name: node.name, createTime: node.createTime, x: pos.x, y: pos.y,
      hasChildren: (children.get(node.pid) || []).length > 0, expanded: treeExpanded.has(node.pid) };
  }).filter(n => positions.has(n.pid));

  return { nodes: graphNodes, edges, positions, canvasWidth, canvasHeight };
}

function renderPstreeMarkup(tree) {
  const lines = tree.edges.map(edge => {
    const parent = tree.positions.get(edge.parentPid);
    const child = tree.positions.get(edge.childPid);
    if (!parent || !child) return '';
    const parentRight = parent.x + TREE_NODE_WIDTH;
    const parentCenterY = parent.y + (TREE_NODE_HEIGHT / 2);
    const childLeft = child.x;
    const childCenterY = child.y + (TREE_NODE_HEIGHT / 2);
    const elbowX = Math.min(parentRight + 34, childLeft - 10);
    return `<path d="M ${parentRight} ${parentCenterY} L ${elbowX} ${parentCenterY} L ${elbowX} ${childCenterY} L ${childLeft} ${childCenterY}" class="tree-edge" stroke-linecap="round" stroke-linejoin="round"/>`;
  }).join('');

  const nodesMarkup = tree.nodes.map(node => `
    <div class="pstree-node ${node.hasChildren ? 'is-clickable' : ''}" data-pid="${escapeHtml(node.pid)}" role="button" tabindex="0" aria-expanded="${node.expanded}" style="left:${node.x}px; top:${node.y}px; width:${TREE_NODE_WIDTH}px; height:${TREE_NODE_HEIGHT}px;">
      <span class="pstree-toggle">${node.hasChildren ? (treeExpanded.has(node.pid) ? '−' : '+') : '•'}</span>
      <span class="pstree-icon"></span>
      <span class="pstree-label">${escapeHtml(node.name)}</span>
    </div>`).join('');

  return `
    <svg class="pstree-svg" width="${tree.canvasWidth}" height="${tree.canvasHeight}" viewBox="0 0 ${tree.canvasWidth} ${tree.canvasHeight}" preserveAspectRatio="xMinYMin meet">${lines}</svg>
    ${nodesMarkup}`;
}

// ── NAVIGATION ───────────────────────────────────────────────
function switchView(view) {
  currentView = view;

  const workspaceView = document.getElementById('workspaceView');
  const dumpsView = document.getElementById('dumpsView');
  const historyView = document.getElementById('historyView');
  const aboutView = document.getElementById('aboutView');
  const categoryNav = document.getElementById('categoryNav');

  workspaceView.style.display = view === 'workspace' ? 'flex' : 'none';
  dumpsView.style.display = view === 'dumps' ? 'block' : 'none';
  historyView.style.display = view === 'history' ? 'block' : 'none';
  aboutView.style.display = view === 'about' ? 'block' : 'none';
  categoryNav.style.display = view === 'workspace' ? 'flex' : 'none';

  // Adjust the workspace body's top offset depending on whether the category tab bar is shown
  workspaceView.style.top = view === 'workspace'
    ? 'calc(var(--topbar-h) + var(--tabbar-h))'
    : 'var(--topbar-h)';

  const navMap = {
    workspace: 'navWorkspace',
    dumps: 'navDumps',
    history: 'navHistory',
    about: 'navAbout',
  };
  Object.entries(navMap).forEach(([key, id]) => {
    document.getElementById(id).classList.toggle('active', key === view);
  });

  if (view === 'dumps') renderDumpsPage();
  if (view === 'history') renderHistoryPage();
  if (view === 'about') renderAboutPage();
}

// ── DUMPS PAGE ───────────────────────────────────────────────
function renderDumpsPage() {
  const list = document.getElementById('dumpsList');
  if (!list) return;

  if (!allFiles.length) {
    list.innerHTML = '<div class="dumps-empty">No memory dumps uploaded yet. Click "Upload Dump" to get started.</div>';
    return;
  }

  list.innerHTML = allFiles.map(file => {
    const isActive = file.filename === activeFilename;
    return `
      <div class="dump-row ${isActive ? 'is-active' : ''}" data-filename="${escapeHtml(file.filename)}">
        <div class="dump-row-main">
          <div class="dump-row-top">
            ${isActive ? '<span class="badge badge-active">Active</span>' : ''}
            <span class="dump-row-name">${escapeHtml(file.filename)}</span>
          </div>
          <div class="dump-row-hash">${escapeHtml(file.hash)}</div>
          <div class="dump-row-meta">
            <div class="dump-row-meta-item"><label>Size</label><span>${escapeHtml(formatFileSize(file.size) || '—')}</span></div>
            <div class="dump-row-meta-item"><label>OS</label><span>Unknown</span></div>
            <div class="dump-row-meta-item"><label>Tool</label><span>-</span></div>
            <div class="dump-row-meta-item"><label>Uploaded</label><span>${escapeHtml(file.mtime || '—')}</span></div>
          </div>
        </div>
        <div class="dump-row-actions">
          ${isActive
            ? '<button class="action-btn active-label" disabled>Active</button>'
            : `<button class="action-btn primary set-active-btn">Set Active</button>`}
          <button class="action-btn danger delete-btn">Delete</button>
        </div>
      </div>`;
  }).join('');

  list.querySelectorAll('.set-active-btn').forEach(btn => {
    btn.addEventListener('click', (e) => {
      const filename = e.target.closest('.dump-row').getAttribute('data-filename');
      setActiveDump(filename);
    });
  });

  list.querySelectorAll('.delete-btn').forEach(btn => {
    btn.addEventListener('click', (e) => {
      const filename = e.target.closest('.dump-row').getAttribute('data-filename');
      deleteDump(filename);
    });
  });
}

function setActiveDump(filename) {
  activeFilename = filename;
  const sel = document.getElementById('selectedFile');
  if (sel) sel.value = filename;
  updateActiveDumpCard(filename);
  renderDumpsPage();
}

async function deleteDump(filename) {
  if (!confirm(`Delete "${filename}"? This cannot be undone.`)) return;
  try {
    const res = await fetch('/delete-upload', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filename })
    });
    const data = await res.json();
    if (!res.ok) {
      alert('Delete failed: ' + (data.error || res.statusText));
      return;
    }
    if (filename === activeFilename) activeFilename = null;
    await refreshFileListFromServer();
    renderDumpsPage();
  } catch (err) {
    alert('Delete failed: ' + err.message);
  }
}

// ── HISTORY PAGE ─────────────────────────────────────────────
function getHistory() {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    return raw ? JSON.parse(raw) : [];
  } catch (err) {
    return [];
  }
}

function saveHistory(entries) {
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(entries.slice(0, 200)));
  } catch (err) {
    // storage unavailable - ignore
  }
}

function recordHistoryEntry(plugin, data) {
  const success = data && data.returncode === 0 && !data.error;
  let threats = '-';
  if (data && Array.isArray(data.malfind)) {
    threats = data.malfind.length > 0 ? String(data.malfind.length) : '0';
  }
  const entry = {
    date: new Date().toISOString(),
    filename: activeFilename || '—',
    plugin,
    category: currentCategory,
    status: success ? 'success' : 'error',
    threats,
  };
  const entries = getHistory();
  entries.unshift(entry);
  saveHistory(entries);
  if (currentView === 'history') renderHistoryPage();
}

function formatHistoryDate(iso) {
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function renderHistoryPage() {
  const body = document.getElementById('historyBody');
  if (!body) return;
  const search = (document.getElementById('historySearch').value || '').trim().toLowerCase();
  let entries = getHistory();
  if (search) {
    entries = entries.filter(e =>
      e.plugin.toLowerCase().includes(search) ||
      e.category.toLowerCase().includes(search) ||
      e.filename.toLowerCase().includes(search)
    );
  }

  if (!entries.length) {
    body.innerHTML = `<tr><td colspan="6" class="history-empty">No analysis history found.</td></tr>`;
    return;
  }

  body.innerHTML = entries.map(e => `
    <tr>
      <td>${escapeHtml(formatHistoryDate(e.date))}</td>
      <td>${escapeHtml(e.filename)}</td>
      <td class="history-plugin-name">${escapeHtml(e.plugin)}</td>
      <td>${escapeHtml(e.category)}</td>
      <td><span class="status-pill ${e.status === 'success' ? 'success' : 'error'}">${e.status === 'success' ? 'Success' : 'Error'}</span></td>
      <td>${escapeHtml(e.threats)}</td>
    </tr>`).join('');
}

// ── ABOUT PAGE ───────────────────────────────────────────────
function renderAboutPage() {
  const container = document.getElementById('aboutPluginList');
  if (!container) return;
  if (container.dataset.rendered) return; // static content - render once

  container.innerHTML = Object.entries(PLUGIN_CATEGORIES).map(([category, plugins]) => `
    <div class="about-plugin-category">
      <div class="about-plugin-category-title">${escapeHtml(category)}</div>
      <div class="about-plugin-grid">
        ${plugins.map(p => `
          <div class="about-plugin-item">
            <div class="about-plugin-item-name">${escapeHtml(p.plugin)}</div>
            <div class="about-plugin-item-desc">${escapeHtml(p.desc)}</div>
          </div>`).join('')}
      </div>
    </div>`).join('');

  container.dataset.rendered = 'true';
}

// ── INIT ─────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  refreshFileList();
  showCommandDescription();
  renderCategoryNav();
  renderPluginList();
  switchView('workspace');

  // Top nav buttons switch between pages
  document.getElementById('navWorkspace').addEventListener('click', () => switchView('workspace'));
  document.getElementById('navDumps').addEventListener('click', () => switchView('dumps'));
  document.getElementById('navHistory').addEventListener('click', () => switchView('history'));
  document.getElementById('navAbout').addEventListener('click', () => switchView('about'));

  // History search filter
  document.getElementById('historySearch').addEventListener('input', renderHistoryPage);

  // Sidebar upload button + Dumps page upload button both trigger the file picker
  const triggerUpload = () => document.getElementById('dumpInput').click();
  document.getElementById('uploadTrigger').addEventListener('click', triggerUpload);
  document.getElementById('dumpsUploadBtn').addEventListener('click', triggerUpload);

  // Upload trigger
  const dumpInput = document.getElementById('dumpInput');
  dumpInput.addEventListener('change', async () => {
    if (!dumpInput.files.length) return;
    const fd = new FormData();
    fd.append('dump', dumpInput.files[0]);
    setStatus('running', 'Uploading…');
    const res = await fetch('/upload', { method: 'POST', body: fd });
    const data = await res.json();
    if (data.filename) {
      await refreshFileListFromServer();
      const sel = document.getElementById('selectedFile');
      sel.value = data.filename;
      activeFilename = data.filename;
      updateActiveDumpCard(data.filename);
      setStatus('ready', 'Uploaded — ' + data.filename);
      showOutputText(`Uploaded: ${data.filename}\nSHA-256: ${data.hash || 'unavailable'}`);
    } else {
      setStatus('error', 'Upload failed');
      showOutputText(JSON.stringify(data, null, 2));
    }
    dumpInput.value = '';
  });

  // Tree toggle
  const treeToggle = document.getElementById('treeToggle');
  treeToggle.addEventListener('click', () => {
    if (!lastTable || lastPlugin !== 'windows.pstree') return;
    treeOverlayVisible ? closeTreeOverlay() : openTreeOverlay();
  });

  // Tree overlay close
  document.getElementById('treeOverlayClose').addEventListener('click', closeTreeOverlay);
  document.getElementById('treeOverlay').addEventListener('click', e => {
    if (e.target === document.getElementById('treeOverlay')) closeTreeOverlay();
  });
});