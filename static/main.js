const PLUGIN_CATEGORIES = {
  'Processes': [
    { plugin: 'windows.pslist', desc: 'List all active processes in the dump' },
    { plugin: 'windows.pstree', desc: 'Show process tree hierarchy with parent-child relationships' },
    { plugin: 'windows.psscan', desc: 'Scan for process structures in memory' },
    { plugin: 'windows.psxview', desc: 'Cross-view of process structures from multiple sources' },
    { plugin: 'windows.cmdline', desc: 'Extract command line arguments for each process' },
    { plugin: 'windows.envars', desc: 'Display environment variables for processes' }
  ],
  'Threads': [
    { plugin: 'windows.thrdscan', desc: 'Scan for thread structures in memory' },
    { plugin: 'windows.suspended_threads', desc: 'Find suspended threads that may indicate injection' },
    { plugin: 'windows.suspicious_threads', desc: 'Identify threads with suspicious characteristics' }
  ],
  'Memory': [
    { plugin: 'windows.memmap', desc: 'Display virtual address space memory map for processes' },
    { plugin: 'windows.vadinfo', desc: 'Show Virtual Address Descriptors and memory regions' },
    { plugin: 'windows.vadyarascan', desc: 'Scan VAD regions with YARA rules for malware patterns' },
    { plugin: 'windows.strings', desc: 'Extract strings from memory dump' },
    { plugin: 'windows.malfind', desc: 'Find injected or suspicious memory regions' },
    { plugin: 'windows.virtmap', desc: 'Display virtual memory map information' }
  ],
  'Modules & DLLs': [
    { plugin: 'windows.dlllist', desc: 'List DLLs loaded by each process' },
    { plugin: 'windows.ldrmodules', desc: 'Check DLL list visibility across multiple loader structures' },
    { plugin: 'windows.modules', desc: 'List kernel-loaded modules' },
    { plugin: 'windows.modscan', desc: 'Scan for kernel module structures in memory' },
    { plugin: 'windows.moddump', desc: 'Extract kernel modules from memory' },
    { plugin: 'windows.iat', desc: 'Display Import Address Table entries' }
  ],
  'Executables': [
    { plugin: 'windows.pedump', desc: 'Dump and analyze PE file headers and sections' },
    { plugin: 'windows.pe_symbols', desc: 'Extract PE symbols and debug information' },
    { plugin: 'windows.verinfo', desc: 'Display PE version information' },
    { plugin: 'windows.hollowprocesses', desc: 'Find processes that may be hollowed or replaced' },
    { plugin: 'windows.processghosting', desc: 'Detect process ghosting malware technique' }
  ],
  'Network': [
    { plugin: 'windows.netscan', desc: 'Scan for network connections and listening ports' },
    { plugin: 'windows.netstat', desc: 'Display network connections similar to netstat command' }
  ],
  'Registry': [
    { plugin: 'windows.registry.hivelist', desc: 'List registry hives in memory' },
    { plugin: 'windows.registry.hivescan', desc: 'Scan for registry hive structures' },
    { plugin: 'windows.registry.printkey', desc: 'Print registry key contents' },
    { plugin: 'windows.registry.hashdump', desc: 'Extract SAM registry hashes' },
    { plugin: 'windows.registry.lsadump', desc: 'Extract LSA secrets from registry' },
    { plugin: 'windows.registry.cachedump', desc: 'Extract cached domain credentials' },
    { plugin: 'windows.registry.userassist', desc: 'Display UserAssist registry data for user activity' },
    { plugin: 'windows.registry.amcache', desc: 'Parse Application Compatibility Cache' },
    { plugin: 'windows.registry.certificates', desc: 'Extract certificates from registry' },
    { plugin: 'windows.registry.scheduled_tasks', desc: 'List scheduled tasks from registry' },
    { plugin: 'windows.registry.getcellroutine', desc: 'Get registry cell routine information' }
  ],
  'File System': [
    { plugin: 'windows.filescan', desc: 'Scan for file object structures in memory' },
    { plugin: 'windows.dumpfiles', desc: 'Extract files from memory based on file objects' },
    { plugin: 'windows.mftscan', desc: 'Scan for Master File Table entries' },
    { plugin: 'windows.symlinkscan', desc: 'Scan for symbolic link structures' }
  ],
  'Drivers & Kernel': [
    { plugin: 'windows.driverscan', desc: 'Scan for driver structures in kernel memory' },
    { plugin: 'windows.drivermodule', desc: 'Display loaded driver modules' },
    { plugin: 'windows.driverirp', desc: 'Show driver IRP (I/O Request Packet) dispatch tables' },
    { plugin: 'windows.poolscanner', desc: 'Scan kernel pool memory for structures' },
    { plugin: 'windows.bigpools', desc: 'Display big pool allocations' },
    { plugin: 'windows.callbacks', desc: 'List kernel callbacks (shutdown, thread, module)' },
    { plugin: 'windows.devicetree', desc: 'Display device tree structure' },
    { plugin: 'windows.gditimers', desc: 'List GDI timer objects' },
    { plugin: 'windows.ssdt', desc: 'Display System Service Descriptor Table' },
    { plugin: 'windows.direct_system_calls', desc: 'Check for direct system calls (rootkit detection)' }
  ],
  'Services': [
    { plugin: 'windows.svclist', desc: 'List Windows services' },
    { plugin: 'windows.svcscan', desc: 'Scan for service structures in memory' },
    { plugin: 'windows.svcdiff', desc: 'Compare service list across multiple sources' },
    { plugin: 'windows.scheduled_tasks', desc: 'List scheduled tasks from the dump' }
  ],
  'UI & Sessions': [
    { plugin: 'windows.desktops', desc: 'List desktop objects and window stations' },
    { plugin: 'windows.deskscan', desc: 'Scan for desktop structures' },
    { plugin: 'windows.windowstations', desc: 'Display window station objects' },
    { plugin: 'windows.consoles', desc: 'Extract console screen buffers' },
    { plugin: 'windows.cmdscan', desc: 'Recover command history from console' },
    { plugin: 'windows.sessions', desc: 'Display user session information' }
  ],
  'Handles & Privileges': [
    { plugin: 'windows.handles', desc: 'List open handles for each process' },
    { plugin: 'windows.privileges', desc: 'Display process privilege information' },
    { plugin: 'windows.getsids', desc: 'Extract SIDs (Security Identifiers) from processes' },
    { plugin: 'windows.getservicesids', desc: 'Get SIDs for system services' }
  ],
  'Jobs': [
    { plugin: 'windows.joblinks', desc: 'Display job object linkage information' }
  ],
  'System Info': [
    { plugin: 'windows.info', desc: 'Display core system and kernel information' },
    { plugin: 'windows.kpcrs', desc: 'Display kernel processor control regions' },
    { plugin: 'windows.debugregisters', desc: 'Show debug register contents' },
    { plugin: 'windows.crashinfo', desc: 'Extract crash dump information' },
    { plugin: 'windows.shimcachemem', desc: 'Display Shim Cache data' },
    { plugin: 'windows.statistics', desc: 'Show various memory statistics' },
    { plugin: 'windows.skeleton_key_check', desc: 'Check for Skeleton Key rootkit presence' }
  ]
};

const COMMAND_DESCRIPTIONS = {
  'windows.info': { name: 'windows.info', args: '-f <memory dump> windows.info', description: 'Displays core Windows image and kernel information to confirm the dump can be interpreted correctly.' },
  'windows.pslist': { name: 'windows.pslist', args: '-f <memory dump> windows.pslist', description: 'Lists active processes and their IDs from the memory image.' },
  'windows.pstree': { name: 'windows.pstree', args: '-f <memory dump> windows.pstree', description: 'Shows the parent-child process hierarchy so you can trace process lineage.' },
  'windows.malfind': { name: 'windows.malfind', args: '-f <memory dump> windows.malfind', description: 'Searches for suspicious or injected memory regions that may indicate malware activity.' },
  'windows.cmdline': { name: 'windows.cmdline', args: '-f <memory dump> windows.cmdline', description: 'Extracts command line arguments passed to each process at execution time.' },
  'windows.envars': { name: 'windows.envars', args: '-f <memory dump> windows.envars', description: 'Displays environment variables associated with each process.' },
  'windows.handles': { name: 'windows.handles', args: '-f <memory dump> windows.handles', description: 'Lists all open handles (files, keys, events, etc.) for each process.' },
  'windows.privileges': { name: 'windows.privileges', args: '-f <memory dump> windows.privileges', description: 'Shows privilege information for each process including enabled and disabled privileges.' },
  'windows.psscan': { name: 'windows.psscan', args: '-f <memory dump> windows.psscan', description: 'Scans the entire memory dump for process structures, finding hidden or terminated processes.' },
  'windows.psxview': { name: 'windows.psxview', args: '-f <memory dump> windows.psxview', description: 'Cross-references process structures across multiple data sources to detect process hiding.' },
  'windows.sessions': { name: 'windows.sessions', args: '-f <memory dump> windows.sessions', description: 'Displays user session information including session IDs and connected users.' },
  'windows.suspended_threads': { name: 'windows.suspended_threads', args: '-f <memory dump> windows.suspended_threads', description: 'Identifies suspended threads which may indicate code injection or malware activity.' },
  'windows.suspicious_threads': { name: 'windows.suspicious_threads', args: '-f <memory dump> windows.suspicious_threads', description: 'Detects threads with suspicious characteristics like unusual start addresses.' },
  'windows.thrdscan': { name: 'windows.thrdscan', args: '-f <memory dump> windows.thrdscan', description: 'Scans for thread structures in memory, finding all threads regardless of visibility.' },
  'windows.dlllist': { name: 'windows.dlllist', args: '-f <memory dump> windows.dlllist', description: 'Lists all DLLs loaded by each process including base addresses and paths.' },
  'windows.ldrmodules': { name: 'windows.ldrmodules', args: '-f <memory dump> windows.ldrmodules', description: 'Checks DLL visibility across multiple loader structures to detect DLL injection.' },
  'windows.malfind': { name: 'windows.malfind', args: '-f <memory dump> windows.malfind', description: 'Finds injected code, suspicious memory regions, and potential malware artifacts.' },
  'windows.memmap': { name: 'windows.memmap', args: '-f <memory dump> windows.memmap', description: 'Displays the virtual address space memory map including page protections for each process.' },
  'windows.pe_symbols': { name: 'windows.pe_symbols', args: '-f <memory dump> windows.pe_symbols', description: 'Extracts PE symbols and debug information from executables in memory.' },
  'windows.pedump': { name: 'windows.pedump', args: '-f <memory dump> windows.pedump', description: 'Dumps and analyzes PE file headers, sections, and import/export tables.' },
  'windows.strings': { name: 'windows.strings', args: '-f <memory dump> windows.strings', description: 'Extracts readable ASCII and Unicode strings from the memory dump.' },
  'windows.vadinfo': { name: 'windows.vadinfo', args: '-f <memory dump> windows.vadinfo', description: 'Shows Virtual Address Descriptors detailing memory regions and their protection levels.' },
  'windows.vadyarascan': { name: 'windows.vadyarascan', args: '-f <memory dump> windows.vadyarascan', description: 'Scans VAD regions with YARA rules to detect malware patterns and signatures.' },
  'windows.verinfo': { name: 'windows.verinfo', args: '-f <memory dump> windows.verinfo', description: 'Displays version information from PE files including product and file versions.' },
  'windows.virtmap': { name: 'windows.virtmap', args: '-f <memory dump> windows.virtmap', description: 'Shows the virtual memory map and address space layout for processes.' },
  'windows.netscan': { name: 'windows.netscan', args: '-f <memory dump> windows.netscan', description: 'Scans for network connections and listening ports in the memory dump.' },
  'windows.netstat': { name: 'windows.netstat', args: '-f <memory dump> windows.netstat', description: 'Displays network connections similar to the Windows netstat command.' },
  'windows.registry.amcache': { name: 'windows.registry.amcache', args: '-f <memory dump> windows.registry.amcache', description: 'Parses Application Compatibility Cache to track recently executed programs.' },
  'windows.registry.cachedump': { name: 'windows.registry.cachedump', args: '-f <memory dump> windows.registry.cachedump', description: 'Extracts cached domain credentials from registry hives.' },
  'windows.registry.certificates': { name: 'windows.registry.certificates', args: '-f <memory dump> windows.registry.certificates', description: 'Extracts certificates stored in the Windows registry.' },
  'windows.registry.getcellroutine': { name: 'windows.registry.getcellroutine', args: '-f <memory dump> windows.registry.getcellroutine', description: 'Gets registry cell routine information for advanced analysis.' },
  'windows.registry.hashdump': { name: 'windows.registry.hashdump', args: '-f <memory dump> windows.registry.hashdump', description: 'Extracts password hashes from the SAM registry hive.' },
  'windows.registry.hivelist': { name: 'windows.registry.hivelist', args: '-f <memory dump> windows.registry.hivelist', description: 'Lists all registry hives present in the memory dump.' },
  'windows.registry.hivescan': { name: 'windows.registry.hivescan', args: '-f <memory dump> windows.registry.hivescan', description: 'Scans memory for registry hive structures.' },
  'windows.registry.lsadump': { name: 'windows.registry.lsadump', args: '-f <memory dump> windows.registry.lsadump', description: 'Extracts LSA secrets including cached credentials and system keys.' },
  'windows.registry.printkey': { name: 'windows.registry.printkey', args: '-f <memory dump> windows.registry.printkey', description: 'Prints the contents of a specified registry key.' },
  'windows.registry.scheduled_tasks': { name: 'windows.registry.scheduled_tasks', args: '-f <memory dump> windows.registry.scheduled_tasks', description: 'Lists scheduled tasks stored in the registry.' },
  'windows.registry.userassist': { name: 'windows.registry.userassist', args: '-f <memory dump> windows.registry.userassist', description: 'Displays UserAssist registry data showing user application execution history.' },
  'windows.joblinks': { name: 'windows.joblinks', args: '-f <memory dump> windows.joblinks', description: 'Displays job object linkage information for process groups.' },
  'windows.scheduled_tasks': { name: 'windows.scheduled_tasks', args: '-f <memory dump> windows.scheduled_tasks', description: 'Lists scheduled tasks from the dump.' },
  'windows.svcdiff': { name: 'windows.svcdiff', args: '-f <memory dump> windows.svcdiff', description: 'Compares service lists across multiple sources to detect service manipulation.' },
  'windows.svclist': { name: 'windows.svclist', args: '-f <memory dump> windows.svclist', description: 'Lists all Windows services including their display names and statuses.' },
  'windows.svcscan': { name: 'windows.svcscan', args: '-f <memory dump> windows.svcscan', description: 'Scans for service structures in kernel memory.' },
  'windows.bigpools': { name: 'windows.bigpools', args: '-f <memory dump> windows.bigpools', description: 'Displays big pool allocations from kernel memory.' },
  'windows.callbacks': { name: 'windows.callbacks', args: '-f <memory dump> windows.callbacks', description: 'Lists kernel callbacks including shutdown, thread, and module load callbacks.' },
  'windows.devicetree': { name: 'windows.devicetree', args: '-f <memory dump> windows.devicetree', description: 'Displays the Windows device tree structure.' },
  'windows.driverirp': { name: 'windows.driverirp', args: '-f <memory dump> windows.driverirp', description: 'Shows driver IRP (I/O Request Packet) dispatch table entries.' },
  'windows.drivermodule': { name: 'windows.drivermodule', args: '-f <memory dump> windows.drivermodule', description: 'Displays loaded kernel driver modules.' },
  'windows.driverscan': { name: 'windows.driverscan', args: '-f <memory dump> windows.driverscan', description: 'Scans for driver structures in kernel memory to find all loaded drivers.' },
  'windows.gditimers': { name: 'windows.gditimers', args: '-f <memory dump> windows.gditimers', description: 'Lists GDI timer objects.' },
  'windows.moddump': { name: 'windows.moddump', args: '-f <memory dump> windows.moddump', description: 'Extracts kernel modules from memory to disk.' },
  'windows.modules': { name: 'windows.modules', args: '-f <memory dump> windows.modules', description: 'Lists kernel-loaded modules and their base addresses.' },
  'windows.modscan': { name: 'windows.modscan', args: '-f <memory dump> windows.modscan', description: 'Scans for kernel module structures in memory.' },
  'windows.poolscanner': { name: 'windows.poolscanner', args: '-f <memory dump> windows.poolscanner', description: 'Scans kernel pool memory for specific structures.' },
  'windows.ssdt': { name: 'windows.ssdt', args: '-f <memory dump> windows.ssdt', description: 'Displays the System Service Descriptor Table for system call detection.' },
  'windows.direct_system_calls': { name: 'windows.direct_system_calls', args: '-f <memory dump> windows.direct_system_calls', description: 'Checks for direct system calls which may indicate rootkit activity.' },
  'windows.hollowprocesses': { name: 'windows.hollowprocesses', args: '-f <memory dump> windows.hollowprocesses', description: 'Detects processes that may be hollowed or have replaced image sections.' },
  'windows.iat': { name: 'windows.iat', args: '-f <memory dump> windows.iat', description: 'Displays Import Address Table entries for process analysis.' },
  'windows.processghosting': { name: 'windows.processghosting', args: '-f <memory dump> windows.processghosting', description: 'Detects the process ghosting malware evasion technique.' },
  'windows.skeleton_key_check': { name: 'windows.skeleton_key_check', args: '-f <memory dump> windows.skeleton_key_check', description: 'Checks for Skeleton Key rootkit presence and infection indicators.' },
  'windows.dumpfiles': { name: 'windows.dumpfiles', args: '-f <memory dump> windows.dumpfiles', description: 'Extracts files from memory based on file object structures.' },
  'windows.filescan': { name: 'windows.filescan', args: '-f <memory dump> windows.filescan', description: 'Scans for file object structures in memory.' },
  'windows.mftscan': { name: 'windows.mftscan', args: '-f <memory dump> windows.mftscan', description: 'Scans for Master File Table entries from NTFS filesystem.' },
  'windows.symlinkscan': { name: 'windows.symlinkscan', args: '-f <memory dump> windows.symlinkscan', description: 'Scans for symbolic link structures in memory.' },
  'windows.cmdscan': { name: 'windows.cmdscan', args: '-f <memory dump> windows.cmdscan', description: 'Recovers command history from console screen buffers.' },
  'windows.consoles': { name: 'windows.consoles', args: '-f <memory dump> windows.consoles', description: 'Extracts console screen buffers to recover command history.' },
  'windows.desktops': { name: 'windows.desktops', args: '-f <memory dump> windows.desktops', description: 'Lists desktop objects and window stations.' },
  'windows.deskscan': { name: 'windows.deskscan', args: '-f <memory dump> windows.deskscan', description: 'Scans for desktop structures in memory.' },
  'windows.windowstations': { name: 'windows.windowstations', args: '-f <memory dump> windows.windowstations', description: 'Displays window station objects in the dump.' },
  'windows.crashinfo': { name: 'windows.crashinfo', args: '-f <memory dump> windows.crashinfo', description: 'Extracts crash dump information from memory.' },
  'windows.debugregisters': { name: 'windows.debugregisters', args: '-f <memory dump> windows.debugregisters', description: 'Shows debug register contents for processor analysis.' },
  'windows.getservicesids': { name: 'windows.getservicesids', args: '-f <memory dump> windows.getservicesids', description: 'Extracts Security Identifiers (SIDs) for system services.' },
  'windows.getsids': { name: 'windows.getsids', args: '-f <memory dump> windows.getsids', description: 'Extracts Security Identifiers from process structures.' },
  'windows.kpcrs': { name: 'windows.kpcrs', args: '-f <memory dump> windows.kpcrs', description: 'Displays kernel processor control regions for each CPU.' },
  'windows.shimcachemem': { name: 'windows.shimcachemem', args: '-f <memory dump> windows.shimcachemem', description: 'Displays Shim Cache data for application compatibility tracking.' },
  'windows.statistics': { name: 'windows.statistics', args: '-f <memory dump> windows.statistics', description: 'Shows various memory and system statistics from the dump.' }
};

let lastOutput = '';
let lastTable = null;
let lastPlugin = null;
let lastGraphHtml = '';
let treeExpanded = new Set();
let treeOverlayVisible = false;
let currentCategory = 'Processes';

const TREE_NODE_WIDTH = 180;
const TREE_NODE_HEIGHT = 30;
const TREE_X_GAP = 236;
const TREE_Y_GAP = 14;
const TREE_PADDING_X = 16;
const TREE_PADDING_Y = 16;
const TREE_ROOT_GAP = 24;
const GRAPH_NODE_WIDTH = 190;
const GRAPH_NODE_HEIGHT = 66;
const GRAPH_X_GAP = 80;
const GRAPH_Y_GAP = 122;
const GRAPH_PADDING_X = 70;
const GRAPH_PADDING_Y = 54;

function showCommandDescription(plugin) {
  const info = COMMAND_DESCRIPTIONS[plugin];
  const commandName = document.getElementById('commandName');
  const commandArgs = document.getElementById('commandArgs');
  const commandDescription = document.getElementById('commandDescription');

  if (!info) {
    commandName.textContent = 'No plugin selected';
    commandArgs.textContent = 'Choose a plugin to see its command description';
    commandDescription.textContent = 'Pick a Windows plugin from the list to view what it does before running it.';
    return;
  }

  commandName.textContent = info.name;
  commandArgs.textContent = info.args;
  commandDescription.textContent = info.description;
}

function renderCategoryNav() {
  const categoryNav = document.getElementById('categoryNav');
  if (!categoryNav) return;
  categoryNav.innerHTML = '';
  
  Object.keys(PLUGIN_CATEGORIES).forEach(cat => {
    const btn = document.createElement('button');
    btn.className = `category-btn ${cat === currentCategory ? 'active' : ''}`;
    btn.textContent = cat;
    btn.addEventListener('click', () => selectCategory(cat));
    categoryNav.appendChild(btn);
  });
}

function selectCategory(category) {
  currentCategory = category;
  renderCategoryNav();
  renderPluginList();
}

function renderPluginList() {
  const pluginList = document.getElementById('pluginList');
  const categoryTitle = document.getElementById('categoryTitle');
  if (!pluginList) return;
  
  const plugins = PLUGIN_CATEGORIES[currentCategory] || [];
  categoryTitle.textContent = currentCategory;
  pluginList.innerHTML = '';
  
  if (plugins.length === 0) {
    pluginList.innerHTML = '<p style="color: var(--muted); font-size: 0.9rem;">No plugins available in this category yet.</p>';
    return;
  }
  
  plugins.forEach(({ plugin, desc }) => {
    const btn = document.createElement('button');
    btn.className = 'plugin-item';
    btn.innerHTML = `
      <span class="plugin-item-name">${plugin}</span>
      <span class="plugin-item-desc">${desc}</span>
    `;
    btn.addEventListener('click', () => {
      document.querySelectorAll('.plugin-item').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      showCommandDescription(plugin);
      runPlugin(plugin);
    });
    pluginList.appendChild(btn);
  });
}

function closeTreeOverlay() {
  treeOverlayVisible = false;
  const treeOverlay = document.getElementById('treeOverlay');
  if (treeOverlay) {
    treeOverlay.classList.remove('is-visible');
    treeOverlay.setAttribute('aria-hidden', 'true');
  }
  const treeToggle = document.getElementById('treeToggle');
  if (treeToggle) treeToggle.textContent = 'Fullscreen Graph';
}

function openTreeOverlay() {
  if (!lastTable || lastPlugin !== 'windows.pstree') return;
  treeOverlayVisible = true;
  const treeOverlay = document.getElementById('treeOverlay');
  const treeOverlayPanel = document.getElementById('treeOverlayPanel');
  if (treeOverlay) {
    treeOverlay.classList.add('is-visible');
    treeOverlay.setAttribute('aria-hidden', 'false');
  }
  const treeToggle = document.getElementById('treeToggle');
  if (treeToggle) treeToggle.textContent = 'Close Graph';
  if (lastGraphHtml && treeOverlayPanel) {
    renderHtmlFrame(treeOverlayPanel, lastGraphHtml, 'pyvis-frame pyvis-frame-overlay');
  }
}

async function runPlugin(plugin) {
  const sel = document.getElementById('selectedFile');
  if (!sel || !sel.value) return alert('No file selected');
  showCommandDescription(plugin);
  lastPlugin = plugin;
  if (plugin === 'windows.pstree') treeExpanded = new Set();
  closeTreeOverlay();
  renderOutput('Running ' + plugin + '...');
  const res = await fetch('/run-plugin', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ filename: sel.value, plugin })
  });
  const data = await res.json();
  if (data.graph_html) renderOutput(data.output, data.table, data.graph_html);
  else if (data.table) renderOutput(data.output, data.table);
  else if (data.output) renderOutput(data.output);
  else renderOutput(JSON.stringify(data, null, 2));
}

function renderOutput(text, table, graphHtml = '') {
  const outputView = document.getElementById('outputView');
  const treeToggle = document.getElementById('treeToggle');
  const treeOverlay = document.getElementById('treeOverlay');

  lastOutput = text || '';
  lastTable = table || null;
  lastGraphHtml = graphHtml || '';

  if (lastPlugin === 'windows.pstree' && lastTable) {
    if (treeToggle) {
      treeToggle.disabled = false;
      treeToggle.textContent = treeOverlayVisible ? 'Close Graph' : 'Fullscreen Graph';
    }
  } else {
    if (treeToggle) treeToggle.disabled = true;
    treeExpanded = new Set();
    treeOverlayVisible = false;
    if (treeToggle) treeToggle.textContent = 'Fullscreen Graph';
    if (treeOverlay) {
      treeOverlay.classList.remove('is-visible');
      treeOverlay.setAttribute('aria-hidden', 'true');
    }
  }

  if (table && table.headers && table.rows) {
    const thead = `<thead><tr>${table.headers.map(header => `<th>${header}</th>`).join('')}</tr></thead>`;
    const tbody = `<tbody>${table.rows.map(row => `<tr>${row.map(cell => `<td>${cell}</td>`).join('')}</tr>`).join('')}</tbody>`;
    const graphBlock = graphHtml
      ? `
        <div class="pstree-graph-block">
          <div class="pstree-graph-title">Interactive process graph</div>
          <iframe class="pyvis-frame" sandbox="allow-scripts allow-popups" srcdoc="${graphHtml.replaceAll('&', '&amp;').replaceAll('"', '&quot;')}"></iframe>
        </div>
      `
      : '';
    outputView.innerHTML = `
      <div class="pstree-result">
        ${graphBlock}
        <table class="output-table">${thead}${tbody}</table>
      </div>
    `;
    return;
  }

  outputView.innerHTML = `<pre id="outputText"></pre>`;
  outputView.querySelector('#outputText').textContent = text || '';
}

function renderHtmlFrame(container, html, className) {
  container.innerHTML = '';
  const frame = document.createElement('iframe');
  frame.className = className;
  frame.setAttribute('sandbox', 'allow-scripts allow-popups');
  frame.srcdoc = html;
  container.appendChild(frame);
}

function renderTreeView(table, containerOrId = 'outputView') {
  const outputView = typeof containerOrId === 'string'
    ? document.getElementById(containerOrId)
    : containerOrId;
  if (!outputView) return;
  const headers = table.headers || [];
  const pidIndex = headers.indexOf('PID');
  const ppidIndex = headers.indexOf('PPID');
  const nameIndex = headers.indexOf('ImageFileName');
  const createTimeIndex = headers.indexOf('CreateTime');

  if (pidIndex === -1 || ppidIndex === -1 || nameIndex === -1) {
    outputView.innerHTML = `<pre id="outputText">Tree view is unavailable for this result.</pre>`;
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

  const roots = Array.from(nodes.values()).filter(node => node.ppid === '0' || node.ppid === 'N/A' || node.ppid === '' || node.ppid === null);
  const rootPids = roots.length ? roots.map(node => node.pid) : Array.from(nodes.keys()).slice(0, 1);

  if (treeExpanded.size === 0) {
    nodes.forEach((node, pid) => {
      if ((children.get(pid) || []).length > 0) {
        treeExpanded.add(pid);
      }
    });
  }

  const tree = buildPstreeTree(nodes, children, rootPids);

  outputView.innerHTML = `
    <div class="pstree-shell">
      <div class="pstree-title">Process tree</div>
      <div class="pstree-canvas" style="width: ${tree.canvasWidth}px; height: ${tree.canvasHeight}px;">
        ${renderPstreeMarkup(tree)}
      </div>
    </div>
  `;

  outputView.querySelectorAll('.pstree-node.is-clickable').forEach(card => {
    const pid = card.getAttribute('data-pid');
    const toggle = () => {
      if (!pid) return;
      if (treeExpanded.has(pid)) treeExpanded.delete(pid);
      else treeExpanded.add(pid);
      renderTreeView(table, outputView);
    };
    card.addEventListener('click', toggle);
    card.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        toggle();
      }
    });
  });
}

function buildPstreeTree(nodes, children, rootPids) {
  const heights = new Map();
  const depths = new Map();
  const visibleChildren = (pid, isRoot = false) => (isRoot || treeExpanded.has(pid)) ? (children.get(pid) || []) : [];

  const measure = (pid, isRoot = false, depth = 0) => {
    const childList = visibleChildren(pid, isRoot);
    depths.set(pid, depth);
    if (!childList.length) {
      heights.set(pid, TREE_NODE_HEIGHT);
      return TREE_NODE_HEIGHT;
    }
    const total = childList.reduce((sum, childPid, index) => {
      const childH = measure(childPid, false, depth + 1);
      return sum + childH + (index < childList.length - 1 ? TREE_Y_GAP : 0);
    }, 0);
    const subtreeHeight = Math.max(TREE_NODE_HEIGHT, total);
    heights.set(pid, subtreeHeight);
    return subtreeHeight;
  };

  let totalHeight = 0;
  rootPids.forEach((pid, idx) => {
    totalHeight += measure(pid, true, 0);
    if (idx < rootPids.length - 1) totalHeight += TREE_ROOT_GAP;
  });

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
    childList.forEach((childPid, index) => {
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
    return {
      pid: node.pid,
      ppid: node.ppid,
      name: node.name,
      createTime: node.createTime,
      x: pos.x,
      y: pos.y,
      hasChildren: (children.get(node.pid) || []).length > 0,
      expanded: treeExpanded.has(node.pid),
    };
  }).filter(node => positions.has(node.pid));

  return { nodes: graphNodes, edges, positions, canvasWidth, canvasHeight };
}

function renderGraphMarkup(graph) {
  const lines = graph.edges.map(edge => {
    const parent = graph.positions.get(edge.parentPid);
    const child = graph.positions.get(edge.childPid);
    if (!parent || !child) return '';
    const x1 = parent.x;
    const y1 = parent.y + GRAPH_NODE_HEIGHT / 2;
    const x2 = child.x;
    const y2 = child.y - GRAPH_NODE_HEIGHT / 2;
    const midY = y1 + ((y2 - y1) / 2);
    return `<path d="M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}" class="graph-edge" marker-end="url(#graphArrow)"></path>`;
  }).join('');

  const nodesMarkup = graph.nodes.map(node => `
    <div class="node-card graph-node ${node.hasChildren ? 'is-clickable' : ''}" data-pid="${escapeHtml(node.pid)}" role="button" tabindex="0" aria-expanded="${node.expanded ? 'true' : 'false'}" style="left:${node.x}px; top:${node.y}px; width:${GRAPH_NODE_WIDTH}px;">
      <span class="graph-node-dot"></span>
      <div class="graph-node-title">
        <span class="graph-node-name">${escapeHtml(node.name)}</span>
      </div>
    </div>
  `).join('');

  return `
    <svg class="graph-svg" width="${graph.canvasWidth}" height="${graph.canvasHeight}" viewBox="0 0 ${graph.canvasWidth} ${graph.canvasHeight}" preserveAspectRatio="xMinYMin meet">
      <defs>
        <marker id="graphArrow" markerWidth="10" markerHeight="10" refX="8" refY="5" orient="auto" markerUnits="strokeWidth">
          <path d="M 0 0 L 10 5 L 0 10 z" fill="#cfcfcf"></path>
        </marker>
      </defs>
      ${lines}
    </svg>
    ${nodesMarkup}
  `;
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
    return `<path d="M ${parentRight} ${parentCenterY} L ${elbowX} ${parentCenterY} L ${elbowX} ${childCenterY} L ${childLeft} ${childCenterY}" class="tree-edge" stroke-linecap="round" stroke-linejoin="round"></path>`;
  }).join('');

  const nodesMarkup = tree.nodes.map(node => `
    <div class="pstree-node ${node.hasChildren ? 'is-clickable' : ''}" data-pid="${escapeHtml(node.pid)}" role="button" tabindex="0" aria-expanded="${node.expanded ? 'true' : 'false'}" style="left:${node.x}px; top:${node.y}px; width:${TREE_NODE_WIDTH}px; height:${TREE_NODE_HEIGHT}px;">
      <span class="pstree-toggle">${node.hasChildren ? (treeExpanded.has(node.pid) ? '−' : '+') : '•'}</span>
      <span class="pstree-icon"></span>
      <span class="pstree-label">${escapeHtml(node.name)}</span>
    </div>
  `).join('');

  return `
    <svg class="pstree-svg" width="${tree.canvasWidth}" height="${tree.canvasHeight}" viewBox="0 0 ${tree.canvasWidth} ${tree.canvasHeight}" preserveAspectRatio="xMinYMin meet">
      ${lines}
    </svg>
    ${nodesMarkup}
  `;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

async function refreshFileList() {
  const resp = await fetch('/');
  const text = await resp.text();
  // crude parse to extract filenames from server-rendered page
  const parser = new DOMParser();
  const doc = parser.parseFromString(text, 'text/html');
  const lis = Array.from(doc.querySelectorAll('.uploads ul li'));
  const files = lis.map(li => ({
    filename: li.getAttribute('data-filename') || li.querySelector('.upload-name')?.textContent.trim() || li.textContent.trim(),
    hash: li.getAttribute('data-hash') || li.querySelector('.upload-hash')?.textContent.replace(/^SHA-256:\s*/i, '').trim() || '',
  }));
  const sel = document.getElementById('selectedFile');
  sel.innerHTML = '';
  files.forEach(({ filename }) => {
    const opt = document.createElement('option');
    opt.value = filename;
    opt.textContent = filename;
    sel.appendChild(opt);
  });
}

document.addEventListener('DOMContentLoaded', () => {
  refreshFileList();
  showCommandDescription();
  renderCategoryNav();
  renderPluginList();

  const treeToggle = document.getElementById('treeToggle');
  const treeOverlay = document.getElementById('treeOverlay');
  const treeOverlayPanel = document.getElementById('treeOverlayPanel');
  const treeOverlayClose = document.getElementById('treeOverlayClose');

  const closeTreeOverlay = () => {
    treeOverlayVisible = false;
    if (treeOverlay) {
      treeOverlay.classList.remove('is-visible');
      treeOverlay.setAttribute('aria-hidden', 'true');
    }
    if (treeToggle) treeToggle.textContent = 'Fullscreen Graph';
  };

  const openTreeOverlay = () => {
    if (!lastTable || lastPlugin !== 'windows.pstree') return;
    treeOverlayVisible = true;
    if (treeOverlay) {
      treeOverlay.classList.add('is-visible');
      treeOverlay.setAttribute('aria-hidden', 'false');
    }
    if (treeToggle) treeToggle.textContent = 'Close Graph';
    if (lastGraphHtml) {
      renderHtmlFrame(treeOverlayPanel, lastGraphHtml, 'pyvis-frame pyvis-frame-overlay');
    }
  };

  if (treeToggle) {
    treeToggle.addEventListener('click', (e) => {
      e.preventDefault();
      if (!lastTable || lastPlugin !== 'windows.pstree') return;
      if (treeOverlayVisible) closeTreeOverlay();
      else openTreeOverlay();
    });
  }

  if (treeOverlayClose) treeOverlayClose.addEventListener('click', closeTreeOverlay);
  if (treeOverlay) {
    treeOverlay.addEventListener('click', (event) => {
      if (event.target === treeOverlay) closeTreeOverlay();
    });
  }

  const uploadForm = document.getElementById('uploadForm');
  uploadForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fileInput = document.getElementById('dump');
    if (!fileInput.files.length) return alert('Select a file first');
    const fd = new FormData();
    fd.append('dump', fileInput.files[0]);
    const res = await fetch('/upload', { method: 'POST', body: fd });
    const data = await res.json();
    if (data.filename) {
      await refreshFileList();
      const hashLine = data.hash ? `SHA-256: ${data.hash}` : 'SHA-256 unavailable';
      renderOutput(`Uploaded: ${data.filename}\n${hashLine}`);
    } else {
      renderOutput(JSON.stringify(data, null, 2));
    }
  });

  async function runPlugin(plugin) {
    const sel = document.getElementById('selectedFile');
    if (!sel.value) return alert('No file selected');
    showCommandDescription(plugin);
    lastPlugin = plugin;
    if (plugin === 'windows.pstree') treeExpanded = new Set();
    closeTreeOverlay();
    renderOutput('Running ' + plugin + '...');
    const res = await fetch('/run-plugin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filename: sel.value, plugin })
    });
    const data = await res.json();
    if (data.graph_html) renderOutput(data.output, data.table, data.graph_html);
    else if (data.table) renderOutput(data.output, data.table);
    else if (data.output) renderOutput(data.output);
    else renderOutput(JSON.stringify(data, null, 2));
  }
});
