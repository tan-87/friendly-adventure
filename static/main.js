const PLUGIN_CATEGORIES = {
  'Processes': [
    { plugin: 'windows.pslist', desc: 'List all active processes in the dump' },
    { plugin: 'windows.pstree', desc: 'Show process tree hierarchy with parent-child relationships' },
    { plugin: 'windows.psscan', desc: 'Scan for process structures in memory' },
    { plugin: 'windows.malware.psxview.PsXView', desc: 'Cross-view of process structures from multiple sources' },
    { plugin: 'windows.cmdline', desc: 'Extract command line arguments for each process' },
    { plugin: 'windows.envars.Envars', desc: 'Display environment variables for processes' }
  ],
  'Threads': [
    { plugin: 'windows.thrdscan.ThrdScan', desc: 'Scan for thread structures in memory' },
    { plugin: 'windows.suspended_threads.SuspendedThreads', desc: 'Find suspended threads that may indicate injection' },
    { plugin: 'windows.malware.suspicious_threads.SuspiciousThreads', desc: 'Identify threads with suspicious characteristics' },
    { plugin: 'windows.threads.Threads', desc: 'Display thread information for processes' }
  ],
  'Memory & VAD': [
    { plugin: 'windows.memmap.Memmap', desc: 'Display virtual address space memory map for processes' },
    { plugin: 'windows.vadinfo.VadInfo', desc: 'Show Virtual Address Descriptors and memory regions' },
    { plugin: 'windows.vadwalk.VadWalk', desc: 'Walk Virtual Address Descriptors in memory' },
    { plugin: 'windows.vadregexscan.VadRegExScan', desc: 'Scan VAD regions with regex patterns' },
    { plugin: 'windows.vadyarascan.VadYaraScan', desc: 'Scan VAD regions with YARA rules for malware patterns' },
    { plugin: 'windows.virtmap.VirtMap', desc: 'Display virtual memory map information' },
    { plugin: 'windows.strings.Strings', desc: 'Extract strings from memory dump' },
    { plugin: 'windows.yarascan.YaraScan', desc: 'Scan memory with YARA rules' },
    { plugin: 'regexscan.RegExScan', desc: 'Scan memory with regex patterns' }
  ],
  'Malware Detection': [
    { plugin: 'windows.malfind.Malfind', desc: 'Find injected or suspicious memory regions' },
    { plugin: 'windows.malware.malfind.Malfind', desc: 'Detect malware and injected code' },
    { plugin: 'windows.malware.hollowprocesses.HollowProcesses', desc: 'Find processes that may be hollowed or replaced' },
    { plugin: 'windows.malware.processghosting.ProcessGhosting', desc: 'Detect process ghosting malware technique' },
    { plugin: 'windows.malware.direct_system_calls.DirectSystemCalls', desc: 'Check for direct system calls (rootkit detection)' },
    { plugin: 'windows.malware.indirect_system_calls.IndirectSystemCalls', desc: 'Detect indirect system call hooking' },
    { plugin: 'windows.malware.unhooked_system_calls.UnhookedSystemCalls', desc: 'Find unhooked system calls bypassing hotpatching' },
    { plugin: 'windows.malware.pebmasquerade.PebMasquerade', desc: 'Detect PEB masquerading techniques' },
    { plugin: 'windows.malware.skeleton_key_check.Skeleton_Key_Check', desc: 'Check for Skeleton Key rootkit presence' },
    { plugin: 'windows.etwpatch.EtwPatch', desc: 'Detect ETW (Event Tracing for Windows) patches' }
  ],
  'Modules & DLLs': [
    { plugin: 'windows.dlllist.DllList', desc: 'List DLLs loaded by each process' },
    { plugin: 'windows.ldrmodules.LdrModules', desc: 'Check DLL list visibility across multiple loader structures' },
    { plugin: 'windows.modules.Modules', desc: 'List kernel-loaded modules' },
    { plugin: 'windows.modscan.ModScan', desc: 'Scan for kernel module structures in memory' },
    { plugin: 'windows.moddump', desc: 'Extract kernel modules from memory' },
    { plugin: 'windows.unloadedmodules.UnloadedModules', desc: 'Find unloaded modules in memory' },
    { plugin: 'windows.iat', desc: 'Display Import Address Table entries' }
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
    { plugin: 'windows.shimcachemem.ShimcacheMem', desc: 'Display Shim Cache data' }
  ],
  'File System': [
    { plugin: 'windows.filescan.FileScan', desc: 'Scan for file object structures in memory' },
    { plugin: 'windows.dumpfiles.DumpFiles', desc: 'Extract files from memory based on file objects' },
    { plugin: 'windows.mftscan.MFTScan', desc: 'Scan for Master File Table entries' },
    { plugin: 'windows.mftscan.ADS', desc: 'Find Alternate Data Streams in MFT' },
    { plugin: 'windows.mftscan.ResidentData', desc: 'Extract resident data from MFT' },
    { plugin: 'windows.symlinkscan.SymlinkScan', desc: 'Scan for symbolic link structures' }
  ],
  'Drivers & Kernel': [
    { plugin: 'windows.driverscan.DriverScan', desc: 'Scan for driver structures in kernel memory' },
    { plugin: 'windows.drivermodule', desc: 'Display loaded driver modules' },
    { plugin: 'windows.driverirp.DriverIrp', desc: 'Show driver IRP (I/O Request Packet) dispatch tables' },
    { plugin: 'windows.poolscanner.PoolScanner', desc: 'Scan kernel pool memory for structures' },
    { plugin: 'windows.bigpools.BigPools', desc: 'Display big pool allocations' },
    { plugin: 'windows.callbacks.Callbacks', desc: 'List kernel callbacks (shutdown, thread, module)' },
    { plugin: 'windows.devicetree.DeviceTree', desc: 'Display device tree structure' },
    { plugin: 'windows.ssdt.SSDT', desc: 'Display System Service Descriptor Table' },
    { plugin: 'windows.timers.Timers', desc: 'Display timer objects and callbacks' }
  ],
  'Services': [
    { plugin: 'windows.svclist.SvcList', desc: 'List Windows services' },
    { plugin: 'windows.svcscan.SvcScan', desc: 'Scan for service structures in memory' },
    { plugin: 'windows.svcdiff.SvcDiff', desc: 'Compare service list across multiple sources' },
    { plugin: 'windows.registry.scheduled_tasks.ScheduledTasks', desc: 'List scheduled tasks' }
  ],
  'UI & Sessions': [
    { plugin: 'windows.desktops.Desktops', desc: 'List desktop objects and window stations' },
    { plugin: 'windows.deskscan.DeskScan', desc: 'Scan for desktop structures' },
    { plugin: 'windows.windowstations.WindowStations', desc: 'Display window station objects' },
    { plugin: 'windows.consoles.Consoles', desc: 'Extract console screen buffers' },
    { plugin: 'windows.cmdscan.CmdScan', desc: 'Recover command history from console' },
    { plugin: 'windows.sessions.Sessions', desc: 'Display user session information' },
    { plugin: 'windows.windows.Windows', desc: 'Display window information' }
  ],
  'Handles & Privileges': [
    { plugin: 'windows.handles.Handles', desc: 'List open handles for each process' },
    { plugin: 'windows.privileges.Privs', desc: 'Display process privilege information' },
    { plugin: 'windows.getsids', desc: 'Extract SIDs (Security Identifiers) from processes' },
    { plugin: 'windows.getservicesids', desc: 'Get SIDs for system services' }
  ],
  'Jobs': [
    { plugin: 'windows.joblinks.JobLinks', desc: 'Display job object linkage information' }
  ],
  'System Info': [
    { plugin: 'windows.info.Info', desc: 'Display core system and kernel information' },
    { plugin: 'windows.kpcrs.KPCRs', desc: 'Display kernel processor control regions' },
    { plugin: 'windows.crashinfo.Crashinfo', desc: 'Extract crash dump information' },
    { plugin: 'windows.statistics.Statistics', desc: 'Show various memory and system statistics' },
    { plugin: 'windows.hashdump.Hashdump', desc: 'Extract password hashes from SAM' },
    { plugin: 'windows.truecrypt.Passphrase', desc: 'Extract TrueCrypt passphrases' }
  ]
};

const COMMAND_DESCRIPTIONS = {
  // Process plugins
  'windows.pslist': { name: 'windows.pslist', args: '-f <memory dump> windows.pslist', description: 'Lists active processes and their IDs from the memory image.' },
  'windows.pstree': { name: 'windows.pstree', args: '-f <memory dump> windows.pstree', description: 'Shows the parent-child process hierarchy so you can trace process lineage.' },
  'windows.psscan': { name: 'windows.psscan', args: '-f <memory dump> windows.psscan', description: 'Scans for process structures, finding hidden or terminated processes.' },
  'windows.malware.psxview.PsXView': { name: 'PsXView', args: '-f <memory dump> windows.malware.psxview.PsXView', description: 'Cross-references process structures across multiple data sources to detect hiding.' },
  'windows.cmdline': { name: 'windows.cmdline', args: '-f <memory dump> windows.cmdline', description: 'Extracts command line arguments passed to each process at execution time.' },
  'windows.envars.Envars': { name: 'Envars', args: '-f <memory dump> windows.envars.Envars', description: 'Displays environment variables associated with each process.' },
  
  // Thread plugins
  'windows.thrdscan.ThrdScan': { name: 'ThrdScan', args: '-f <memory dump> windows.thrdscan.ThrdScan', description: 'Scans for thread structures, finding all threads regardless of visibility.' },
  'windows.suspended_threads.SuspendedThreads': { name: 'SuspendedThreads', args: '-f <memory dump> windows.suspended_threads.SuspendedThreads', description: 'Identifies suspended threads that may indicate injection or malware activity.' },
  'windows.malware.suspicious_threads.SuspiciousThreads': { name: 'SuspiciousThreads', args: '-f <memory dump> windows.malware.suspicious_threads.SuspiciousThreads', description: 'Detects threads with suspicious characteristics or unusual start addresses.' },
  'windows.threads.Threads': { name: 'Threads', args: '-f <memory dump> windows.threads.Threads', description: 'Display detailed thread information for processes.' },
  
  // Memory & VAD plugins
  'windows.memmap.Memmap': { name: 'Memmap', args: '-f <memory dump> windows.memmap.Memmap', description: 'Displays virtual address space memory map including page protections.' },
  'windows.vadinfo.VadInfo': { name: 'VadInfo', args: '-f <memory dump> windows.vadinfo.VadInfo', description: 'Shows Virtual Address Descriptors detailing memory regions and protections.' },
  'windows.vadwalk.VadWalk': { name: 'VadWalk', args: '-f <memory dump> windows.vadwalk.VadWalk', description: 'Walk Virtual Address Descriptors in memory.' },
  'windows.vadregexscan.VadRegExScan': { name: 'VadRegExScan', args: '-f <memory dump> windows.vadregexscan.VadRegExScan', description: 'Scan VAD regions with regex patterns.' },
  'windows.vadyarascan.VadYaraScan': { name: 'VadYaraScan', args: '-f <memory dump> windows.vadyarascan.VadYaraScan', description: 'Scans VAD regions with YARA rules to detect malware signatures.' },
  'windows.virtmap.VirtMap': { name: 'VirtMap', args: '-f <memory dump> windows.virtmap.VirtMap', description: 'Show virtual memory map and address space layout for processes.' },
  'windows.strings.Strings': { name: 'Strings', args: '-f <memory dump> windows.strings.Strings', description: 'Extract readable ASCII and Unicode strings from the memory dump.' },
  'yarascan.YaraScan': { name: 'YaraScan', args: '-f <memory dump> yarascan.YaraScan', description: 'Scan memory with YARA rules.' },
  'regexscan.RegExScan': { name: 'RegExScan', args: '-f <memory dump> regexscan.RegExScan', description: 'Scan memory with regex patterns.' },
  
  // Malware Detection plugins
  'windows.malfind.Malfind': { name: 'Malfind', args: '-f <memory dump> windows.malfind.Malfind', description: 'Find injected or suspicious memory regions.' },
  'windows.malware.malfind.Malfind': { name: 'Malfind (Malware)', args: '-f <memory dump> windows.malware.malfind.Malfind', description: 'Detect malware and injected code in memory.' },
  'windows.malware.hollowprocesses.HollowProcesses': { name: 'HollowProcesses', args: '-f <memory dump> windows.malware.hollowprocesses.HollowProcesses', description: 'Find processes that may be hollowed or have replaced sections.' },
  'windows.malware.processghosting.ProcessGhosting': { name: 'ProcessGhosting', args: '-f <memory dump> windows.malware.processghosting.ProcessGhosting', description: 'Detect process ghosting malware evasion technique.' },
  'windows.malware.direct_system_calls.DirectSystemCalls': { name: 'DirectSystemCalls', args: '-f <memory dump> windows.malware.direct_system_calls.DirectSystemCalls', description: 'Check for direct system calls (rootkit detection).' },
  'windows.malware.indirect_system_calls.IndirectSystemCalls': { name: 'IndirectSystemCalls', args: '-f <memory dump> windows.malware.indirect_system_calls.IndirectSystemCalls', description: 'Detect indirect system call hooking techniques.' },
  'windows.malware.unhooked_system_calls.UnhookedSystemCalls': { name: 'UnhookedSystemCalls', args: '-f <memory dump> windows.malware.unhooked_system_calls.UnhookedSystemCalls', description: 'Find unhooked system calls bypassing hotpatching.' },
  'windows.malware.pebmasquerade.PebMasquerade': { name: 'PebMasquerade', args: '-f <memory dump> windows.malware.pebmasquerade.PebMasquerade', description: 'Detect PEB masquerading techniques used by malware.' },
  'windows.malware.skeleton_key_check.Skeleton_Key_Check': { name: 'SkeletonKeyCheck', args: '-f <memory dump> windows.malware.skeleton_key_check.Skeleton_Key_Check', description: 'Check for Skeleton Key rootkit presence.' },
  'windows.etwpatch.EtwPatch': { name: 'EtwPatch', args: '-f <memory dump> windows.etwpatch.EtwPatch', description: 'Detect ETW (Event Tracing for Windows) patches.' },
  
  // Module & DLL plugins
  'windows.dlllist.DllList': { name: 'DllList', args: '-f <memory dump> windows.dlllist.DllList', description: 'List DLLs loaded by each process including base addresses.' },
  'windows.ldrmodules.LdrModules': { name: 'LdrModules', args: '-f <memory dump> windows.ldrmodules.LdrModules', description: 'Check DLL visibility across multiple loader structures.' },
  'windows.modules.Modules': { name: 'Modules', args: '-f <memory dump> windows.modules.Modules', description: 'List kernel-loaded modules and their addresses.' },
  'windows.modscan.ModScan': { name: 'ModScan', args: '-f <memory dump> windows.modscan.ModScan', description: 'Scan for kernel module structures in memory.' },
  'windows.moddump': { name: 'ModDump', args: '-f <memory dump> windows.moddump', description: 'Extract kernel modules from memory to disk.' },
  'windows.unloadedmodules.UnloadedModules': { name: 'UnloadedModules', args: '-f <memory dump> windows.unloadedmodules.UnloadedModules', description: 'Find unloaded modules in memory.' },
  'windows.iat': { name: 'IAT', args: '-f <memory dump> windows.iat', description: 'Display Import Address Table entries.' },
  
  // PE & Executables plugins
  'windows.pedump.PEDump': { name: 'PEDump', args: '-f <memory dump> windows.pedump.PEDump', description: 'Dump and analyze PE file headers and sections.' },
  'windows.pe_symbols.PESymbols': { name: 'PESymbols', args: '-f <memory dump> windows.pe_symbols.PESymbols', description: 'Extract PE symbols and debug information from executables.' },
  'windows.verinfo.VerInfo': { name: 'VerInfo', args: '-f <memory dump> windows.verinfo.VerInfo', description: 'Display PE version information.' },
  
  // Network plugins
  'windows.netscan.NetScan': { name: 'NetScan', args: '-f <memory dump> windows.netscan.NetScan', description: 'Scan for network connections and listening ports.' },
  'windows.netstat.NetStat': { name: 'NetStat', args: '-f <memory dump> windows.netstat.NetStat', description: 'Display network connections similar to netstat command.' },
  
  // Registry plugins
  'windows.registry.hivelist.HiveList': { name: 'HiveList', args: '-f <memory dump> windows.registry.hivelist.HiveList', description: 'List registry hives in memory.' },
  'windows.registry.hivescan.HiveScan': { name: 'HiveScan', args: '-f <memory dump> windows.registry.hivescan.HiveScan', description: 'Scan for registry hive structures.' },
  'windows.registry.printkey.PrintKey': { name: 'PrintKey', args: '-f <memory dump> windows.registry.printkey.PrintKey', description: 'Print registry key contents.' },
  'windows.registry.hashdump.Hashdump': { name: 'Hashdump', args: '-f <memory dump> windows.registry.hashdump.Hashdump', description: 'Extract password hashes from SAM registry hive.' },
  'windows.registry.lsadump.Lsadump': { name: 'Lsadump', args: '-f <memory dump> windows.registry.lsadump.Lsadump', description: 'Extract LSA secrets including cached credentials.' },
  'windows.registry.cachedump.Cachedump': { name: 'Cachedump', args: '-f <memory dump> windows.registry.cachedump.Cachedump', description: 'Extract cached domain credentials.' },
  'windows.registry.userassist.UserAssist': { name: 'UserAssist', args: '-f <memory dump> windows.registry.userassist.UserAssist', description: 'Display UserAssist registry data showing application execution history.' },
  'windows.registry.amcache.Amcache': { name: 'Amcache', args: '-f <memory dump> windows.registry.amcache.Amcache', description: 'Parse Application Compatibility Cache.' },
  'windows.registry.certificates.Certificates': { name: 'Certificates', args: '-f <memory dump> windows.registry.certificates.Certificates', description: 'Extract certificates from registry.' },
  'windows.registry.scheduled_tasks.ScheduledTasks': { name: 'ScheduledTasks', args: '-f <memory dump> windows.registry.scheduled_tasks.ScheduledTasks', description: 'List scheduled tasks from registry.' },
  'windows.shimcachemem.ShimcacheMem': { name: 'ShimcacheMem', args: '-f <memory dump> windows.shimcachemem.ShimcacheMem', description: 'Display Shim Cache data.' },
  
  // File System plugins
  'windows.filescan.FileScan': { name: 'FileScan', args: '-f <memory dump> windows.filescan.FileScan', description: 'Scan for file object structures in memory.' },
  'windows.dumpfiles.DumpFiles': { name: 'DumpFiles', args: '-f <memory dump> windows.dumpfiles.DumpFiles', description: 'Extract files from memory based on file objects.' },
  'windows.mftscan.MFTScan': { name: 'MFTScan', args: '-f <memory dump> windows.mftscan.MFTScan', description: 'Scan for Master File Table entries.' },
  'windows.mftscan.ADS': { name: 'ADS', args: '-f <memory dump> windows.mftscan.ADS', description: 'Find Alternate Data Streams in MFT.' },
  'windows.mftscan.ResidentData': { name: 'ResidentData', args: '-f <memory dump> windows.mftscan.ResidentData', description: 'Extract resident data from MFT.' },
  'windows.symlinkscan.SymlinkScan': { name: 'SymlinkScan', args: '-f <memory dump> windows.symlinkscan.SymlinkScan', description: 'Scan for symbolic link structures.' },
  
  // Driver & Kernel plugins
  'windows.driverscan.DriverScan': { name: 'DriverScan', args: '-f <memory dump> windows.driverscan.DriverScan', description: 'Scan for driver structures in kernel memory.' },
  'windows.drivermodule': { name: 'DriverModule', args: '-f <memory dump> windows.drivermodule', description: 'Display loaded kernel driver modules.' },
  'windows.driverirp.DriverIrp': { name: 'DriverIrp', args: '-f <memory dump> windows.driverirp.DriverIrp', description: 'Show driver IRP dispatch table entries.' },
  'windows.poolscanner.PoolScanner': { name: 'PoolScanner', args: '-f <memory dump> windows.poolscanner.PoolScanner', description: 'Scan kernel pool memory for structures.' },
  'windows.bigpools.BigPools': { name: 'BigPools', args: '-f <memory dump> windows.bigpools.BigPools', description: 'Display big pool allocations.' },
  'windows.callbacks.Callbacks': { name: 'Callbacks', args: '-f <memory dump> windows.callbacks.Callbacks', description: 'List kernel callbacks (shutdown, thread, module).' },
  'windows.devicetree.DeviceTree': { name: 'DeviceTree', args: '-f <memory dump> windows.devicetree.DeviceTree', description: 'Display device tree structure.' },
  'windows.ssdt.SSDT': { name: 'SSDT', args: '-f <memory dump> windows.ssdt.SSDT', description: 'Display System Service Descriptor Table.' },
  'windows.timers.Timers': { name: 'Timers', args: '-f <memory dump> windows.timers.Timers', description: 'Display timer objects and callbacks.' },
  
  // Service plugins
  'windows.svclist.SvcList': { name: 'SvcList', args: '-f <memory dump> windows.svclist.SvcList', description: 'List Windows services.' },
  'windows.svcscan.SvcScan': { name: 'SvcScan', args: '-f <memory dump> windows.svcscan.SvcScan', description: 'Scan for service structures.' },
  'windows.svcdiff.SvcDiff': { name: 'SvcDiff', args: '-f <memory dump> windows.svcdiff.SvcDiff', description: 'Compare service lists across multiple sources.' },
  
  // UI & Sessions plugins
  'windows.desktops.Desktops': { name: 'Desktops', args: '-f <memory dump> windows.desktops.Desktops', description: 'List desktop objects.' },
  'windows.deskscan.DeskScan': { name: 'DeskScan', args: '-f <memory dump> windows.deskscan.DeskScan', description: 'Scan for desktop structures.' },
  'windows.windowstations.WindowStations': { name: 'WindowStations', args: '-f <memory dump> windows.windowstations.WindowStations', description: 'Display window station objects.' },
  'windows.consoles.Consoles': { name: 'Consoles', args: '-f <memory dump> windows.consoles.Consoles', description: 'Extract console screen buffers.' },
  'windows.cmdscan.CmdScan': { name: 'CmdScan', args: '-f <memory dump> windows.cmdscan.CmdScan', description: 'Recover command history from console.' },
  'windows.sessions.Sessions': { name: 'Sessions', args: '-f <memory dump> windows.sessions.Sessions', description: 'Display user session information.' },
  'windows.windows.Windows': { name: 'Windows', args: '-f <memory dump> windows.windows.Windows', description: 'Display window information.' },
  
  // Handle & Privilege plugins
  'windows.handles.Handles': { name: 'Handles', args: '-f <memory dump> windows.handles.Handles', description: 'List open handles for each process.' },
  'windows.privileges.Privs': { name: 'Privs', args: '-f <memory dump> windows.privileges.Privs', description: 'Display process privilege information.' },
  'windows.getsids': { name: 'GetSids', args: '-f <memory dump> windows.getsids', description: 'Extract SIDs from processes.' },
  'windows.getservicesids': { name: 'GetServiceSids', args: '-f <memory dump> windows.getservicesids', description: 'Get SIDs for system services.' },
  
  // Job plugins
  'windows.joblinks.JobLinks': { name: 'JobLinks', args: '-f <memory dump> windows.joblinks.JobLinks', description: 'Display job object linkage information.' },
  
  // System Info plugins
  'windows.info.Info': { name: 'Info', args: '-f <memory dump> windows.info.Info', description: 'Display core system and kernel information.' },
  'windows.kpcrs.KPCRs': { name: 'KPCRs', args: '-f <memory dump> windows.kpcrs.KPCRs', description: 'Display kernel processor control regions.' },
  'windows.crashinfo.Crashinfo': { name: 'Crashinfo', args: '-f <memory dump> windows.crashinfo.Crashinfo', description: 'Extract crash dump information.' },
  'windows.statistics.Statistics': { name: 'Statistics', args: '-f <memory dump> windows.statistics.Statistics', description: 'Show memory and system statistics.' },
  'windows.hashdump.Hashdump': { name: 'Hashdump', args: '-f <memory dump> windows.hashdump.Hashdump', description: 'Extract password hashes.' },
  'windows.truecrypt.Passphrase': { name: 'TrueCrypt', args: '-f <memory dump> windows.truecrypt.Passphrase', description: 'Extract TrueCrypt passphrases.' }
};

let lastOutput = '';
let lastTable = null;
let lastPlugin = null;
let lastGraphHtml = '';
let lastMalfindData = null;
let treeExpanded = new Set();
let malfindExpandedRows = new Set();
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
  lastMalfindData = null;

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

function renderMalfindView(malfind) {
  const outputView = document.getElementById('outputView');
  if (!outputView || !malfind || !Array.isArray(malfind.rows)) return;

  lastMalfindData = malfind;
  malfindExpandedRows = new Set();

  const protectionClass = (protection) => {
    const value = String(protection || '').toUpperCase();
    if (value.includes('EXECUTE_READWRITE')) return 'is-danger';
    if (value.includes('EXECUTE_WRITECOPY')) return 'is-warning';
    if (value.includes('EXECUTE_READ')) return 'is-alert';
    if (value.includes('EXECUTE')) return 'is-execute';
    return 'is-muted';
  };

  const scoreClass = (score) => {
    if (typeof score !== 'number') return 'is-muted';
    if (score >= 80) return 'is-danger';
    if (score >= 60) return 'is-warning';
    if (score >= 40) return 'is-alert';
    return 'is-muted';
  };

  const previewText = (entry) => {
    if (Array.isArray(entry.hex_preview) && entry.hex_preview.length) {
      return entry.hex_preview[0];
    }
    return Array.isArray(entry.disasm_preview) && entry.disasm_preview.length ? entry.disasm_preview[0] : 'N/A';
  };

  const rowsMarkup = malfind.rows.map((entry, index) => `
    <article class="malfind-row ${protectionClass(entry.protection)}" data-index="${index}">
      <button class="malfind-summary" type="button" aria-expanded="false" data-index="${index}">
        <span class="malfind-cell malfind-process"><span class="malfind-process-name">${escapeHtml(entry.process_name || 'Unknown')}</span></span>
        <span class="malfind-cell">${escapeHtml(entry.pid || '')}</span>
        <span class="malfind-cell"><span class="mono-chip">${escapeHtml(entry.base_address || '')}</span></span>
        <span class="malfind-cell"><span class="mono-chip">${escapeHtml(entry.size || '')}</span></span>
        <span class="malfind-cell"><span class="prot-chip">${escapeHtml(entry.protection || '')}</span></span>
        <span class="malfind-cell malfind-preview">${escapeHtml(previewText(entry))}</span>
        <span class="malfind-cell"><span class="score-chip ${scoreClass(entry.suspicion_score)}">${typeof entry.suspicion_score === 'number' ? `${entry.suspicion_score}/100` : 'N/A'}</span></span>
      </button>
      <div class="malfind-details" aria-hidden="true" style="max-height:0">
        <div class="malfind-details-inner"></div>
      </div>
    </article>
  `).join('');

  outputView.innerHTML = `
    <section class="malfind-shell">
      <header class="malfind-header">
        <div>
          <h2>Malfind results</h2>
          <p>${malfind.rows.length} suspicious region${malfind.rows.length === 1 ? '' : 's'} found</p>
        </div>
        <div class="malfind-actions">
          <button type="button" class="view-toggle" id="malfindExpandAll">Expand all</button>
          <button type="button" class="view-toggle" id="malfindCollapseAll">Collapse all</button>
        </div>
      </header>
      <div class="malfind-table" role="table" aria-label="Malfind results">
        <div class="malfind-table-head" role="row">
          <span>Process Name</span>
          <span>PID</span>
          <span>Base Address</span>
          <span>Size</span>
          <span>Protection</span>
          <span>Hex Preview</span>
          <span>Suspicion Score</span>
        </div>
        <div class="malfind-body">
          ${rowsMarkup}
        </div>
      </div>
    </section>
  `;

  const renderDetails = (entry) => {
    const buildList = (items, emptyLabel = 'None detected') => {
      if (!items || !items.length) return `<p class="malfind-empty">${emptyLabel}</p>`;
      return `<ul class="malfind-list">${items.map(item => `<li>${escapeHtml(item)}</li>`).join('')}</ul>`;
    };

    const joinLines = (items, fallback = 'N/A') => {
      if (!items || !items.length) return fallback;
      return items.map(item => escapeHtml(item)).join('\n');
    };

    return `
      <div class="malfind-panel-grid">
        <section class="malfind-panel">
          <h3>Page protection flags</h3>
          <p><span class="prot-chip ${protectionClass(entry.protection)}">${escapeHtml(entry.protection || 'N/A')}</span></p>
        </section>
        <section class="malfind-panel">
          <h3>Full VAD information</h3>
          <dl class="malfind-kv-grid">
            <div><dt>Start VPN</dt><dd>${escapeHtml(entry.vad?.start_vpn || entry.base_address || 'N/A')}</dd></div>
            <div><dt>End VPN</dt><dd>${escapeHtml(entry.vad?.end_vpn || entry.end_address || 'N/A')}</dd></div>
            <div><dt>Tag</dt><dd>${escapeHtml(entry.vad?.tag || entry.tag || 'N/A')}</dd></div>
            <div><dt>Commit charge</dt><dd>${escapeHtml(entry.vad?.commit_charge || entry.commit_charge || 'N/A')}</dd></div>
            <div><dt>Private memory</dt><dd>${escapeHtml(entry.vad?.private_memory || entry.private_memory || 'N/A')}</dd></div>
            <div><dt>Size</dt><dd>${escapeHtml(entry.vad?.size || entry.size || 'N/A')}</dd></div>
          </dl>
        </section>
        <section class="malfind-panel malfind-wide">
          <h3>Memory hexdump preview</h3>
          <pre class="malfind-pre">${joinLines(entry.hex_preview)}</pre>
        </section>
        <section class="malfind-panel malfind-wide">
          <h3>Disassembly preview</h3>
          <pre class="malfind-pre">${joinLines(entry.disasm_preview)}</pre>
        </section>
        <section class="malfind-panel">
          <h3>Process context</h3>
          <dl class="malfind-kv-grid">
            <div><dt>Process path</dt><dd>${escapeHtml(entry.process_path || 'N/A')}</dd></div>
            <div><dt>Creation time</dt><dd>${escapeHtml(entry.creation_time || 'N/A')}</dd></div>
            <div><dt>PID</dt><dd>${escapeHtml(entry.pid || 'N/A')}</dd></div>
            <div><dt>Process name</dt><dd>${escapeHtml(entry.process_name || 'N/A')}</dd></div>
          </dl>
        </section>
        <section class="malfind-panel">
          <h3>Injection indicators</h3>
          ${buildList(entry.injection_indicators)}
        </section>
        <section class="malfind-panel">
          <h3>YARA rule matches</h3>
          ${buildList(entry.yara_matches, 'No YARA matches reported')}
        </section>
        <section class="malfind-panel malfind-wide">
          <h3>Original output block</h3>
          <pre class="malfind-pre">${escapeHtml(entry.raw_block || 'N/A')}</pre>
        </section>
      </div>
    `;
  };

  const setRowState = (row, expand) => {
    const index = Number(row.getAttribute('data-index'));
    const entry = malfind.rows[index];
    const summary = row.querySelector('.malfind-summary');
    const details = row.querySelector('.malfind-details');
    const detailsInner = row.querySelector('.malfind-details-inner');
    if (!entry || !summary || !details || !detailsInner) return;

    if (expand) {
      if (!details.dataset.rendered) {
        detailsInner.innerHTML = renderDetails(entry);
        details.dataset.rendered = 'true';
      }
      row.classList.add('is-open');
      summary.setAttribute('aria-expanded', 'true');
      details.setAttribute('aria-hidden', 'false');
      details.style.maxHeight = `${details.scrollHeight}px`;
      malfindExpandedRows.add(index);
    } else {
      row.classList.remove('is-open');
      summary.setAttribute('aria-expanded', 'false');
      details.setAttribute('aria-hidden', 'true');
      details.style.maxHeight = '0px';
      malfindExpandedRows.delete(index);
    }
  };

  const rows = Array.from(outputView.querySelectorAll('.malfind-row'));
  rows.forEach(row => {
    const summary = row.querySelector('.malfind-summary');
    if (!summary) return;
    summary.addEventListener('click', () => {
      const index = Number(row.getAttribute('data-index'));
      setRowState(row, !malfindExpandedRows.has(index));
    });
  });

  const expandAllButton = outputView.querySelector('#malfindExpandAll');
  const collapseAllButton = outputView.querySelector('#malfindCollapseAll');
  if (expandAllButton) {
    expandAllButton.addEventListener('click', () => rows.forEach(row => setRowState(row, true)));
  }
  if (collapseAllButton) {
    collapseAllButton.addEventListener('click', () => rows.forEach(row => setRowState(row, false)));
  }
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
    if (data.malfind) renderMalfindView(data.malfind);
    else if (data.graph_html) renderOutput(data.output, data.table, data.graph_html);
    else if (data.table) renderOutput(data.output, data.table);
    else if (data.output) renderOutput(data.output);
    else renderOutput(JSON.stringify(data, null, 2));
  }
});
