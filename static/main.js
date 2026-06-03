const COMMAND_DESCRIPTIONS = {
  'windows.info': {
    name: 'windows.info',
    args: '-f <memory dump> windows.info',
    description: 'Displays core Windows image and kernel information to confirm the dump can be interpreted correctly.'
  },
  'windows.pslist': {
    name: 'windows.pslist',
    args: '-f <memory dump> windows.pslist',
    description: 'Lists active processes and their IDs from the memory image.'
  },
  'windows.pstree': {
    name: 'windows.pstree',
    args: '-f <memory dump> windows.pstree',
    description: 'Shows the parent-child process hierarchy so you can trace process lineage.'
  },
  'windows.malfind': {
    name: 'windows.malfind',
    args: '-f <memory dump> windows.malfind',
    description: 'Searches for suspicious or injected memory regions that may indicate malware activity.'
  }
};

let lastOutput = '';
let lastTable = null;
let lastPlugin = null;
let lastGraphHtml = '';
let treeExpanded = new Set();
let treeOverlayVisible = false;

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

  document.getElementById('btnInfo').addEventListener('click', (e) => { e.preventDefault(); runPlugin('windows.info'); });
  document.getElementById('btnPslist').addEventListener('click', (e) => { e.preventDefault(); runPlugin('windows.pslist'); });
  document.getElementById('btnPstree').addEventListener('click', (e) => { e.preventDefault(); runPlugin('windows.pstree'); });
  document.getElementById('btnMalfind').addEventListener('click', (e) => { e.preventDefault(); runPlugin('windows.malfind'); });
});
