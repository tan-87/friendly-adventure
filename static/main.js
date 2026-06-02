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

async function refreshFileList() {
  const resp = await fetch('/');
  const text = await resp.text();
  // crude parse to extract filenames from server-rendered page
  const parser = new DOMParser();
  const doc = parser.parseFromString(text, 'text/html');
  const lis = Array.from(doc.querySelectorAll('.uploads ul li'));
  const files = lis.map(li => li.textContent.trim());
  const sel = document.getElementById('selectedFile');
  sel.innerHTML = '';
  files.forEach(f => {
    const opt = document.createElement('option');
    opt.value = f;
    opt.textContent = f;
    sel.appendChild(opt);
  });
}

document.addEventListener('DOMContentLoaded', () => {
  refreshFileList();
  showCommandDescription();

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
      document.getElementById('output').value = 'Uploaded: ' + data.filename;
    } else {
      document.getElementById('output').value = JSON.stringify(data, null, 2);
    }
  });

  async function runPlugin(plugin) {
    const sel = document.getElementById('selectedFile');
    if (!sel.value) return alert('No file selected');
    showCommandDescription(plugin);
    document.getElementById('output').value = 'Running ' + plugin + '...';
    const res = await fetch('/run-plugin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filename: sel.value, plugin })
    });
    const data = await res.json();
    if (data.output) document.getElementById('output').value = data.output;
    else document.getElementById('output').value = JSON.stringify(data, null, 2);
  }

  document.getElementById('btnInfo').addEventListener('click', (e) => { e.preventDefault(); runPlugin('windows.info'); });
  document.getElementById('btnPslist').addEventListener('click', (e) => { e.preventDefault(); runPlugin('windows.pslist'); });
  document.getElementById('btnPstree').addEventListener('click', (e) => { e.preventDefault(); runPlugin('windows.pstree'); });
  document.getElementById('btnMalfind').addEventListener('click', (e) => { e.preventDefault(); runPlugin('windows.malfind'); });
});
