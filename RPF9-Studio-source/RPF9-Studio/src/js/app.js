const { invoke } = window.__TAURI__.core;
const { open: openDialog, save: saveDialog } = window.__TAURI__.dialog;

const state = {
  archive: null,
  selected: null,
  expanded: new Set(),
  search: '',
  operations: [],
  redo: [],
  changedPaths: new Set(),
  selectedByte: 0,
  bytes: new Uint8Array(),
  hexEdit: false,
  activeTab: 'preview',
  folderMode: false,
  folderRoot: null,
  renderFrame: 0,
  lastHexStart: -1,
  hexOffset: 0,
  textDraft: null,
  audioUrl: null,
  archiveStack: [],
  currentTempArchive: null,
};

const $ = (selector) => document.querySelector(selector);
const formatSize = (size) => {
  if (size < 1024) return `${size} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let n = size / 1024;
  let unit = 0;
  while (n >= 1024 && unit < units.length - 1) { n /= 1024; unit += 1; }
  return `${n.toFixed(n >= 100 ? 0 : 1)} ${units[unit]}`;
};
const safeName = (path) => path.split(/[\\/]/).filter(Boolean).at(-1) || path;
const escapeHTML = (text) => String(text).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);

function toast(message, type = '') {
  const item = document.createElement('div');
  item.className = `toast ${type}`;
  item.textContent = message;
  $('#toastRegion').append(item);
  window.setTimeout(() => item.remove(), 3800);
}
function setStatus(message) { $('#statusMessage').textContent = message; }
function showError(error) {
  const message = error instanceof Error ? error.message : String(error);
  setStatus('Action failed');
  toast(message, 'error');
  console.error(error);
}

function setArchive(info) {
  state.archive = info;
  state.folderMode = false;
  state.folderRoot = null;
  state.hexEdit = false;
  $('#editHex').checked = false;
  $('#editHex').disabled = Boolean(info.readOnly);
  state.selected = null;
  state.bytes = new Uint8Array();
  state.expanded.clear();
  state.operations = [];
  state.redo = [];
  state.changedPaths.clear();
  state.lastHexStart = -1;
  state.hexOffset = 0;
  const nestedView = state.currentTempArchive === info.path;
  $('#archiveName').textContent = nestedView ? `Nested: ${safeName(info.path)}` : safeName(info.path);
  $('#archivePath').textContent = nestedView ? 'Temporary browsing copy · original archive entry is unchanged' : info.path;
  $('#versionValue').textContent = info.version;
  $('#detectedMagic').textContent = info.detectedMagic || '—';
  $('#entryValue').textContent = info.entryCount.toLocaleString();
  $('#sizeValue').textContent = formatSize(info.fileSize);
  $('#statusVersion').textContent = info.version;
  $('#tocStatus').textContent = info.readOnly && info.tocStatus === 'OPEN' ? 'READ ONLY' : info.tocStatus;
  $('#tocStatus').className = info.readOnly && info.tocStatus === 'OPEN' ? 'status-readonly' : info.tocStatus === 'OPEN' ? 'status-open' : info.tocStatus === 'ENCRYPTED' ? 'status-encrypted' : 'status-unknown';
  $('#treeLock').textContent = info.tocStatus === 'OPEN' && !info.readOnly ? '◇' : '◆';
  $('#treeLock').className = `lock-indicator${info.tocStatus === 'OPEN' && !info.readOnly ? '' : ' encrypted'}`;
  $('#treeCount').textContent = `${info.entries.length} ${info.rawContainer ? 'raw/carved entries' : 'decoded entries'}${info.readOnly && !info.rawContainer ? ' · read only' : ''}${info.signatures?.length ? ` · ${info.signatures.length} signatures` : ''}`;
  $('#backArchive').disabled = state.archiveStack.length === 0;
  $('#noticeText').textContent = info.formatNote;
  const editableFormat = info.tocStatus === 'OPEN' && !info.readOnly && (!info.rawContainer || info.version === 'RPF7');
  $('#injectFile').disabled = !editableFormat;
  $('#repack').disabled = !editableFormat;
  $('#extractEntry').disabled = true;
  $('#replaceEntry').disabled = true;
  $('#renameEntry').disabled = true;
  $('#deleteEntry').disabled = true;
  $('#backArchive').disabled = true;
  renderTree();
  renderEmptyInspector();
  updateTransactions();
  setStatus(`Opened ${safeName(info.path)}`);
  if (info.tocStatus !== 'OPEN') toast(info.tocStatus === 'KEY REQUIRED' ? 'Select the matching game executable to decrypt this RPF9 TOC.' : 'The archive table is encrypted or unsupported. Only raw payload/signature offsets are available.', '');
  else if (info.version === 'RPF9' && info.readOnly && !info.rawContainer && info.formatNote.includes('remain hash/index labels')) toast('RPF9 TOC decrypted. These filenames are stored as hashes; load a matching local names list with Names... to resolve them.', '');
}

function buildTree(entries) {
  const root = { name: safeName(state.archive.path), path: '', type: 'folder', children: new Map() };
  for (const entry of entries) {
    const path = entry.path.replaceAll('\\', '/').replace(/^\/+/, '');
    const parts = path.split('/').filter(Boolean);
    let node = root;
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i];
      const fullPath = parts.slice(0, i + 1).join('/');
      if (!node.children.has(part)) {
        node.children.set(part, { name: part, path: fullPath, type: i === parts.length - 1 ? (entry.kind === 'archive' ? 'archive' : entry.kind === 'folder' ? 'folder' : 'file') : 'folder', children: new Map(), entry: null });
      }
      node = node.children.get(part);
    }
    node.entry = entry;
    if (entry.kind === 'archive') node.type = 'archive';
    if (entry.kind === 'folder') node.type = 'folder';
  }
  return root;
}

function renderTree() {
  const container = $('#archiveTree');
  if (!state.archive) return;
  if (state.archive.entries.length === 0) {
    container.innerHTML = '<div class="empty-tree"><div class="empty-icon">◇</div><strong>No decoded entries</strong><span>The table is unknown or encrypted. Signature hits are shown when available.</span></div>';
    return;
  }
  const tree = buildTree(state.archive.entries);
  const query = state.search.toLocaleLowerCase();
  const matchingPaths = new Set();
  if (query) {
    for (const entry of state.archive.entries) {
      const path = entry.path.replaceAll('\\', '/');
      if (!path.toLocaleLowerCase().includes(query)) continue;
      const parts = path.split('/').filter(Boolean);
      for (let i = 1; i <= parts.length; i += 1) matchingPaths.add(parts.slice(0, i).join('/'));
    }
  }
  const matches = (node) => !query || matchingPaths.has(node.path) || node.name.toLocaleLowerCase().includes(query);
  const sortedChildren = (node) => [...node.children.values()].sort((a, b) => a.type === b.type ? a.name.localeCompare(b.name) : a.type === 'folder' ? -1 : 1);
  const markup = [];
  const stack = sortedChildren(tree).reverse().map((child) => ({ child, depth: 0, forceOpen: false }));
  let truncated = false;
  while (stack.length) {
    if (markup.length >= 10000) { truncated = true; break; }
    const { child, depth, forceOpen } = stack.pop();
    if (!matches(child)) continue;
    const folder = child.type === 'folder';
    const open = forceOpen || state.expanded.has(child.path) || Boolean(query);
    const selected = state.selected?.path === child.path ? ' selected' : '';
    const changed = state.changedPaths.has(child.path) ? '<span class="tree-modified" title="Pending edit">●</span>' : '';
    const size = child.entry ? `<span class="tree-size">${formatSize(child.entry.size)}</span>` : '';
    const icon = folder ? '▰' : child.type === 'archive' ? '▤' : '▧';
    markup.push(`<div class="tree-row ${folder ? 'folder' : ''}${selected}" role="treeitem" aria-level="${depth + 1}" data-path="${escapeHTML(child.path)}" data-kind="${child.type}" data-entry="${child.entry ? 'true' : 'false'}" style="padding-left:${7 + depth * 14}px"><span class="tree-chevron">${folder ? (open ? '▾' : '▸') : ''}</span><span class="tree-icon ${folder ? 'folder-icon' : 'file-icon'}">${icon}</span><span class="tree-name">${escapeHTML(child.name)}</span>${changed}${size}</div>`);
    if (folder && open) {
      const children = sortedChildren(child);
      for (const descendant of children.reverse()) stack.push({ child: descendant, depth: depth + 1, forceOpen: forceOpen || Boolean(query) });
    }
  }
  if (truncated) markup.push('<div class="empty-tree">Showing the first 10,000 visible entries. Narrow the search or collapse folders to browse more.</div>');
  container.innerHTML = markup.join('') || '<div class="empty-tree"><strong>No matching entries</strong><span>Try another search term.</span></div>';
  container.querySelectorAll('.tree-row[data-path]').forEach((row) => row.addEventListener('click', () => {
    const path = row.dataset.path;
    if (row.dataset.kind === 'folder') {
      if (row.dataset.entry === 'true') {
        const entry = state.archive.entries.find((candidate) => candidate.path.replaceAll('\\', '/') === path);
        if (entry) selectEntry(entry);
      }
      state.expanded.has(path) ? state.expanded.delete(path) : state.expanded.add(path);
      renderTree();
    } else {
      const entry = state.archive.entries.find((candidate) => candidate.path.replaceAll('\\', '/') === path);
      if (entry) selectEntry(entry);
    }
  }));
  container.querySelectorAll('.tree-row[data-path]').forEach((row) => row.addEventListener('contextmenu', (event) => {
    event.preventDefault();
    const entry = state.archive.entries.find((candidate) => candidate.path.replaceAll('\\', '/') === row.dataset.path);
    if (entry) { selectEntry(entry); showEntryMenu(event.clientX, event.clientY, entry); }
  }));
}

async function disposeNestedArchives() {
  const paths = new Set([state.currentTempArchive, ...state.archiveStack.map((frame) => frame.tempPath)].filter(Boolean));
  for (const path of paths) {
    try { await invoke('close_nested_archive', { path }); } catch (error) { console.warn('Temporary nested archive cleanup failed:', error); }
  }
  state.archiveStack = [];
  state.currentTempArchive = null;
}

async function openFolder(path) {
  setStatus('Reading folder contents...');
  try {
    await disposeNestedArchives();
    const info = await invoke('open_disk_folder', { path });
    setArchive(info);
    state.folderMode = true;
    state.folderRoot = path;
    $('#archivePath').textContent = `Local folder · read only · ${path}`;
    $('#noticeText').textContent = 'Local folder view. Files can be browsed and previewed, but are not changed by this app.';
    $('#editHex').disabled = true;
    $('#injectFile').disabled = true;
    $('#repack').disabled = true;
    $('#extractEntry').disabled = true;
    $('#replaceEntry').disabled = true;
    $('#renameEntry').disabled = true;
    $('#deleteEntry').disabled = true;
  } catch (error) { showError(error); }
}

async function openArchive(path, preserveNested = false) {
  setStatus('Reading archive table...');
  try {
    if (!preserveNested) await disposeNestedArchives();
    else if (state.currentTempArchive) {
      try { await invoke('close_nested_archive', { path: state.currentTempArchive }); } catch (error) { console.warn('Temporary nested archive cleanup failed:', error); }
      state.currentTempArchive = null;
    }
    setArchive(await invoke('open_rpf', { path }));
  } catch (error) { showError(error); }
}

async function refreshCurrentRpf9Archive() {
  if (state.archive?.version !== 'RPF9') return;
  try { setArchive(await invoke('open_rpf', { path: state.archive.path })); }
  catch (error) { showError(error); }
}

async function openNestedArchive(entry) {
  if (state.operations.length) {
    toast('Export or undo pending changes before opening a nested archive.', 'error');
    return;
  }
  try {
    const info = await invoke('open_nested_archive', {
      sourcePath: state.archive.path,
      offset: entry.offset,
      size: entry.size,
      storedSize: entry.storedSize ?? null,
      encoding: entry.encoding ?? null,
    });
    state.archiveStack.push({ archive: state.archive, tempPath: state.currentTempArchive });
    state.currentTempArchive = info.path;
    setArchive(info);
    toast(`Opened nested archive ${safeName(entry.path)}.`, 'success');
  } catch (error) { showError(error); }
}

async function backFromNestedArchive() {
  if (!state.archiveStack.length) return;
  if (state.currentTempArchive) {
    try { await invoke('close_nested_archive', { path: state.currentTempArchive }); }
    catch (error) { console.warn('Temporary nested archive cleanup failed:', error); }
  }
  const parent = state.archiveStack.pop();
  state.currentTempArchive = parent.tempPath;
  setArchive(parent.archive);
}

function renderEmptyInspector() {
  $('#extractEntry').disabled = true;
  $('#replaceEntry').disabled = true;
  $('#renameEntry').disabled = true;
  $('#deleteEntry').disabled = true;
  $('#selectionLabel').textContent = 'No selection';
  $('#hexMeta').textContent = 'Select a file to inspect bytes';
  $('#hexGrid').innerHTML = '<div class="view-empty">Select an entry from the archive tree to view its bytes.</div>';
  $('#byteCount').textContent = '0 bytes';
  $('#textEditor').value = '';
  $('#textEditor').placeholder = 'Select a text or structured-data entry to inspect it...';
  $('#textMeta').textContent = 'XML, JSON, text and PSO signature inspection';
  $('#previewMeta').textContent = 'DDS textures and WAV audio are previewed locally';
  $('#previewType').textContent = 'NO SELECTION';
  $('#mediaPreview').innerHTML = '<div class="view-empty">Select a DDS texture or WAV audio entry to preview it.</div>';
}

async function selectEntry(entry) {
  state.selected = entry;
  state.selectedByte = 0;
  state.bytes = new Uint8Array();
  state.textDraft = null;
  state.lastHexStart = -1;
  state.hexOffset = 0;
  $('#hexOffset').value = '0x0';
  $('#selectionLabel').textContent = entry.path;
  $('#hexMeta').textContent = state.folderMode ? `${formatSize(entry.size)} · local file` : `${formatSize(entry.size)} · offset 0x${entry.offset.toString(16).toUpperCase()}`;
  $('#byteCount').textContent = `${entry.size.toLocaleString()} bytes`;
  $('#cursorOffset').textContent = 'Cursor: —';
  $('#statusCursor').textContent = 'Offset: —';
  const isFolder = entry.kind === 'folder';
  $('#extractEntry').disabled = state.folderMode || isFolder;
  $('#replaceEntry').disabled = state.folderMode || state.archive.tocStatus !== 'OPEN' || state.archive.readOnly || isFolder;
  $('#renameEntry').disabled = state.folderMode || state.archive.tocStatus !== 'OPEN' || state.archive.readOnly;
  $('#deleteEntry').disabled = state.folderMode || state.archive.tocStatus !== 'OPEN' || state.archive.readOnly;
  renderTree();
  $('#hexGrid').innerHTML = '<div class="view-empty">Loading entry bytes…</div>';
  const tasks = [renderPreview(entry)];
  if (state.activeTab === 'hex') tasks.push(loadHexPage(true));
  if (state.activeTab === 'text') tasks.push(loadTextEntry(entry));
  await Promise.all(tasks);
}

function hexStartForViewport() {
  const grid = $('#hexGrid');
  const visibleRows = Math.ceil((grid.clientHeight || 500) / 22) + 18;
  const totalRows = Math.ceil((state.selected?.size || 0) / 16);
  const boundedVirtualization = state.selected?.size <= 8 * 1024 * 1024;
  const firstVisible = boundedVirtualization ? Math.max(0, Math.floor(grid.scrollTop / 22) - 8) : 0;
  const startRow = boundedVirtualization ? firstVisible : Math.floor(state.hexOffset / 16);
  return { firstVisible: startRow, visibleRows, totalRows };
}

async function loadEntryBytes(entry, offset = entry.offset, size = entry.size) {
  if (state.folderMode) return invoke('read_folder_file', { rootPath: state.folderRoot, relativePath: entry.path, offset, length: size });
  if (entry.offset !== offset || size !== entry.size) return invoke('read_slice', { path: state.archive.path, offset, length: size });
  return invoke('read_entry', { path: state.archive.path, offset: entry.offset, size: entry.size, storedSize: entry.storedSize ?? null, encoding: entry.encoding ?? null });
}

async function loadHexPage(force = false) {
  const entry = state.selected;
  if (!entry || entry.size === 0) {
    $('#hexGrid').innerHTML = '<div class="view-empty">This file is empty.</div>';
    return;
  }
  const { firstVisible, visibleRows, totalRows } = hexStartForViewport();
  const maxRows = Math.max(1, visibleRows);
  const startRow = Math.min(firstVisible, Math.max(0, totalRows - maxRows));
  if (!force && state.lastHexStart === startRow) return;
  state.lastHexStart = startRow;
  const byteStart = startRow * 16;
  const byteLength = Math.min(maxRows * 16, entry.size - byteStart, 1024 * 1024);
  try {
    let bytes;
    if (entry.encoding === 'deflate' || entry.encoding === 'zlib' || entry.encoding === 'rpf9') {
      const unpacked = Uint8Array.from(await loadEntryBytes(entry));
      bytes = unpacked.subarray(byteStart, byteStart + byteLength);
    } else {
      bytes = state.folderMode
        ? await invoke('read_folder_file', { rootPath: state.folderRoot, relativePath: entry.path, offset: byteStart, length: byteLength })
        : await invoke('read_slice', { path: state.archive.path, offset: entry.offset + byteStart, length: byteLength });
    }
    if (state.selected !== entry || state.lastHexStart !== startRow) return;
    state.bytes = Uint8Array.from(bytes);
    for (const operation of state.operations) {
      if (operation.path !== entry.path || operation.op !== 'replaceBytes') continue;
      const editAt = operation.offset ?? 0;
      for (let i = 0; i < (operation.bytes || []).length; i += 1) {
        const localIndex = editAt + i - byteStart;
        if (localIndex >= 0 && localIndex < state.bytes.length) state.bytes[localIndex] = operation.bytes[i];
      }
    }
    renderHexRows(startRow, totalRows, byteStart);
    updateDecoder(state.selectedByte);
  } catch (error) { showError(error); }
}

function renderHexRows(startRow, totalRows, byteStart) {
  const entry = state.selected;
  const grid = $('#hexGrid');
  const hugeEntry = entry.size > 8 * 1024 * 1024;
  const topSpace = hugeEntry ? 0 : startRow * 22;
  const renderedRows = Math.ceil(state.bytes.length / 16);
  const bottomSpace = hugeEntry ? 0 : Math.max(0, (totalRows - startRow - renderedRows) * 22);
  let html = `<div style="height:${topSpace}px"></div>`;
  for (let row = 0; row < renderedRows; row += 1) {
    const rowStart = row * 16;
    const count = Math.min(16, state.bytes.length - rowStart);
    const absoluteRow = byteStart + rowStart;
    let cells = '';
    let ascii = '';
    for (let col = 0; col < count; col += 1) {
      const offset = absoluteRow + col;
      const value = state.bytes[rowStart + col];
      const selected = state.selectedByte === offset ? ' selected' : '';
      const modified = state.operations.some((op) => op.path === entry.path && (
        op.op === 'replaceText' || (op.op === 'replaceBytes' && offset >= (op.offset ?? 0) && offset < (op.offset ?? 0) + (op.bytes || []).length)
      ));
      cells += `<span class="hex-byte${selected}${modified ? ' changed' : ''}" data-offset="${offset}" tabindex="0">${value.toString(16).padStart(2, '0').toUpperCase()}</span>`;
      ascii += value >= 32 && value <= 126 ? String.fromCharCode(value) : '·';
    }
    html += `<div class="hex-row"><span class="hex-offset">${absoluteRow.toString(16).padStart(8, '0').toUpperCase()}</span><span class="hex-bytes">${cells}</span><span class="hex-ascii">${escapeHTML(ascii)}</span></div>`;
  }
  html += `<div style="height:${bottomSpace}px"></div>`;
  grid.innerHTML = html;
  grid.querySelectorAll('.hex-byte').forEach((cell) => {
    cell.addEventListener('click', () => { state.selectedByte = Number(cell.dataset.offset); refreshHexSelection(); updateDecoder(state.selectedByte); });
    cell.addEventListener('dblclick', () => { if (state.hexEdit) editByte(cell); });
    cell.addEventListener('keydown', (event) => { if (event.key === 'Enter' && state.hexEdit) editByte(cell); });
  });
}

function refreshHexSelection() {
  document.querySelectorAll('.hex-byte.selected').forEach((cell) => cell.classList.remove('selected'));
  const visible = document.querySelector(`.hex-byte[data-offset="${state.selectedByte}"]`);
  if (visible) visible.classList.add('selected');
  $('#cursorOffset').textContent = `Cursor: 0x${state.selectedByte.toString(16).toUpperCase()}`;
  $('#statusCursor').textContent = `Offset: 0x${state.selectedByte.toString(16).toUpperCase()}`;
  $('#hexOffset').value = `0x${state.selectedByte.toString(16).toUpperCase()}`;
}

function editByte(cell) {
  const oldValue = Number.parseInt(cell.textContent, 16);
  const typed = window.prompt('Enter a byte in hexadecimal (00–FF):', oldValue.toString(16).padStart(2, '0').toUpperCase());
  if (typed === null) return;
  const value = Number.parseInt(typed.trim().replace(/^0x/i, ''), 16);
  if (!Number.isInteger(value) || value < 0 || value > 255 || !/^(?:0x)?[\da-f]{1,2}$/i.test(typed.trim())) {
    toast('Enter one hexadecimal byte from 00 to FF.', 'error');
    return;
  }
  const offset = Number(cell.dataset.offset);
  const op = { op: 'replaceBytes', path: state.selected.path, offset, bytes: [value] };
  pushOperation(op);
  const index = offset - state.lastHexStart * 16;
  state.bytes[index] = value;
  renderHexRows(state.lastHexStart, Math.ceil(state.selected.size / 16), state.lastHexStart * 16);
}

function updateDecoder(offset) {
  const index = offset - state.lastHexStart * 16;
  const bytes = state.bytes;
  const remaining = bytes.subarray(Math.max(0, index));
  const endian = $('#endian').value;
  $('#decoderOffset').textContent = `0x${offset.toString(16).toUpperCase()}`;
  $('#decodeU8').textContent = remaining.length >= 1 ? `${remaining[0]} (0x${remaining[0].toString(16).padStart(2, '0').toUpperCase()})` : '—';
  const readU16 = (arr) => endian === 'le' ? arr[0] | arr[1] << 8 : arr[0] << 8 | arr[1];
  const readU32 = (arr) => endian === 'le' ? (arr[0] | arr[1] << 8 | arr[2] << 16 | arr[3] << 24) >>> 0 : (arr[0] << 24 | arr[1] << 16 | arr[2] << 8 | arr[3]) >>> 0;
  $('#decodeU16').textContent = remaining.length >= 2 ? `0x${readU16(remaining).toString(16).padStart(4, '0').toUpperCase()}` : '—';
  $('#decodeU32').textContent = remaining.length >= 4 ? `0x${readU32(remaining).toString(16).padStart(8, '0').toUpperCase()}` : '—';
  if (remaining.length >= 4) {
    const view = new DataView(remaining.buffer, remaining.byteOffset, remaining.byteLength);
    $('#decodeF32').textContent = view.getFloat32(0, endian === 'le').toPrecision(6);
  } else $('#decodeF32').textContent = '—';
}

async function loadTextEntry(entry) {
  const editor = $('#textEditor');
  $('#saveText').disabled = true;
  $('#textEncoding').textContent = state.archive?.readOnly ? 'UTF-8 · read only' : 'UTF-8 · editable';
  if (entry.kind === 'folder') {
    editor.value = '';
    editor.placeholder = 'Folder entries do not contain file data.';
    $('#textMeta').textContent = 'Folder';
    $('#formatText').disabled = true;
    return;
  }
  if (entry.size > 2 * 1024 * 1024) {
    editor.value = '';
    editor.placeholder = `Entry is ${formatSize(entry.size)}. Text view is limited to 2 MB; use the hex view or extract it.`;
    $('#textMeta').textContent = 'Large entry · text preview limit is 2 MB';
    return;
  }
  try {
    const data = await loadEntryBytes(entry);
    if (state.selected !== entry) return;
    const bytes = Uint8Array.from(data);
    let text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    for (const operation of state.operations) {
      if (operation.path !== entry.path) continue;
      if (operation.op === 'replaceText') text = operation.text;
      if (operation.op === 'replaceBytes') {
        const replacement = Uint8Array.from(operation.bytes || []);
        const start = operation.offset ?? 0;
        if (start >= 0 && start + replacement.length <= new TextEncoder().encode(text).length) {
          const current = new TextEncoder().encode(text);
          current.set(replacement, start);
          text = new TextDecoder('utf-8', { fatal: false }).decode(current);
        }
      }
    }
    const isLikelyText = !bytes.some((byte) => byte === 0 || (byte < 9 || (byte > 13 && byte < 32)));
    editor.value = isLikelyText ? text : '';
    editor.placeholder = isLikelyText ? '' : 'Binary entry. Inspect its bytes in Hex & Structure or extract it.';
    const ext = entry.name.split('.').at(-1).toLowerCase();
    const type = ext === 'xml' ? 'XML' : ext === 'json' ? 'JSON' : ext === 'pso' ? 'PSO binary / signature view' : isLikelyText ? 'Plain text' : 'Binary data';
    $('#textMeta').textContent = `${type} · ${formatSize(entry.size)}`;
    $('#textEncoding').textContent = `${isLikelyText ? 'UTF-8' : 'Binary'} · ${isLikelyText ? 'read only' : 'not text'}`;
    $('#saveText').disabled = !isLikelyText || state.archive.tocStatus !== 'OPEN' || state.archive.readOnly || entry.kind === 'folder';
    if (ext === 'json' && isLikelyText) $('#formatText').disabled = false;
    else $('#formatText').disabled = true;
    state.textDraft = text;
  } catch (error) { showError(error); }
}

async function renderPreview(entry) {
  const preview = $('#mediaPreview');
  if (state.audioUrl) { URL.revokeObjectURL(state.audioUrl); state.audioUrl = null; }
  const ext = entry.name.split('.').at(-1).toLowerCase();
  $('#previewType').textContent = ext.toUpperCase();
  $('#previewMeta').textContent = `${entry.name} · ${formatSize(entry.size)}`;
  if (entry.kind === 'folder') {
    const children = state.archive.entries.filter((candidate) => candidate.path.startsWith(`${entry.path}/`) && !candidate.path.slice(entry.path.length + 1).includes('/'));
    preview.innerHTML = `<div class="view-empty">Folder · ${children.length} direct entries. Expand it in the archive tree to browse its contents.</div>`;
    return;
  }
  if (entry.kind === 'archive' || ext === 'rpf') {
    preview.innerHTML = `<div class="audio-card"><h3>${escapeHTML(entry.name)}</h3><p>Nested archive · ${formatSize(entry.size)}</p><button class="mini-button" id="openNestedArchive">Open nested archive</button><p>Nested archives up to 2 GB can be browsed when their table format is supported. The source entry is not modified.</p></div>`;
    $('#openNestedArchive').addEventListener('click', () => openNestedArchive(entry));
    return;
  }
  if (['ydr', 'ydd', 'yft', 'ytd', 'ybn', 'ynv', 'ycd', 'ytyp', 'ymap'].includes(ext)) {
    preview.innerHTML = `<div class="view-empty">${escapeHTML(entry.name)} · GTA resource recognized. This build can browse and extract it, but does not decode Rockstar's RSC7 model graph for a 3D preview. Convert YDR/YDD assets to GLB with external tooling such as <a href="https://github.com/RatPrez/ragekit" target="_blank" rel="noreferrer">ragekit</a>, then open the GLB here; conversion is not bundled.</div>`;
    return;
  }
  if (!['dds', 'wav', 'ogg', 'glb', 'gltf', 'obj'].includes(ext)) {
    preview.innerHTML = `<div class="view-empty">Preview is not available for .${escapeHTML(ext)} files. Extract the entry to open it with another application.</div>`;
    return;
  }
  if (entry.size > 64 * 1024 * 1024) {
    preview.innerHTML = '<div class="view-empty">Media preview is limited to 64 MB. Extract this entry to view it.</div>';
    return;
  }
  try {
    const data = Uint8Array.from(await loadEntryBytes(entry));
    if (state.selected !== entry) return;
    if (['glb', 'gltf', 'obj'].includes(ext)) {
      await renderModel(entry, data, preview);
      return;
    }
    if (ext === 'wav' || ext === 'ogg') {
      const mime = ext === 'wav' ? 'audio/wav' : 'audio/ogg';
      state.audioUrl = URL.createObjectURL(new Blob([data], { type: mime }));
      preview.innerHTML = `<div class="audio-card"><h3>${escapeHTML(entry.name)}</h3><p>${ext.toUpperCase()} audio · ${formatSize(entry.size)}</p><audio controls src="${state.audioUrl}">Your browser does not support audio playback.</audio></div>`;
      return;
    }
    renderDds(data, preview);
  } catch (error) { preview.innerHTML = '<div class="view-empty">Could not load this media preview.</div>'; showError(error); }
}

async function renderModel(entry, bytes, target) {
  let positions = [];
  let faces = [];
  const ext = entry.name.split('.').at(-1).toLowerCase();
  if (ext === 'obj') {
    const text = new TextDecoder().decode(bytes);
    for (const line of text.split(/\r?\n/)) {
      const parts = line.trim().split(/\s+/);
      if (parts[0] === 'v' && parts.length >= 4) positions.push([Number(parts[1]), Number(parts[2]), Number(parts[3])]);
      if (parts[0] === 'f' && parts.length >= 4) {
        const indices = parts.slice(1).map((part) => Number(part.split('/')[0]) - 1);
        for (let i = 1; i < indices.length - 1; i += 1) faces.push([indices[0], indices[i], indices[i + 1]]);
      }
    }
  } else if (ext === 'glb' || ext === 'gltf') {
    let json = null, binary = null;
    if (ext === 'glb') {
      if (bytes.length < 20 || new DataView(bytes.buffer, bytes.byteOffset).getUint32(0, true) !== 0x46546C67) throw new Error('Invalid GLB model header.');
      const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      let cursor = 12;
      while (cursor + 8 <= bytes.length) {
        const length = view.getUint32(cursor, true), type = view.getUint32(cursor + 4, true); cursor += 8;
        if (cursor + length > bytes.length) throw new Error('GLB chunk is truncated.');
        if (type === 0x4E4F534A) json = JSON.parse(new TextDecoder().decode(bytes.subarray(cursor, cursor + length)).trim());
        if (type === 0x004E4942) binary = bytes.subarray(cursor, cursor + length);
        cursor += length;
      }
    } else {
      json = JSON.parse(new TextDecoder().decode(bytes));
      const uri = json.buffers?.[0]?.uri;
      const match = typeof uri === 'string' && uri.match(/^data:[^;,]+;base64,(.+)$/s);
      if (!match) throw new Error('Only self-contained glTF files are supported; external buffer files are not available inside this archive preview.');
      const decoded = atob(match[1]);
      binary = Uint8Array.from(decoded, (character) => character.charCodeAt(0));
    }
    if (json && binary) {
      const accessor = json.accessors?.find((item) => item.type === 'VEC3' && item.componentType === 5126);
      const position = json.meshes?.flatMap((mesh) => mesh.primitives || []).map((primitive) => primitive.attributes?.POSITION).find((index) => index != null);
      const selectedAccessor = position == null ? accessor : json.accessors[position];
      if (selectedAccessor) {
        const bufferView = json.bufferViews[selectedAccessor.bufferView];
        const start = (bufferView.byteOffset || 0) + (selectedAccessor.byteOffset || 0);
        const stride = bufferView.byteStride || 12;
        const data = new DataView(binary.buffer, binary.byteOffset, binary.byteLength);
        const count = Math.min(selectedAccessor.count, 100000);
        positions = Array.from({ length: count }, (_, i) => [data.getFloat32(start + i * stride, true), data.getFloat32(start + i * stride + 4, true), data.getFloat32(start + i * stride + 8, true)]);
        const primitive = json.meshes?.flatMap((mesh) => mesh.primitives || []).find((p) => p.attributes?.POSITION === position);
        if (primitive?.indices != null) {
          const accessor = json.accessors[primitive.indices], bv = json.bufferViews[accessor.bufferView], base = (bv.byteOffset || 0) + (accessor.byteOffset || 0);
          const indexView = new DataView(binary.buffer, binary.byteOffset, binary.byteLength);
          const get = accessor.componentType === 5121
            ? (i) => indexView.getUint8(base + i)
            : accessor.componentType === 5123
              ? (i) => indexView.getUint16(base + i * 2, true)
              : (i) => indexView.getUint32(base + i * 4, true);
          const triangleCount = Math.min(Math.floor(accessor.count / 3), 200000);
          for (let i = 0; i < triangleCount * 3; i += 3) faces.push([get(i), get(i + 1), get(i + 2)]);
        }
      }
    }
  }
  if (!positions.length) { target.innerHTML = `<div class="view-empty">${escapeHTML(entry.name)} · model file recognized, but no directly previewable mesh geometry was found. Preview supports GLB, self-contained glTF, and OBJ geometry only.</div>`; return; }
  const min = [Infinity, Infinity, Infinity];
  const max = [-Infinity, -Infinity, -Infinity];
  for (const point of positions) {
    for (let axis = 0; axis < 3; axis += 1) {
      min[axis] = Math.min(min[axis], point[axis]);
      max[axis] = Math.max(max[axis], point[axis]);
    }
  }
  const center = min.map((value, i) => (value + max[i]) / 2);
  const scale = Math.max(...max.map((value, i) => value - min[i])) || 1;
  target.innerHTML = `<div class="model-preview"><div class="model-canvas-wrap"><canvas class="model-canvas" width="900" height="600"></canvas></div><div class="model-info"><strong>${escapeHTML(entry.name)}</strong><span>${positions.length.toLocaleString()} vertices · ${faces.length.toLocaleString()} triangles</span><span>GLB/glTF/OBJ geometry preview · drag to rotate · scroll to zoom</span></div></div>`;
  const canvas = target.querySelector('canvas');
  const ctx = canvas.getContext('2d');
  let yaw = 0.65, pitch = -0.25, zoom = 1, dragging = false, lastX = 0, lastY = 0;
  const draw = () => {
    ctx.fillStyle = '#0c1118'; ctx.fillRect(0, 0, canvas.width, canvas.height);
    const projected = positions.map((p) => {
      let x = (p[0] - center[0]) / scale, y = (p[1] - center[1]) / scale, z = (p[2] - center[2]) / scale;
      const rx = x * Math.cos(yaw) - z * Math.sin(yaw), rz = x * Math.sin(yaw) + z * Math.cos(yaw);
      const ry = y * Math.cos(pitch) - rz * Math.sin(pitch);
      return [canvas.width / 2 + rx * canvas.height * 0.72 * zoom, canvas.height / 2 - ry * canvas.height * 0.72 * zoom];
    });
    ctx.strokeStyle = '#8eb8de'; ctx.lineWidth = 1; ctx.beginPath();
    for (const face of faces) { if (face.some((i) => !projected[i])) continue; ctx.moveTo(...projected[face[0]]); ctx.lineTo(...projected[face[1]]); ctx.lineTo(...projected[face[2]]); ctx.closePath(); }
    ctx.stroke();
    if (!faces.length) { ctx.fillStyle = '#abd1f1'; for (const [x, y] of projected) { ctx.fillRect(x, y, 2, 2); } }
  };
  canvas.addEventListener('pointerdown', (event) => { dragging = true; lastX = event.clientX; lastY = event.clientY; canvas.setPointerCapture(event.pointerId); });
  canvas.addEventListener('pointerup', () => { dragging = false; });
  canvas.addEventListener('pointermove', (event) => { if (!dragging) return; yaw += (event.clientX - lastX) * 0.01; pitch += (event.clientY - lastY) * 0.01; lastX = event.clientX; lastY = event.clientY; draw(); });
  canvas.addEventListener('wheel', (event) => { zoom = Math.max(0.2, Math.min(5, zoom * (event.deltaY < 0 ? 1.1 : 0.9))); draw(); }, { passive: true });
  draw();
}

function renderDds(bytes, target) {
  if (bytes.length < 128 || new TextDecoder().decode(bytes.subarray(0, 4)) !== 'DDS ') throw new Error('Invalid DDS header.');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const height = view.getUint32(12, true);
  const width = view.getUint32(16, true);
  const pixelFlags = view.getUint32(80, true);
  const fourCC = new TextDecoder().decode(bytes.subarray(84, 88));
  const bpp = view.getUint32(88, true);
  if (!width || !height || width > 4096 || height > 4096) throw new Error('Unsupported DDS dimensions.');
  if (!(pixelFlags & 0x40) || bpp !== 32 || fourCC !== '\0\0\0\0') {
    target.innerHTML = `<div class="view-empty">${escapeHTML(width)} × ${escapeHTML(height)} DDS · compressed or non-RGBA format preview is not supported yet.</div>`;
    return;
  }
  const rMask = view.getUint32(92, true), gMask = view.getUint32(96, true), bMask = view.getUint32(100, true), aMask = view.getUint32(104, true);
  const dataOffset = 128;
  if (dataOffset + width * height * 4 > bytes.length) throw new Error('DDS pixel data is truncated.');
  const extract = (value, mask) => {
    if (!mask) return 255;
    const shift = Math.clz32(mask & -mask) ^ 31;
    const max = mask >>> shift;
    return Math.round(((value & mask) >>> shift) * 255 / max);
  };
  const rgba = new Uint8ClampedArray(width * height * 4);
  for (let i = 0; i < width * height; i += 1) {
    const pixel = view.getUint32(dataOffset + i * 4, true);
    rgba[i * 4] = extract(pixel, rMask);
    rgba[i * 4 + 1] = extract(pixel, gMask);
    rgba[i * 4 + 2] = extract(pixel, bMask);
    rgba[i * 4 + 3] = extract(pixel, aMask);
  }
  target.innerHTML = '';
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  canvas.title = `DDS ${width} × ${height}`;
  canvas.getContext('2d').putImageData(new ImageData(rgba, width, height), 0, 0);
  target.append(canvas);
}

function pushOperation(operation) {
  state.operations.push(operation);
  state.redo = [];
  state.changedPaths.add(operation.path);
  updateTransactions();
  renderTree();
}
function updateTransactions() {
  $('#pendingCount').textContent = state.operations.length;
  $('#undo').disabled = state.operations.length === 0;
  $('#redo').disabled = state.redo.length === 0;
  $('#repack').disabled = !state.archive || state.archive.tocStatus !== 'OPEN' || state.archive.readOnly || (state.archive.rawContainer && state.archive.version !== 'RPF7');
  setStatus(state.operations.length ? `${state.operations.length} pending transaction${state.operations.length === 1 ? '' : 's'}` : (state.archive ? 'Archive ready' : 'Ready'));
}
function undo() {
  if (!state.operations.length) return;
  const op = state.operations.pop();
  state.redo.push(op);
  rebuildChangedPaths();
  updateTransactions();
  if (state.selected) selectEntry(state.selected);
}
function redo() {
  if (!state.redo.length) return;
  const op = state.redo.pop();
  state.operations.push(op);
  rebuildChangedPaths();
  updateTransactions();
  if (state.selected) selectEntry(state.selected);
}
function rebuildChangedPaths() {
  state.changedPaths = new Set(state.operations.map((op) => op.path));
  renderTree();
}

async function selectFileFromDialog() {
  try {
    const path = await openDialog({ multiple: false, filters: [{ name: 'RAGE archives', extensions: ['rpf'] }, { name: 'All files', extensions: ['*'] }] });
    if (path) await openArchive(path);
  } catch (error) { showError(error); }
}
async function selectRpf9Executable() {
  try {
    const path = await openDialog({ multiple: false, filters: [{ name: 'GTA VI game executable', extensions: ['exe'] }] });
    if (!path) return;
    const configuredPath = await invoke('set_rpf9_executable', { path });
    toast(`RPF9 keys loaded locally from ${safeName(configuredPath)}.`, 'success');
    await refreshCurrentRpf9Archive();
  } catch (error) { showError(error); }
}
async function selectRpf9Names() {
  try {
    const path = await openDialog({ multiple: false, filters: [{ name: 'RPF9 names list (text or gzip)', extensions: ['txt', 'gz'] }] });
    if (!path) return;
    const count = await invoke('set_rpf9_names_file', { path });
    toast(`Loaded ${count.toLocaleString()} local name candidates.`, 'success');
    await refreshCurrentRpf9Archive();
  } catch (error) { showError(error); }
}
async function generateSample() {
  try {
    const path = await saveDialog({ defaultPath: 'sample-rpf9.rpf', filters: [{ name: 'RPF archive', extensions: ['rpf'] }] });
    if (!path) return;
    const written = await invoke('generate_sample_rpf9', { outputPath: path });
    toast('Test RPF9 Studio archive generated.', 'success');
    await openArchive(written);
  } catch (error) { showError(error); }
}
async function extractSelected() {
  if (!state.selected || !state.archive) return;
  try {
    const path = await saveDialog({ defaultPath: safeName(state.selected.path), filters: [{ name: 'All files', extensions: ['*'] }] });
    if (!path) return;
    await invoke('extract_archive_entry', { sourcePath: state.archive.path, offset: state.selected.offset, size: state.selected.size, storedSize: state.selected.storedSize ?? null, encoding: state.selected.encoding ?? null, outputPath: path });
    toast(`Extracted ${safeName(state.selected.path)}`, 'success');
  } catch (error) { showError(error); }
}
async function injectFile() {
  if (!state.archive || state.archive.tocStatus !== 'OPEN' || state.archive.readOnly) return;
  try {
    const path = await openDialog({ multiple: false, filters: [{ name: 'All files', extensions: ['*'] }] });
    if (!path) return;
    const name = safeName(path);
    const base = state.selected?.kind === 'folder' ? `${state.selected.path}/` : '';
    const archivePath = window.prompt('Path inside the archive:', `${base}${name}`);
    if (!archivePath) return;
    pushOperation({ op: 'inject', path: archivePath.replaceAll('\\', '/').replace(/^\/+/, ''), diskPath: path });
    toast(`Queued ${name} for injection.`, 'success');
  } catch (error) { showError(error); }
}
async function exportArchive() {
  if (!state.archive || state.archive.readOnly) { toast('This archive format is read-only.'); return; }
  if (!state.operations.length) { toast('There are no pending changes to export.'); return; }
  try {
    const path = await saveDialog({ defaultPath: `${safeName(state.archive.path).replace(/\.rpf$/i, '')}-edited.rpf`, filters: [{ name: 'RPF archive', extensions: ['rpf'] }] });
    if (!path) return;
    if (path.toLocaleLowerCase() === state.archive.path.toLocaleLowerCase()) {
      toast('Choose a different output path; the source archive is never overwritten.', 'error');
      return;
    }
    setStatus('Rebuilding archive...');
    const result = await invoke('repack_rpf', { sourcePath: state.archive.path, outputPath: path, operations: state.operations });
    toast('Archive rebuilt and exported.', 'success');
    await openArchive(result, true);
  } catch (error) { showError(error); }
}

async function replaceSelected() {
  if (!state.selected || state.archive.tocStatus !== 'OPEN' || state.archive.readOnly) return;
  try {
    const diskPath = await openDialog({ multiple: false, filters: [{ name: 'All files', extensions: ['*'] }] });
    if (diskPath) { pushOperation({ op: 'replaceFile', path: state.selected.path, diskPath }); toast(`Replacement queued for ${state.selected.name}.`, 'success'); }
  } catch (error) { showError(error); }
}
function renameSelected() {
  if (!state.selected || state.archive.tocStatus !== 'OPEN' || state.archive.readOnly) return;
  const newPath = window.prompt('Rename archive entry:', state.selected.path);
  if (!newPath || newPath === state.selected.path) return;
  pushOperation({ op: 'rename', path: state.selected.path, newPath: newPath.replaceAll('\\', '/') });
  toast('Rename queued.', 'success');
}
function deleteSelected() {
  if (!state.selected || state.archive.tocStatus !== 'OPEN' || state.archive.readOnly) return;
  if (!window.confirm(`Delete “${state.selected.path}” from the exported archive?`)) return;
  pushOperation({ op: 'delete', path: state.selected.path });
  toast('Delete queued. The source archive remains unchanged.', 'success');
  state.selected = null;
  renderEmptyInspector();
}
function showEntryMenu(x, y, entry) {
  document.querySelector('.context-menu')?.remove();
  if (state.folderMode || state.archive?.readOnly) return;
  const menu = document.createElement('div');
  menu.className = 'context-menu';
  menu.style.left = `${Math.min(x, innerWidth - 190)}px`;
  menu.style.top = `${Math.min(y, innerHeight - 150)}px`;
  const folder = entry.kind === 'folder';
  menu.innerHTML = `${folder ? '' : '<button data-action="extract">⇩ &nbsp; Extract</button><button data-action="replace">◫ &nbsp; Replace...</button>'}<button data-action="rename">✎ &nbsp; Rename</button><button data-action="delete" class="danger">× &nbsp; Delete</button>`;
  document.body.append(menu);
  const dismiss = (event) => {
    if (!menu.contains(event.target)) {
      menu.remove();
      window.removeEventListener('pointerdown', dismiss);
    }
  };
  menu.addEventListener('click', (event) => {
    const action = event.target.closest('button')?.dataset.action;
    menu.remove();
    window.removeEventListener('pointerdown', dismiss);
    if (action === 'extract') extractSelected();
    if (action === 'replace') replaceSelected();
    if (action === 'rename') renameSelected();
    if (action === 'delete') deleteSelected();
  });
  window.addEventListener('pointerdown', dismiss);
  void entry;
}

$('#openArchive').addEventListener('click', selectFileFromDialog);
$('#openFolder').addEventListener('click', async () => {
  try {
    const path = await openDialog({ directory: true, multiple: false });
    if (path) await openFolder(path);
  } catch (error) { showError(error); }
});
$('#setRpf9Executable').addEventListener('click', selectRpf9Executable);
$('#setRpf9Names').addEventListener('click', selectRpf9Names);
$('#backArchive').addEventListener('click', backFromNestedArchive);
$('#generateSample').addEventListener('click', generateSample);
$('#injectFile').addEventListener('click', injectFile);
$('#extractEntry').addEventListener('click', extractSelected);
$('#replaceEntry').addEventListener('click', replaceSelected);
$('#renameEntry').addEventListener('click', renameSelected);
$('#deleteEntry').addEventListener('click', deleteSelected);
$('#repack').addEventListener('click', exportArchive);
$('#undo').addEventListener('click', undo);
$('#redo').addEventListener('click', redo);
$('#refreshTree').addEventListener('click', renderTree);
$('#treeSearch').addEventListener('input', (event) => { state.search = event.target.value; renderTree(); });
$('#endian').addEventListener('change', () => updateDecoder(state.selectedByte));
$('#jumpOffset').addEventListener('click', () => {
  if (!state.selected) return;
  const raw = $('#hexOffset').value.trim();
  const parsed = /^0x[\da-f]+$/i.test(raw) ? Number.parseInt(raw.slice(2), 16) : /^\d+$/.test(raw) ? Number.parseInt(raw, 10) : NaN;
  if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed >= state.selected.size) {
    toast('Enter a valid byte offset within the selected entry.', 'error');
    return;
  }
  state.hexOffset = parsed;
  state.selectedByte = parsed;
  state.lastHexStart = -1;
  if (state.selected.size <= 8 * 1024 * 1024) $('#hexGrid').scrollTop = Math.floor(parsed / 16) * 22;
  loadHexPage(true);
  updateDecoder(parsed);
});
$('#hexOffset').addEventListener('keydown', (event) => { if (event.key === 'Enter') $('#jumpOffset').click(); });
$('#hexGrid').addEventListener('scroll', () => {
  if (!state.renderFrame) state.renderFrame = requestAnimationFrame(() => { state.renderFrame = 0; loadHexPage(false); });
}, { passive: true });
$('#editHex').addEventListener('change', (event) => { state.hexEdit = !state.folderMode && !state.archive?.readOnly && event.target.checked; event.target.checked = state.hexEdit; toast(state.hexEdit ? 'Double-click a byte to edit it.' : 'Hex editing disabled.'); });
$('#textEditor').addEventListener('input', () => {
  const canEdit = state.selected && state.archive?.tocStatus === 'OPEN' && !state.archive?.readOnly && $('#textEditor').placeholder === '';
  $('#saveText').disabled = !canEdit || $('#textEditor').value === state.textDraft;
  $('#textEncoding').textContent = canEdit ? 'UTF-8 · unsaved editor changes' : 'UTF-8 · read only';
});
$('#saveText').addEventListener('click', () => {
  if (!state.selected) return;
  pushOperation({ op: 'replaceText', path: state.selected.path, text: $('#textEditor').value });
  state.textDraft = $('#textEditor').value;
  $('#saveText').disabled = true;
  $('#textEncoding').textContent = 'UTF-8 · pending transaction';
  toast('Text edit added to the transaction log.', 'success');
});
$('#formatText').addEventListener('click', () => {
  try { $('#textEditor').value = JSON.stringify(JSON.parse($('#textEditor').value), null, 2); $('#textEditor').dispatchEvent(new Event('input')); }
  catch { toast('The selected content is not valid JSON.', 'error'); }
});
$('#dismissNotice').addEventListener('click', () => $('#noticeBar').remove());
$('#themeInfo').addEventListener('click', () => toast('RPF9 Studio 0.1 · Rust + Tauri v2 · local archive inspection and editing.'));
document.querySelectorAll('.tab').forEach((tab) => tab.addEventListener('click', () => {
  document.querySelectorAll('.tab').forEach((item) => { item.classList.remove('active'); item.setAttribute('aria-selected', 'false'); });
  tab.classList.add('active'); tab.setAttribute('aria-selected', 'true');
  document.querySelectorAll('.tab-content').forEach((panel) => panel.classList.add('hidden'));
  $(`#tab-${tab.dataset.tab}`).classList.remove('hidden');
  state.activeTab = tab.dataset.tab;
  if (state.selected && state.activeTab === 'hex') { state.lastHexStart = -1; loadHexPage(true); }
  if (state.selected && state.activeTab === 'text') loadTextEntry(state.selected);
}));

document.addEventListener('keydown', (event) => {
  const mod = event.ctrlKey || event.metaKey;
  if (mod && event.key.toLowerCase() === 'o') { event.preventDefault(); selectFileFromDialog(); }
  if (mod && event.key.toLowerCase() === 'k') { event.preventDefault(); $('#treeSearch').focus(); }
  if (mod && event.key.toLowerCase() === 'z') { event.preventDefault(); event.shiftKey ? redo() : undo(); }
  if (mod && event.key.toLowerCase() === 'y') { event.preventDefault(); redo(); }
  if (mod && event.key.toLowerCase() === 's' && state.activeTab === 'text' && !$('#saveText').disabled) { event.preventDefault(); $('#saveText').click(); }
  if (event.key === 'Escape') document.querySelector('.context-menu')?.remove();
});

$('#formatText').disabled = true;
updateTransactions();
