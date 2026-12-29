(() => {
  'use strict';

  const state = {
    app: null,
    flows: [],
    flowMap: new Map(),
    selectedId: null,
    selectedFlow: null,
    view: 'sequence', // 'sequence' | 'structure'
    expandedHosts: new Set(),
    reqTab: 'overview',
    resTab: 'body',
    reqBodyMode: 'pretty', // 'pretty' | 'raw' | 'hex'
    resBodyMode: 'pretty',
    wsSelectedId: null,
    wsDirFilter: 'all',
    filter: {
      search: '',
      regex: false,
      method: 'ALL',
      status: 'ALL',
      type: 'ALL',
      host: ''
    },
    autoScroll: true,
    pendingAutoScroll: false,
    ctxFlowId: null,
    renderScheduled: false,
    android: {
      adbAvailable: false,
      adbPath: '',
      adbError: '',
      certFilename: '',
      devices: [],
      selectedSerial: ''
    }
  };

  const $ = (id) => document.getElementById(id);

  const els = {
    proxyAddrBadge: $('proxyAddrBadge'),
    hintProxyAddr: $('hintProxyAddr'),
    btnRecord: $('btnRecord'),
    btnRecordText: $('btnRecordText'),
    btnClear: $('btnClear'),
    btnSysProxy: $('btnSysProxy'),
    btnSysProxyText: $('btnSysProxyText'),
    btnAndroidModal: $('btnAndroidModal'),
    btnAndroidText: $('btnAndroidText'),
    androidDot: $('androidDot'),
    btnSSLModal: $('btnSSLModal'),
    btnSSLText: $('btnSSLText'),
    btnCertModal: $('btnCertModal'),
    caStatusDot: $('caStatusDot'),
    btnExportHAR: $('btnExportHAR'),
    btnTheme: $('btnTheme'),
    btnQuit: $('btnQuit'),
    filterSearch: $('filterSearch'),
    btnRegex: $('btnRegex'),
    btnClearSearch: $('btnClearSearch'),
    filterMethod: $('filterMethod'),
    filterStatus: $('filterStatus'),
    typeChips: $('typeChips'),
    chkAutoScroll: $('chkAutoScroll'),
    flowCounter: $('flowCounter'),
    leftPane: $('leftPane'),
    vResizer: $('vResizer'),
    hResizer: $('hResizer'),
    sequenceView: $('sequenceView'),
    structureView: $('structureView'),
    flowTableBody: $('flowTableBody'),
    structureTree: $('structureTree'),
    emptyListHint: $('emptyListHint'),
    emptyTreeHint: $('emptyTreeHint'),
    hostFilterPill: $('hostFilterPill'),
    hostFilterText: $('hostFilterText'),
    btnClearHostFilter: $('btnClearHostFilter'),
    inspectorEmpty: $('inspectorEmpty'),
    inspectorDetail: $('inspectorDetail'),
    detMethod: $('detMethod'),
    detStatus: $('detStatus'),
    detURL: $('detURL'),
    detProto: $('detProto'),
    detClient: $('detClient'),
    detSize: $('detSize'),
    detDuration: $('detDuration'),
    detTime: $('detTime'),
    detErrorBanner: $('detErrorBanner'),
    btnCopyURL: $('btnCopyURL'),
    btnCopyCurl: $('btnCopyCurl'),
    btnExportOneHAR: $('btnExportOneHAR'),
    btnBypassHost: $('btnBypassHost'),
    reqSection: $('reqSection'),
    reqTabs: $('reqTabs'),
    reqBodyTools: $('reqBodyTools'),
    reqContent: $('reqContent'),
    resSection: $('resSection'),
    resSectionTitle: $('resSectionTitle'),
    resTabs: $('resTabs'),
    resBodyTools: $('resBodyTools'),
    resContent: $('resContent'),
    tabWS: $('tabWS'),
    wsBadge: $('wsBadge'),
    contextMenu: $('contextMenu'),
    modalCert: $('modalCert'),
    caStatusBox: $('caStatusBox'),
    caPathText: $('caPathText'),
    btnInstallWinCA: $('btnInstallWinCA'),
    lanIPSelect: $('lanIPSelect'),
    modalProxyPort: $('modalProxyPort'),
    certQRImg: $('certQRImg'),
    modalSSL: $('modalSSL'),
    sslEnabled: $('sslEnabled'),
    sslIncludeGroup: $('sslIncludeGroup'),
    sslIncludeHosts: $('sslIncludeHosts'),
    sslExcludeHosts: $('sslExcludeHosts'),
    upstreamProxyInput: $('upstreamProxyInput'),
    btnSaveSSL: $('btnSaveSSL'),
    modalAndroid: $('modalAndroid'),
    androidDeviceSelect: $('androidDeviceSelect'),
    btnRefreshAndroid: $('btnRefreshAndroid'),
    androidADBInfo: $('androidADBInfo'),
    androidProxyStatusBox: $('androidProxyStatusBox'),
    androidProxyAddr: $('androidProxyAddr'),
    btnFillLANProxy: $('btnFillLANProxy'),
    btnFillUSBProxy: $('btnFillUSBProxy'),
    btnFillEmuProxy: $('btnFillEmuProxy'),
    chkAndroidUSBReverse: $('chkAndroidUSBReverse'),
    btnToggleAndroidProxy: $('btnToggleAndroidProxy'),
    btnClearAndroidProxy: $('btnClearAndroidProxy'),
    androidCertStatusBox: $('androidCertStatusBox'),
    androidCertFile: $('androidCertFile'),
    btnInstallAndroidUserCert: $('btnInstallAndroidUserCert'),
    btnInstallAndroidSysCert: $('btnInstallAndroidSysCert'),
    androidLogBox: $('androidLogBox'),
    toast: $('toast')
  };

  let toastTimer = null;
  function showToast(msg, duration = 2600) {
    els.toast.textContent = msg;
    els.toast.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => els.toast.classList.add('hidden'), duration);
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      headers: { 'Content-Type': 'application/json' },
      ...options
    });
    if (!res.ok) {
      const txt = await res.text();
      throw new Error(txt || `HTTP ${res.status}`);
    }
    return res.json();
  }

  // ---- Formatting Utilities ----
  function escapeHTML(str) {
    if (str == null) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function formatBytes(n) {
    if (!n || n <= 0) return '0 B';
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function formatDuration(ms, status) {
    if (status === 'active') return '...';
    if (ms == null) return '-';
    if (ms < 1000) return `${ms} ms`;
    return `${(ms / 1000).toFixed(2)} s`;
  }

  function shortContentType(ct, f) {
    if (f && f.isWebSocket) return 'ws';
    if (f && f.isTunnel) return 'tunnel';
    if (!ct) return '-';
    const base = ct.split(';')[0].trim().toLowerCase();
    if (base.includes('json')) return 'json';
    if (base.includes('html')) return 'html';
    if (base.includes('javascript')) return 'js';
    if (base.includes('css')) return 'css';
    if (base.startsWith('image/')) return base.slice(6);
    if (base.includes('xml')) return 'xml';
    if (base.includes('text/plain')) return 'text';
    if (base.includes('event-stream')) return 'sse';
    if (base.includes('octet-stream')) return 'bin';
    if (base.includes('protobuf') || base.includes('grpc')) return 'proto';
    const parts = base.split('/');
    return parts[1] || base;
  }

  function statusClass(f) {
    if (f.status === 'error') return 's-err';
    if (f.status === 'active' && !f.statusCode) return 's-active';
    const c = f.statusCode;
    if (c >= 200 && c < 300) return 's-2xx';
    if (c >= 300 && c < 400) return 's-3xx';
    if (c >= 400 && c < 500) return 's-4xx';
    if (c >= 500) return 's-5xx';
    return '';
  }

  function methodClass(m) {
    return `m-${(m || '').toUpperCase()}`;
  }

  function highlightJSON(text) {
    try {
      const obj = JSON.parse(text);
      const pretty = JSON.stringify(obj, null, 2);
      const escaped = escapeHTML(pretty);
      return escaped.replace(
        /("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)/g,
        (match) => {
          let cls = 'json-num';
          if (/^"/.test(match)) {
            cls = /:$/.test(match) ? 'json-key' : 'json-str';
          } else if (/true|false/.test(match)) {
            cls = 'json-bool';
          } else if (/null/.test(match)) {
            cls = 'json-null';
          }
          return `<span class="${cls}">${match}</span>`;
        }
      );
    } catch {
      return null;
    }
  }

  function toHexDump(bytes) {
    const maxBytes = 16384; // 16 KB hex preview cap
    const slice = bytes.length > maxBytes ? bytes.slice(0, maxBytes) : bytes;
    const lines = [];
    for (let i = 0; i < slice.length; i += 16) {
      const offset = i.toString(16).padStart(8, '0');
      const hexParts = [];
      let ascii = '';
      for (let j = 0; j < 16; j++) {
        if (i + j < slice.length) {
          const b = slice[i + j];
          hexParts.push(b.toString(16).padStart(2, '0'));
          ascii += b >= 32 && b <= 126 ? String.fromCharCode(b) : '.';
        } else {
          hexParts.push('  ');
        }
      }
      lines.push(`${offset}  ${hexParts.slice(0, 8).join(' ')}  ${hexParts.slice(8).join(' ')}  |${ascii}|`);
    }
    if (bytes.length > maxBytes) {
      lines.push(`\n... 仅显示前 ${maxBytes} 字节（共 ${bytes.length} 字节）`);
    }
    return lines.join('\n');
  }

  function base64ToBytes(b64) {
    const bin = atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  function textToBytes(text) {
    return new TextEncoder().encode(text);
  }

  function copyText(text, label = '已复制到剪贴板') {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => showToast(label)).catch(() => fallbackCopy(text, label));
    } else {
      fallbackCopy(text, label);
    }
  }

  function fallbackCopy(text, label) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    showToast(label);
  }

  // ---- App State UI Sync ----
  function applyAppState(app) {
    state.app = app;
    const port = app.proxyPort || 8888;
    els.proxyAddrBadge.textContent = `:${port}`;
    els.hintProxyAddr.textContent = `127.0.0.1:${port}`;
    els.modalProxyPort.textContent = String(port);

    els.btnRecord.classList.toggle('active', !!app.recording);
    els.btnRecordText.textContent = app.recording ? '录制中' : '已暂停';

    els.btnSysProxy.classList.toggle('active', !!app.systemProxyActive);
    els.btnSysProxyText.textContent = app.systemProxyActive
      ? `系统代理: 已开启 (127.0.0.1:${port})`
      : '系统代理: 未开启';

    const ssl = app.ssl || {};
    els.btnSSLText.textContent = ssl.enabled
      ? (ssl.mode === 'include' ? 'HTTPS 解密(白名单)' : 'HTTPS 解密')
      : 'HTTPS 解密(关)';

    els.caStatusDot.className = `ca-dot ${app.caInstalled ? 'ok' : 'warn'}`;
    els.caStatusDot.title = app.caInstalled ? 'Windows 根证书已信任' : 'Windows 根证书尚未安装';

    // Update Cert modal info if open or initialized
    els.caPathText.textContent = app.caPath || '-';
    if (app.caInstalled) {
      els.caStatusBox.className = 'status-box ok';
      els.caStatusBox.textContent = '✓ XMCharles Root CA 已安装并受 Windows 当前用户信任';
    } else {
      els.caStatusBox.className = 'status-box warn';
      els.caStatusBox.textContent = '⚠ 尚未在 Windows 根证书存储中检测到 XMCharles Root CA';
    }

    const ips = app.lanIPs && app.lanIPs.length ? app.lanIPs : ['127.0.0.1'];
    const prev = els.lanIPSelect.value;
    els.lanIPSelect.innerHTML = ips.map((ip) => `<option value="${escapeHTML(ip)}">${escapeHTML(ip)}</option>`).join('');
    if (prev && ips.includes(prev)) {
      els.lanIPSelect.value = prev;
    }
    updateCertQR();
  }

  function updateCertQR() {
    const ip = els.lanIPSelect.value || '127.0.0.1';
    els.certQRImg.src = `/cert/qr.png?ip=${encodeURIComponent(ip)}&_=${Date.now()}`;
  }

  // ---- Filtering ----
  function matchesFilter(f) {
    const flt = state.filter;
    if (flt.host && f.host.toLowerCase() !== flt.host.toLowerCase()) return false;
    if (flt.method !== 'ALL' && (f.method || '').toUpperCase() !== flt.method) return false;

    if (flt.status !== 'ALL') {
      if (flt.status === 'err') {
        if (f.status !== 'error') return false;
      } else {
        const prefix = parseInt(flt.status[0], 10);
        if (Math.floor((f.statusCode || 0) / 100) !== prefix) return false;
      }
    }

    if (flt.type !== 'ALL') {
      const ct = (f.contentType || '').toLowerCase();
      if (flt.type === 'ws' && !f.isWebSocket) return false;
      if (flt.type === 'json' && !ct.includes('json')) return false;
      if (flt.type === 'html' && !ct.includes('html')) return false;
      if (flt.type === 'js' && !ct.includes('javascript')) return false;
      if (flt.type === 'css' && !ct.includes('css')) return false;
      if (flt.type === 'image' && !ct.includes('image/')) return false;
    }

    if (flt.search) {
      const target = `${f.method} ${f.statusCode || ''} ${f.url} ${f.contentType || ''} ${f.error || ''}`;
      if (flt.regex) {
        try {
          const re = new RegExp(flt.search, 'i');
          if (!re.test(target)) return false;
        } catch {
          return false;
        }
      } else {
        if (!target.toLowerCase().includes(flt.search.toLowerCase())) return false;
      }
    }
    return true;
  }

  function getFilteredFlows() {
    return state.flows.filter(matchesFilter);
  }

  // ---- Rendering List & Tree ----
  function scheduleRender() {
    if (state.renderScheduled) return;
    state.renderScheduled = true;
    requestAnimationFrame(() => {
      state.renderScheduled = false;
      renderFlowList();
    });
  }

  function renderFlowList() {
    const filtered = getFilteredFlows();
    els.flowCounter.textContent = `${filtered.length} / ${state.flows.length}`;

    if (state.view === 'sequence') {
      renderSequenceTable(filtered);
    } else {
      renderStructureTree(filtered);
    }
  }

  function renderSequenceTable(list) {
    els.emptyListHint.classList.toggle('hidden', list.length > 0);
    const prevScrollTop = els.sequenceView.scrollTop;
    const shouldScrollBottom = state.pendingAutoScroll && state.autoScroll && list.length > 0;
    state.pendingAutoScroll = false;

    const html = list.map((f) => {
      const selected = f.id === state.selectedId ? ' selected' : '';
      const statusTxt = f.status === 'error' ? 'ERR' : (f.statusCode || (f.status === 'active' ? '...' : '-'));
      const typeTxt = f.isWebSocket ? `ws(${f.wsCount || 0})` : shortContentType(f.contentType, f);
      return `<tr data-id="${f.id}" class="${selected}">
        <td class="col-id">${f.id}</td>
        <td class="col-method ${methodClass(f.method)}">${escapeHTML(f.method)}</td>
        <td class="col-status ${statusClass(f)}">${escapeHTML(statusTxt)}</td>
        <td class="col-host" title="${escapeHTML(f.host)}">${escapeHTML(f.host)}</td>
        <td class="col-path" title="${escapeHTML(f.url)}">${escapeHTML(f.path || '/')}</td>
        <td class="col-type">${escapeHTML(typeTxt)}</td>
        <td class="col-size">${formatBytes(f.resSize)}</td>
        <td class="col-time">${formatDuration(f.durationMs, f.status)}</td>
      </tr>`;
    }).join('');

    els.flowTableBody.innerHTML = html;
    if (shouldScrollBottom) {
      els.sequenceView.scrollTop = els.sequenceView.scrollHeight;
    } else {
      els.sequenceView.scrollTop = prevScrollTop;
    }
  }

  function syncSelectedRow() {
    els.flowTableBody.querySelectorAll('tr.selected').forEach((el) => el.classList.remove('selected'));
    els.structureTree.querySelectorAll('.tree-row.selected').forEach((el) => el.classList.remove('selected'));
    if (state.selectedId != null) {
      const tr = els.flowTableBody.querySelector(`tr[data-id="${state.selectedId}"]`);
      if (tr) tr.classList.add('selected');
      const node = els.structureTree.querySelector(`.tree-row[data-id="${state.selectedId}"]`);
      if (node) node.classList.add('selected');
    }
  }

  function isSequenceNearBottom() {
    const el = els.sequenceView;
    return el.scrollHeight - el.scrollTop - el.clientHeight <= 48;
  }

  function renderStructureTree(list) {
    els.emptyTreeHint.classList.toggle('hidden', list.length > 0);
    const groups = new Map();
    for (const f of list) {
      const key = `${f.scheme}://${f.host}`;
      if (!groups.has(key)) {
        groups.set(key, { key, scheme: f.scheme, host: f.host, flows: [] });
      }
      groups.get(key).flows.push(f);
    }

    const sorted = Array.from(groups.values()).sort((a, b) => a.host.localeCompare(b.host));
    const html = sorted.map((g) => {
      const expanded = state.expandedHosts.has(g.key);
      let childrenHTML = '';
      if (expanded) {
        childrenHTML = `<div class="tree-children">` + g.flows.map((f) => {
          const sel = f.id === state.selectedId ? ' selected' : '';
          const statusTxt = f.status === 'error' ? 'ERR' : (f.statusCode || '...');
          return `<div class="tree-row${sel}" data-id="${f.id}" data-host="${escapeHTML(f.host)}">
            <span class="${methodClass(f.method)}" style="font-family:var(--font-mono);font-weight:700;width:48px;flex-shrink:0">${escapeHTML(f.method)}</span>
            <span class="${statusClass(f)}" style="font-family:var(--font-mono);width:34px;flex-shrink:0">${escapeHTML(statusTxt)}</span>
            <span class="tree-label" title="${escapeHTML(f.url)}">${escapeHTML(f.path || '/')}</span>
            <span class="tree-count">${formatDuration(f.durationMs, f.status)}</span>
          </div>`;
        }).join('') + `</div>`;
      }
      return `<div class="tree-host">
        <div class="tree-row tree-host-row" data-host-key="${escapeHTML(g.key)}" data-host="${escapeHTML(g.host)}">
          <span class="tree-caret">${expanded ? '▼' : '▶'}</span>
          <span class="tree-scheme ${escapeHTML(g.scheme)}">${escapeHTML(g.scheme)}</span>
          <span class="tree-label"><strong>${escapeHTML(g.host)}</strong></span>
          <span class="tree-count">${g.flows.length}</span>
        </div>
        ${childrenHTML}
      </div>`;
    }).join('');

    const prevTreeScroll = els.structureView.scrollTop;
    els.structureTree.innerHTML = html;
    els.structureView.scrollTop = prevTreeScroll;
  }

  // ---- Flow Detail Inspector ----
  async function selectFlow(id) {
    state.selectedId = id;
    state.wsSelectedId = null;
    syncSelectedRow();
    try {
      const flow = await api(`/api/flows/${id}`);
      if (state.selectedId !== id) return;
      state.selectedFlow = flow;
      if (flow.isWebSocket) {
        state.resTab = 'ws';
      } else if (state.resTab === 'ws') {
        state.resTab = 'body';
      }
      renderInspector();
    } catch (err) {
      showToast(`加载请求详情失败: ${err.message}`);
    }
  }

  async function refreshSelectedFlow(id) {
    try {
      const flow = await api(`/api/flows/${id}`);
      if (state.selectedId !== id) return;
      const reqScroll = els.reqContent.scrollTop;
      const resScroll = els.resContent.scrollTop;
      state.selectedFlow = flow;
      renderInspector();
      els.reqContent.scrollTop = reqScroll;
      els.resContent.scrollTop = resScroll;
    } catch {}
  }

  function renderInspector() {
    const f = state.selectedFlow;
    if (!f) {
      els.inspectorEmpty.classList.remove('hidden');
      els.inspectorDetail.classList.add('hidden');
      return;
    }

    els.inspectorEmpty.classList.add('hidden');
    els.inspectorDetail.classList.remove('hidden');

    els.detMethod.textContent = f.method;
    els.detMethod.className = `method-badge ${methodClass(f.method)}`;

    const statusTxt = f.status === 'error' ? 'ERROR' : (f.statusCode || f.status);
    els.detStatus.textContent = statusTxt;
    els.detStatus.className = `status-badge ${statusClass(f)}`;

    els.detURL.textContent = f.url;
    els.detProto.textContent = [f.request?.proto || 'HTTP/1.1', f.tlsVersion].filter(Boolean).join(' · ');
    els.detClient.textContent = `Client: ${f.clientAddr || '-'}`;
    els.detSize.textContent = `↑ ${formatBytes(f.reqSize)} / ↓ ${formatBytes(f.resSize)}`;
    els.detDuration.textContent = formatDuration(f.durationMs, f.status);
    els.detTime.textContent = f.startTime ? new Date(f.startTime).toLocaleTimeString() : '-';

    if (f.error) {
      els.detErrorBanner.textContent = f.error;
      els.detErrorBanner.classList.remove('hidden');
    } else {
      els.detErrorBanner.classList.add('hidden');
    }

    // Show WebSocket tab if WS flow
    els.tabWS.classList.toggle('hidden', !f.isWebSocket);
    els.wsBadge.textContent = String((f.wsMessages || []).length);
    els.resSectionTitle.textContent = f.isWebSocket ? 'Response / WebSocket' : 'Response';

    syncSubTabActive(els.reqTabs, state.reqTab);
    syncSubTabActive(els.resTabs, state.resTab);

    renderRequestPane(f);
    renderResponsePane(f);
  }

  function syncSubTabActive(container, activeTab) {
    container.querySelectorAll('.sub-tab').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.tab === activeTab);
    });
  }

  function renderRequestPane(f) {
    els.reqBodyTools.innerHTML = '';
    const req = f.request;
    if (!req) {
      els.reqContent.innerHTML = '<div class="empty-body">无请求数据</div>';
      return;
    }

    switch (state.reqTab) {
      case 'overview': {
        const rows = [
          ['URL', f.url],
          ['Method', f.method],
          ['Status', f.status === 'error' ? `Error: ${f.error}` : `${f.statusCode || '-'} (${f.status})`],
          ['Protocol', req.proto || '-'],
          ['TLS', f.tlsVersion || (f.scheme === 'https' ? 'HTTPS' : '-')],
          ['Host', f.host],
          ['Client IP', f.clientAddr || '-'],
          ['Start Time', f.startTime ? new Date(f.startTime).toLocaleString() : '-'],
          ['Duration', formatDuration(f.durationMs, f.status)],
          ['Request Size', formatBytes(f.reqSize)],
          ['Response Size', formatBytes(f.resSize)],
          ['Content-Type', f.contentType || '-']
        ];
        els.reqContent.innerHTML = renderKVTable(rows);
        break;
      }
      case 'headers':
        els.reqContent.innerHTML = renderHeadersTable(req.headers);
        break;
      case 'query': {
        const params = [];
        try {
          const u = new URL(req.url);
          u.searchParams.forEach((v, k) => params.push([k, v]));
        } catch {}
        els.reqContent.innerHTML = params.length
          ? renderKVTable(params)
          : '<div class="empty-body">无 Query 参数</div>';
        break;
      }
      case 'cookies': {
        const cookieStr = getHeaderCI(req.headers, 'cookie');
        if (!cookieStr) {
          els.reqContent.innerHTML = '<div class="empty-body">无 Request Cookies</div>';
        } else {
          const rows = cookieStr.split(';').map((p) => {
            const idx = p.indexOf('=');
            return idx > -1 ? [p.slice(0, idx).trim(), p.slice(idx + 1).trim()] : [p.trim(), ''];
          });
          els.reqContent.innerHTML = renderKVTable(rows);
        }
        break;
      }
      case 'body':
        renderBodyPanel(req.body, req.contentType, els.reqContent, els.reqBodyTools, 'req', f.id);
        break;
      case 'raw':
        els.reqContent.innerHTML = `<pre class="code-pre">${escapeHTML(buildRawRequest(req))}</pre>`;
        break;
    }
  }

  function renderResponsePane(f) {
    els.resBodyTools.innerHTML = '';

    if (state.resTab === 'ws' && f.isWebSocket) {
      renderWebSocketPanel(f);
      return;
    }

    const res = f.response;
    if (!res) {
      els.resContent.innerHTML = f.isTunnel
        ? '<div class="empty-body">当前连接为 HTTPS 透传隧道（未开启解密或域名在跳过列表中）。</div>'
        : `<div class="empty-body">${f.status === 'active' ? '等待服务端响应...' : '无响应数据'}</div>`;
      return;
    }

    switch (state.resTab) {
      case 'headers':
        els.resContent.innerHTML = renderHeadersTable(res.headers);
        break;
      case 'cookies': {
        const setCookies = getHeaderAllCI(res.headers, 'set-cookie');
        if (!setCookies.length) {
          els.resContent.innerHTML = '<div class="empty-body">无 Set-Cookie 响应头</div>';
        } else {
          const rows = setCookies.map((c) => {
            const idx = c.indexOf('=');
            return idx > -1 ? [c.slice(0, idx).trim(), c.slice(idx + 1).trim()] : ['Set-Cookie', c];
          });
          els.resContent.innerHTML = renderKVTable(rows);
        }
        break;
      }
      case 'body':
        renderBodyPanel(res.body, res.contentType, els.resContent, els.resBodyTools, 'res', f.id);
        break;
      case 'raw':
        els.resContent.innerHTML = `<pre class="code-pre">${escapeHTML(buildRawResponse(res))}</pre>`;
        break;
    }
  }

  function renderBodyPanel(body, contentType, container, toolsEl, side, flowId) {
    if (!body || (!body.text && !body.base64)) {
      container.innerHTML = '<div class="empty-body">Body 为空</div>';
      return;
    }

    const modeKey = side === 'req' ? 'reqBodyMode' : 'resBodyMode';
    const mode = state[modeKey];
    const ct = (contentType || body.contentType || '').toLowerCase();

    const encodingTag = body.encoding ? `<span class="meta-tag">${escapeHTML(body.encoding)}</span>` : '';
    const truncTag = body.truncated ? `<span class="meta-tag" style="color:var(--amber)">已截断</span>` : '';
    const downloadBtn = side === 'res'
      ? `<a class="btn btn-xs" href="/api/flows/${flowId}/body/raw" target="_blank">下载原始文件</a>`
      : '';

    toolsEl.innerHTML = `
      ${encodingTag}${truncTag}
      <button class="btn btn-xs ${mode === 'pretty' ? 'btn-primary' : ''}" data-bmode="pretty">美化</button>
      <button class="btn btn-xs ${mode === 'raw' ? 'btn-primary' : ''}" data-bmode="raw">原文</button>
      <button class="btn btn-xs ${mode === 'hex' ? 'btn-primary' : ''}" data-bmode="hex">Hex</button>
      <button class="btn btn-xs" data-bcopy="1">复制</button>
      ${downloadBtn}
    `;

    toolsEl.querySelectorAll('[data-bmode]').forEach((b) => {
      b.onclick = () => {
        state[modeKey] = b.dataset.bmode;
        if (side === 'req') renderRequestPane(state.selectedFlow);
        else renderResponsePane(state.selectedFlow);
      };
    });

    const copyBtn = toolsEl.querySelector('[data-bcopy]');
    if (copyBtn) {
      copyBtn.onclick = () => {
        const text = body.isBinary ? body.base64 : body.text;
        copyText(text || '', 'Body 已复制');
      };
    }

    if (mode === 'hex') {
      const bytes = body.isBinary ? base64ToBytes(body.base64) : textToBytes(body.text || '');
      container.innerHTML = `<pre class="code-pre nowrap">${escapeHTML(toHexDump(bytes))}</pre>`;
      return;
    }

    if (body.isBinary) {
      if (ct.startsWith('image/') && side === 'res') {
        container.innerHTML = `<div class="img-preview-wrap">
          <div class="meta-tag">${escapeHTML(ct)} · ${formatBytes(body.size)}</div>
          <img class="img-preview" src="/api/flows/${flowId}/body/raw" alt="Response Image Preview">
        </div>`;
        return;
      }
      if (mode === 'pretty') {
        const bytes = base64ToBytes(body.base64);
        container.innerHTML = `<div class="meta-tag" style="margin-bottom:8px;display:inline-block">二进制数据 (${escapeHTML(ct || 'binary')} · ${formatBytes(body.size)})</div>
          <pre class="code-pre nowrap">${escapeHTML(toHexDump(bytes))}</pre>`;
      } else {
        container.innerHTML = `<pre class="code-pre">${escapeHTML(body.base64)}</pre>`;
      }
      return;
    }

    // Text body
    const text = body.text || '';
    if (mode === 'pretty') {
      // Try JSON syntax highlighting
      if (ct.includes('json') || text.trim().startsWith('{') || text.trim().startsWith('[')) {
        const highlighted = highlightJSON(text);
        if (highlighted) {
          container.innerHTML = `<pre class="code-pre">${highlighted}</pre>`;
          return;
        }
      }
      // Try x-www-form-urlencoded table
      if (ct.includes('application/x-www-form-urlencoded')) {
        const params = new URLSearchParams(text);
        const rows = [];
        params.forEach((v, k) => rows.push([k, v]));
        if (rows.length) {
          container.innerHTML = renderKVTable(rows);
          return;
        }
      }
    }

    container.innerHTML = `<pre class="code-pre">${escapeHTML(text)}</pre>`;
  }

  function renderWebSocketPanel(f) {
    const msgs = f.wsMessages || [];
    els.resBodyTools.innerHTML = `
      <select id="wsDirSelect" class="filter-select" style="height:24px;font-size:11px">
        <option value="all"${state.wsDirFilter === 'all' ? ' selected' : ''}>全部帧 (${msgs.length})</option>
        <option value="send"${state.wsDirFilter === 'send' ? ' selected' : ''}>↑ 发送</option>
        <option value="recv"${state.wsDirFilter === 'recv' ? ' selected' : ''}>↓ 接收</option>
      </select>
    `;
    $('wsDirSelect').onchange = (e) => {
      state.wsDirFilter = e.target.value;
      renderWebSocketPanel(state.selectedFlow);
    };

    const filtered = msgs.filter((m) => state.wsDirFilter === 'all' || m.direction === state.wsDirFilter);
    if (!filtered.length) {
      els.resContent.innerHTML = '<div class="empty-body">暂无 WebSocket 消息帧，等待实时通信...</div>';
      return;
    }

    if (!state.wsSelectedId || !filtered.some((m) => m.id === state.wsSelectedId)) {
      state.wsSelectedId = filtered[filtered.length - 1].id;
    }
    const selMsg = filtered.find((m) => m.id === state.wsSelectedId) || filtered[0];

    const rowsHTML = filtered.map((m) => {
      const sel = m.id === selMsg.id ? ' selected' : '';
      const dirLabel = m.direction === 'send' ? '↑ Send' : '↓ Recv';
      const dirCls = m.direction === 'send' ? 'ws-dir-send' : 'ws-dir-recv';
      const preview = m.isBinary ? `[Binary ${formatBytes(m.size)}]` : (m.payload || '').slice(0, 120);
      const t = m.timestamp ? new Date(m.timestamp).toLocaleTimeString() : '';
      return `<tr data-wsid="${m.id}" class="${sel}">
        <td class="${dirCls}" style="width:66px">${dirLabel}</td>
        <td style="width:58px">${escapeHTML(m.type)}</td>
        <td>${escapeHTML(preview)}</td>
        <td style="width:64px;text-align:right">${formatBytes(m.size)}</td>
        <td style="width:76px;text-align:right;color:var(--text-dim)">${t}</td>
      </tr>`;
    }).join('');

    let payloadHTML = '';
    if (selMsg.isBinary) {
      payloadHTML = `<pre class="code-pre nowrap">${escapeHTML(toHexDump(base64ToBytes(selMsg.payload || '')))}</pre>`;
    } else {
      const hl = highlightJSON(selMsg.payload || '');
      payloadHTML = `<pre class="code-pre">${hl || escapeHTML(selMsg.payload || '')}</pre>`;
    }

    const prevWsTable = els.resContent.querySelector('.ws-table-wrap');
    const prevWsPayload = els.resContent.querySelector('.ws-payload-box');
    const prevTableScroll = prevWsTable ? prevWsTable.scrollTop : 0;
    const prevPayloadScroll = prevWsPayload ? prevWsPayload.scrollTop : 0;

    els.resContent.innerHTML = `
      <div class="ws-layout">
        <div class="ws-table-wrap">
          <table class="ws-table">
            <thead>
              <tr><th>方向</th><th>类型</th><th>内容预览</th><th style="text-align:right">大小</th><th style="text-align:right">时间</th></tr>
            </thead>
            <tbody id="wsTableBody">${rowsHTML}</tbody>
          </table>
        </div>
        <div class="ws-payload-box">${payloadHTML}</div>
      </div>
    `;

    const newWsTable = els.resContent.querySelector('.ws-table-wrap');
    const newWsPayload = els.resContent.querySelector('.ws-payload-box');
    if (newWsTable) newWsTable.scrollTop = prevTableScroll;
    if (newWsPayload) newWsPayload.scrollTop = prevPayloadScroll;

    const wsBody = $('wsTableBody');
    if (wsBody) {
      wsBody.onclick = (e) => {
        const tr = e.target.closest('tr[data-wsid]');
        if (!tr) return;
        state.wsSelectedId = Number(tr.dataset.wsid);
        renderWebSocketPanel(state.selectedFlow);
      };
    }
  }

  function renderKVTable(rows) {
    return `<table class="kv-table"><tbody>` +
      rows.map(([k, v]) => `<tr><th>${escapeHTML(k)}</th><td>${escapeHTML(v)}</td></tr>`).join('') +
      `</tbody></table>`;
  }

  function renderHeadersTable(headers) {
    if (!headers) return '<div class="empty-body">无 Headers</div>';
    const keys = Object.keys(headers).sort((a, b) => a.localeCompare(b));
    if (!keys.length) return '<div class="empty-body">无 Headers</div>';
    const rows = [];
    for (const k of keys) {
      const vals = Array.isArray(headers[k]) ? headers[k] : [headers[k]];
      for (const v of vals) rows.push([k, v]);
    }
    return renderKVTable(rows);
  }

  function getHeaderCI(headers, name) {
    if (!headers) return '';
    const target = name.toLowerCase();
    for (const k of Object.keys(headers)) {
      if (k.toLowerCase() === target) {
        return Array.isArray(headers[k]) ? headers[k].join('; ') : headers[k];
      }
    }
    return '';
  }

  function getHeaderAllCI(headers, name) {
    if (!headers) return [];
    const target = name.toLowerCase();
    for (const k of Object.keys(headers)) {
      if (k.toLowerCase() === target) {
        return Array.isArray(headers[k]) ? headers[k] : [headers[k]];
      }
    }
    return [];
  }

  function buildRawRequest(req) {
    const uri = req.path + (req.query ? '?' + req.query : '');
    const lines = [`${req.method} ${uri || '/'} ${req.proto || 'HTTP/1.1'}`];
    if (req.host) lines.push(`Host: ${req.host}`);
    if (req.headers) {
      for (const k of Object.keys(req.headers).sort()) {
        if (k.toLowerCase() === 'host') continue;
        for (const v of req.headers[k]) lines.push(`${k}: ${v}`);
      }
    }
    lines.push('');
    if (req.body) {
      lines.push(req.body.isBinary ? `[Binary ${formatBytes(req.body.size)}]` : (req.body.text || ''));
    }
    return lines.join('\r\n');
  }

  function buildRawResponse(res) {
    const lines = [`${res.proto || 'HTTP/1.1'} ${res.status || res.statusCode}`];
    if (res.headers) {
      for (const k of Object.keys(res.headers).sort()) {
        for (const v of res.headers[k]) lines.push(`${k}: ${v}`);
      }
    }
    lines.push('');
    if (res.body) {
      lines.push(res.body.isBinary ? `[Binary ${formatBytes(res.body.size)}]` : (res.body.text || ''));
    }
    return lines.join('\r\n');
  }

  // ---- SSE Realtime Connection ----
  function connectSSE() {
    const es = new EventSource('/api/events');
    es.onmessage = (evt) => {
      try {
        const ev = JSON.parse(evt.data);
        handleEvent(ev);
      } catch {}
    };
    es.onerror = () => {
      es.close();
      setTimeout(connectSSE, 2000);
    };
  }

  function handleEvent(ev) {
    switch (ev.type) {
      case 'state':
        applyAppState(ev.data);
        break;
      case 'flow_add': {
        const f = ev.data;
        const nearBottom = isSequenceNearBottom();
        state.flows.push(f);
        state.flowMap.set(f.id, f);
        if (state.autoScroll && nearBottom) {
          state.pendingAutoScroll = true;
        }
        scheduleRender();
        break;
      }
      case 'flow_update': {
        const f = ev.data;
        const existing = state.flowMap.get(f.id);
        if (existing) {
          Object.assign(existing, f);
        } else {
          state.flows.push(f);
          state.flowMap.set(f.id, f);
        }
        scheduleRender();
        if (state.selectedId === f.id) {
          refreshSelectedFlow(f.id);
        }
        break;
      }
      case 'ws_message': {
        const { flowId, message, summary } = ev.data;
        const existing = state.flowMap.get(flowId);
        if (existing && summary) Object.assign(existing, summary);
        scheduleRender();
        if (state.selectedId === flowId && state.selectedFlow) {
          if (!state.selectedFlow.wsMessages) state.selectedFlow.wsMessages = [];
          state.selectedFlow.wsMessages.push(message);
          if (summary) {
            state.selectedFlow.reqSize = summary.reqSize;
            state.selectedFlow.resSize = summary.resSize;
          }
          els.wsBadge.textContent = String(state.selectedFlow.wsMessages.length);
          els.detSize.textContent = `↑ ${formatBytes(state.selectedFlow.reqSize)} / ↓ ${formatBytes(state.selectedFlow.resSize)}`;
          if (state.resTab === 'ws') {
            renderWebSocketPanel(state.selectedFlow);
          }
        }
        break;
      }
      case 'clear':
        state.flows = [];
        state.flowMap.clear();
        state.selectedId = null;
        state.selectedFlow = null;
        renderInspector();
        scheduleRender();
        break;
      case 'clear_host': {
        const hostLower = (ev.data.host || '').toLowerCase();
        state.flows = state.flows.filter((f) => f.host.toLowerCase() !== hostLower);
        state.flowMap = new Map(state.flows.map((f) => [f.id, f]));
        if (state.selectedFlow && state.selectedFlow.host.toLowerCase() === hostLower) {
          state.selectedId = null;
          state.selectedFlow = null;
          renderInspector();
        }
        scheduleRender();
        break;
      }
    }
  }

  // ---- Actions ----
  async function copyFlowCurl(id) {
    try {
      const data = await api(`/api/flows/${id}/curl`);
      copyText(data.curl || '', 'cURL 命令已复制');
    } catch (err) {
      showToast(`生成 cURL 失败: ${err.message}`);
    }
  }

  async function bypassSSLForHost(host) {
    if (!host) return;
    try {
      const app = await api('/api/ssl/exclude', {
        method: 'POST',
        body: JSON.stringify({ host })
      });
      applyAppState(app);
      showToast(`已将 ${host} 加入 HTTPS 跳过解密列表`);
    } catch (err) {
      showToast(`操作失败: ${err.message}`);
    }
  }

  function setHostFilter(host) {
    state.filter.host = host || '';
    if (state.filter.host) {
      els.hostFilterText.textContent = `域名: ${state.filter.host}`;
      els.hostFilterPill.classList.remove('hidden');
    } else {
      els.hostFilterPill.classList.add('hidden');
    }
    scheduleRender();
  }

  // ---- Modals ----
  function openModal(id) {
    $(id).classList.remove('hidden');
  }
  function closeModal(id) {
    $(id).classList.add('hidden');
  }

  function openSSLModal() {
    if (!state.app) return;
    const ssl = state.app.ssl || { enabled: true, mode: 'all', includeHosts: [], excludeHosts: [] };
    els.sslEnabled.checked = !!ssl.enabled;
    document.querySelectorAll('input[name="sslMode"]').forEach((r) => {
      r.checked = r.value === (ssl.mode || 'all');
    });
    els.sslIncludeHosts.value = (ssl.includeHosts || []).join('\n');
    els.sslExcludeHosts.value = (ssl.excludeHosts || []).join('\n');
    els.upstreamProxyInput.value = state.app.upstreamProxy || '';
    updateSSLIncludeVisibility();
    openModal('modalSSL');
  }

  function updateSSLIncludeVisibility() {
    const mode = document.querySelector('input[name="sslMode"]:checked')?.value || 'all';
    els.sslIncludeGroup.style.opacity = mode === 'include' ? '1' : '0.5';
  }

  // ---- Android ADB Device Management ----
  function getDefaultAndroidProxyAddr() {
    const saved = localStorage.getItem('xmcharles_android_proxy');
    if (saved) return saved;
    const port = state.app?.proxyPort || 8888;
    const ip = (state.app?.lanIPs && state.app.lanIPs.length) ? state.app.lanIPs[0] : '127.0.0.1';
    return `${ip}:${port}`;
  }

  function selectedAndroidDevice() {
    return state.android.devices.find((d) => d.serial === state.android.selectedSerial) || null;
  }

  async function refreshAndroidDevices(silent = false) {
    if (!silent) {
      els.btnRefreshAndroid.disabled = true;
      els.btnRefreshAndroid.textContent = '刷新中...';
    }
    try {
      const data = await api('/api/android/devices');
      state.android.adbAvailable = !!data.adbAvailable;
      state.android.adbPath = data.adbPath || '';
      state.android.adbError = data.adbError || '';
      state.android.certFilename = data.certFilename || '';
      state.android.devices = data.devices || [];

      if (!state.android.devices.some((d) => d.serial === state.android.selectedSerial)) {
        const online = state.android.devices.find((d) => d.state === 'device') || state.android.devices[0];
        state.android.selectedSerial = online ? online.serial : '';
      }
      renderAndroidPanel();
    } catch (err) {
      if (!silent) showToast(`刷新 Android 设备失败: ${err.message}`, 3500);
    } finally {
      if (!silent) {
        els.btnRefreshAndroid.disabled = false;
        els.btnRefreshAndroid.textContent = '刷新设备';
      }
    }
  }

  function renderAndroidPanel() {
    const a = state.android;
    const onlineDevices = a.devices.filter((d) => d.state === 'device');
    const anyProxyOn = onlineDevices.some((d) => d.proxyEnabled);

    // Sync toolbar indicator
    if (onlineDevices.length > 0) {
      els.btnAndroidText.textContent = anyProxyOn
        ? `Android (${onlineDevices.length} · 代理中)`
        : `Android (${onlineDevices.length})`;
      els.androidDot.className = `ca-dot ${anyProxyOn ? 'ok' : 'warn'}`;
    } else {
      els.btnAndroidText.textContent = 'Android';
      els.androidDot.className = 'ca-dot hidden';
    }

    // ADB info text
    if (!a.adbAvailable) {
      els.androidADBInfo.textContent = a.adbError || '未检测到 adb，请安装 Android Platform-Tools 并加入 PATH。';
      els.androidADBInfo.style.color = 'var(--red)';
    } else {
      els.androidADBInfo.textContent = `ADB 路径：${a.adbPath}（已发现 ${a.devices.length} 台设备）`;
      els.androidADBInfo.style.color = '';
    }

    els.androidCertFile.textContent = a.certFilename || '-';

    // Device select options
    if (!a.devices.length) {
      els.androidDeviceSelect.innerHTML = '<option value="">未检测到已连接的 Android 设备（请开启 USB 调试）</option>';
    } else {
      els.androidDeviceSelect.innerHTML = a.devices.map((d) => {
        const ver = d.androidVersion ? `Android ${d.androidVersion}` : d.state;
        const proxyTag = d.state !== 'device'
          ? `[${d.state}]`
          : (d.proxyEnabled ? `[代理: ${d.currentProxy}]` : '[直连]');
        return `<option value="${escapeHTML(d.serial)}">${escapeHTML(d.model)} (${escapeHTML(d.serial)}) · ${escapeHTML(ver)} ${escapeHTML(proxyTag)}</option>`;
      }).join('');
      els.androidDeviceSelect.value = a.selectedSerial;
    }

    if (!els.androidProxyAddr.value.trim()) {
      els.androidProxyAddr.value = getDefaultAndroidProxyAddr();
    }

    const dev = selectedAndroidDevice();
    const ready = !!(a.adbAvailable && dev && dev.state === 'device');

    els.btnToggleAndroidProxy.disabled = !ready;
    els.btnClearAndroidProxy.disabled = !ready;
    els.btnInstallAndroidUserCert.disabled = !ready;
    els.btnInstallAndroidSysCert.disabled = !ready;

    if (!dev) {
      els.androidProxyStatusBox.className = 'status-box warn';
      els.androidProxyStatusBox.textContent = '请通过 USB 或无线 ADB 连接 Android 设备后点击「刷新设备」';
      els.androidCertStatusBox.className = 'status-box warn';
      els.androidCertStatusBox.textContent = '未选择设备';
      els.btnClearAndroidProxy.classList.add('hidden');
      els.btnToggleAndroidProxy.textContent = '开启代理到此地址';
      return;
    }

    if (dev.state !== 'device') {
      els.androidProxyStatusBox.className = 'status-box warn';
      els.androidProxyStatusBox.textContent = `设备状态异常：${dev.state}（请在手机屏幕上点击允许 USB 调试）`;
      els.androidCertStatusBox.className = 'status-box warn';
      els.androidCertStatusBox.textContent = `设备状态：${dev.state}`;
      els.btnClearAndroidProxy.classList.add('hidden');
      return;
    }

    // Proxy status & smart toggle button label
    const targetAddr = els.androidProxyAddr.value.trim();
    if (dev.proxyEnabled) {
      els.androidProxyStatusBox.className = 'status-box ok';
      els.androidProxyStatusBox.textContent = `✓ 当前设备代理已开启：${dev.currentProxy}`;
      if (targetAddr && targetAddr !== dev.currentProxy) {
        els.btnToggleAndroidProxy.textContent = '切换到此新地址';
        els.btnToggleAndroidProxy.classList.add('btn-primary');
        els.btnClearAndroidProxy.classList.remove('hidden');
      } else {
        els.btnToggleAndroidProxy.textContent = '关闭代理（恢复直连）';
        els.btnToggleAndroidProxy.classList.remove('btn-primary');
        els.btnClearAndroidProxy.classList.add('hidden');
      }
    } else {
      els.androidProxyStatusBox.className = 'status-box warn';
      els.androidProxyStatusBox.textContent = '当前设备代理未开启（直连）';
      els.btnToggleAndroidProxy.textContent = '开启代理到此地址';
      els.btnToggleAndroidProxy.classList.add('btn-primary');
      els.btnClearAndroidProxy.classList.add('hidden');
    }

    // Cert status
    if (dev.systemCertInstalled) {
      els.androidCertStatusBox.className = 'status-box ok';
      els.androidCertStatusBox.textContent = `✓ 已检测到系统证书 ${dev.certFilename}`;
    } else {
      els.androidCertStatusBox.className = 'status-box warn';
      els.androidCertStatusBox.textContent = '未检测到系统级证书（若已安装为用户证书可忽略此提示）';
    }
  }

  function showAndroidLog(ok, message, details) {
    els.androidLogBox.classList.remove('hidden', 'ok', 'err');
    els.androidLogBox.classList.add(ok ? 'ok' : 'err');
    els.androidLogBox.textContent = details ? `${message}\n${details}` : message;
  }

  async function setAndroidProxy(enabled) {
    const dev = selectedAndroidDevice();
    if (!dev) return;
    const addr = els.androidProxyAddr.value.trim();
    if (enabled && addr) {
      localStorage.setItem('xmcharles_android_proxy', addr);
    }

    els.btnToggleAndroidProxy.disabled = true;
    els.btnClearAndroidProxy.disabled = true;
    try {
      const res = await fetch('/api/android/proxy', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          serial: dev.serial,
          enabled,
          proxyAddr: addr,
          useUSBReverse: els.chkAndroidUSBReverse.checked
        })
      });
      const data = await res.json();
      showAndroidLog(!!data.ok, data.message || '', data.details || '');
      showToast(data.message || (data.ok ? '操作成功' : '操作失败'), 3500);
      await refreshAndroidDevices(true);
    } catch (err) {
      showAndroidLog(false, `请求失败: ${err.message}`, '');
      showToast(`切换 Android 代理失败: ${err.message}`, 3500);
    } finally {
      renderAndroidPanel();
    }
  }

  async function installAndroidCert(mode) {
    const dev = selectedAndroidDevice();
    if (!dev) return;
    els.btnInstallAndroidUserCert.disabled = true;
    els.btnInstallAndroidSysCert.disabled = true;
    showAndroidLog(true, mode === 'system' ? '正在执行 adb root 并安装系统证书...' : '正在推送证书到手机并拉起安装引导...', '');
    try {
      const res = await fetch('/api/android/cert', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ serial: dev.serial, mode })
      });
      const data = await res.json();
      showAndroidLog(!!data.ok, data.message || '', data.details || '');
      showToast(data.message || (data.ok ? '安装完成' : '安装失败'), 4000);
      await refreshAndroidDevices(true);
    } catch (err) {
      showAndroidLog(false, `安装失败: ${err.message}`, '');
      showToast(`安装 Android 证书失败: ${err.message}`, 4000);
    } finally {
      renderAndroidPanel();
    }
  }

  // ---- Resizers ----
  function setupResizers() {
    // Vertical splitter (leftPane width)
    els.vResizer.addEventListener('mousedown', (e) => {
      e.preventDefault();
      els.vResizer.classList.add('dragging');
      const startX = e.clientX;
      const startW = els.leftPane.getBoundingClientRect().width;
      const onMove = (ev) => {
        const w = Math.max(260, Math.min(window.innerWidth - 340, startW + (ev.clientX - startX)));
        els.leftPane.style.width = `${w}px`;
      };
      const onUp = () => {
        els.vResizer.classList.remove('dragging');
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('mouseup', onUp);
      };
      window.addEventListener('mousemove', onMove);
      window.addEventListener('mouseup', onUp);
    });

    // Horizontal splitter (reqSection height)
    els.hResizer.addEventListener('mousedown', (e) => {
      e.preventDefault();
      els.hResizer.classList.add('dragging');
      const startY = e.clientY;
      const startH = els.reqSection.getBoundingClientRect().height;
      const parentH = els.reqSection.parentElement.getBoundingClientRect().height;
      const onMove = (ev) => {
        const h = Math.max(110, Math.min(parentH - 130, startH + (ev.clientY - startY)));
        els.reqSection.style.height = `${h}px`;
      };
      const onUp = () => {
        els.hResizer.classList.remove('dragging');
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('mouseup', onUp);
      };
      window.addEventListener('mousemove', onMove);
      window.addEventListener('mouseup', onUp);
    });
  }

  // ---- Event Bindings ----
  function bindEvents() {
    els.btnRecord.onclick = async () => {
      if (!state.app) return;
      const app = await api('/api/recording', {
        method: 'POST',
        body: JSON.stringify({ recording: !state.app.recording })
      });
      applyAppState(app);
      showToast(app.recording ? '已开始抓包' : '已暂停抓包');
    };

    els.btnClear.onclick = async () => {
      await api('/api/clear', { method: 'POST' });
      showToast('已清空抓包记录');
    };

    els.btnSysProxy.onclick = async () => {
      if (!state.app) return;
      const next = !state.app.systemProxyActive;
      try {
        const app = await api('/api/sysproxy', {
          method: 'POST',
          body: JSON.stringify({ enabled: next })
        });
        applyAppState(app);
        showToast(next ? '已开启 Windows 系统代理' : '已恢复原有 Windows 系统代理');
      } catch (err) {
        showToast(`系统代理切换失败: ${err.message}`, 4000);
      }
    };

    els.btnSSLModal.onclick = openSSLModal;
    els.btnAndroidModal.onclick = async () => {
      openModal('modalAndroid');
      await refreshAndroidDevices();
    };
    els.btnRefreshAndroid.onclick = () => refreshAndroidDevices();
    els.androidDeviceSelect.onchange = () => {
      state.android.selectedSerial = els.androidDeviceSelect.value;
      renderAndroidPanel();
    };
    els.androidProxyAddr.oninput = () => {
      const v = els.androidProxyAddr.value.trim();
      if (v.startsWith('127.0.0.1:') || v.startsWith('localhost:')) {
        els.chkAndroidUSBReverse.checked = true;
      }
      renderAndroidPanel();
    };
    els.btnFillLANProxy.onclick = () => {
      const port = state.app?.proxyPort || 8888;
      const ip = (state.app?.lanIPs && state.app.lanIPs.length) ? state.app.lanIPs[0] : '127.0.0.1';
      els.androidProxyAddr.value = `${ip}:${port}`;
      els.chkAndroidUSBReverse.checked = false;
      renderAndroidPanel();
    };
    els.btnFillUSBProxy.onclick = () => {
      const port = state.app?.proxyPort || 8888;
      els.androidProxyAddr.value = `127.0.0.1:${port}`;
      els.chkAndroidUSBReverse.checked = true;
      renderAndroidPanel();
    };
    els.btnFillEmuProxy.onclick = () => {
      const port = state.app?.proxyPort || 8888;
      els.androidProxyAddr.value = `10.0.2.2:${port}`;
      els.chkAndroidUSBReverse.checked = false;
      renderAndroidPanel();
    };
    els.btnToggleAndroidProxy.onclick = () => {
      const dev = selectedAndroidDevice();
      if (!dev) return;
      const targetAddr = els.androidProxyAddr.value.trim();
      if (dev.proxyEnabled && (!targetAddr || targetAddr === dev.currentProxy)) {
        setAndroidProxy(false);
      } else {
        setAndroidProxy(true);
      }
    };
    els.btnClearAndroidProxy.onclick = () => setAndroidProxy(false);
    els.btnInstallAndroidUserCert.onclick = () => installAndroidCert('user');
    els.btnInstallAndroidSysCert.onclick = () => installAndroidCert('system');
    els.btnCertModal.onclick = async () => {
      try {
        const app = await api('/api/state');
        applyAppState(app);
      } catch {}
      openModal('modalCert');
    };

    els.lanIPSelect.onchange = updateCertQR;

    els.btnInstallWinCA.onclick = async () => {
      els.btnInstallWinCA.disabled = true;
      els.btnInstallWinCA.textContent = '等待 Windows 确认...';
      try {
        const res = await api('/api/cert/install-windows', { method: 'POST' });
        const app = await api('/api/state');
        applyAppState(app);
        showToast(res.ok ? '根证书安装成功！建议重启浏览器生效' : (res.error || '安装失败'), 4000);
      } catch (err) {
        showToast(`证书安装未完成: ${err.message}`, 4000);
      } finally {
        els.btnInstallWinCA.disabled = false;
        els.btnInstallWinCA.textContent = '一键安装到 Windows 根证书';
      }
    };

    document.querySelectorAll('input[name="sslMode"]').forEach((r) => {
      r.onchange = updateSSLIncludeVisibility;
    });

    els.btnSaveSSL.onclick = async () => {
      const mode = document.querySelector('input[name="sslMode"]:checked')?.value || 'all';
      const splitLines = (v) => v.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      try {
        await api('/api/ssl', {
          method: 'POST',
          body: JSON.stringify({
            enabled: els.sslEnabled.checked,
            mode,
            includeHosts: splitLines(els.sslIncludeHosts.value),
            excludeHosts: splitLines(els.sslExcludeHosts.value)
          })
        });
        const app = await api('/api/upstream', {
          method: 'POST',
          body: JSON.stringify({ upstreamProxy: els.upstreamProxyInput.value.trim() })
        });
        applyAppState(app);
        closeModal('modalSSL');
        showToast('HTTPS 与上游代理设置已生效');
      } catch (err) {
        showToast(`保存失败: ${err.message}`, 4000);
      }
    };

    els.btnExportHAR.onclick = () => {
      const filtered = getFilteredFlows();
      if (!filtered.length) {
        showToast('当前没有可导出的请求');
        return;
      }
      const query = filtered.length === state.flows.length
        ? ''
        : `?ids=${filtered.map((f) => f.id).join(',')}`;
      window.location.href = `/api/export/har${query}`;
    };

    els.btnTheme.onclick = () => {
      const cur = document.documentElement.getAttribute('data-theme') || 'dark';
      const next = cur === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      localStorage.setItem('xmcharles_theme', next);
    };

    els.btnQuit.onclick = async () => {
      if (!confirm('确定要退出 XMCharles 吗？退出时会自动恢复 Windows 系统代理并移除 Android 设备代理。')) return;
      try {
        await api('/api/quit', { method: 'POST' });
        showToast('正在安全退出...');
        setTimeout(() => window.close(), 400);
      } catch {}
    };

    // Modals close buttons & backdrop click
    document.querySelectorAll('[data-close]').forEach((btn) => {
      btn.onclick = () => closeModal(btn.dataset.close);
    });
    document.querySelectorAll('.modal-backdrop').forEach((bg) => {
      bg.addEventListener('click', (e) => {
        if (e.target === bg) bg.classList.add('hidden');
      });
    });

    // Filters
    els.filterSearch.oninput = () => {
      state.filter.search = els.filterSearch.value.trim();
      els.btnClearSearch.classList.toggle('hidden', !state.filter.search);
      scheduleRender();
    };
    els.btnClearSearch.onclick = () => {
      els.filterSearch.value = '';
      state.filter.search = '';
      els.btnClearSearch.classList.add('hidden');
      scheduleRender();
    };
    els.btnRegex.onclick = () => {
      state.filter.regex = !state.filter.regex;
      els.btnRegex.classList.toggle('active', state.filter.regex);
      scheduleRender();
    };
    els.filterMethod.onchange = () => {
      state.filter.method = els.filterMethod.value;
      scheduleRender();
    };
    els.filterStatus.onchange = () => {
      state.filter.status = els.filterStatus.value;
      scheduleRender();
    };
    els.typeChips.onclick = (e) => {
      const btn = e.target.closest('.chip');
      if (!btn) return;
      els.typeChips.querySelectorAll('.chip').forEach((c) => c.classList.remove('active'));
      btn.classList.add('active');
      state.filter.type = btn.dataset.type;
      scheduleRender();
    };
    els.chkAutoScroll.onchange = () => {
      state.autoScroll = els.chkAutoScroll.checked;
    };
    els.btnClearHostFilter.onclick = () => setHostFilter('');

    // Left pane view tabs
    document.querySelectorAll('.pane-tab').forEach((tab) => {
      tab.onclick = () => {
        document.querySelectorAll('.pane-tab').forEach((t) => t.classList.remove('active'));
        tab.classList.add('active');
        state.view = tab.dataset.view;
        els.sequenceView.classList.toggle('hidden', state.view !== 'sequence');
        els.structureView.classList.toggle('hidden', state.view !== 'structure');
        scheduleRender();
      };
    });

    // Sequence row click & right-click
    els.flowTableBody.onclick = (e) => {
      const tr = e.target.closest('tr[data-id]');
      if (!tr) return;
      selectFlow(Number(tr.dataset.id));
    };
    els.flowTableBody.oncontextmenu = (e) => {
      const tr = e.target.closest('tr[data-id]');
      if (!tr) return;
      e.preventDefault();
      openContextMenu(e.clientX, e.clientY, Number(tr.dataset.id));
    };

    // Structure tree click & right-click
    els.structureTree.onclick = (e) => {
      const hostRow = e.target.closest('.tree-host-row');
      if (hostRow) {
        const key = hostRow.dataset.hostKey;
        if (state.expandedHosts.has(key)) state.expandedHosts.delete(key);
        else state.expandedHosts.add(key);
        scheduleRender();
        return;
      }
      const itemRow = e.target.closest('.tree-row[data-id]');
      if (itemRow) {
        selectFlow(Number(itemRow.dataset.id));
      }
    };
    els.structureTree.oncontextmenu = (e) => {
      const itemRow = e.target.closest('.tree-row[data-id]');
      if (itemRow) {
        e.preventDefault();
        openContextMenu(e.clientX, e.clientY, Number(itemRow.dataset.id));
      }
    };

    // Context menu actions
    els.contextMenu.onclick = async (e) => {
      const btn = e.target.closest('button[data-action]');
      if (!btn || !state.ctxFlowId) return;
      const f = state.flowMap.get(state.ctxFlowId);
      els.contextMenu.classList.add('hidden');
      if (!f) return;

      switch (btn.dataset.action) {
        case 'copy-url':
          copyText(f.url, 'URL 已复制');
          break;
        case 'copy-curl':
          await copyFlowCurl(f.id);
          break;
        case 'export-har':
          window.location.href = `/api/export/har?ids=${f.id}`;
          break;
        case 'filter-host':
          setHostFilter(f.host);
          break;
        case 'bypass-ssl':
          await bypassSSLForHost(f.host);
          break;
        case 'clear-host':
          await api(`/api/clear?host=${encodeURIComponent(f.host)}`, { method: 'POST' });
          showToast(`已清空 ${f.host} 的记录`);
          break;
      }
    };

    document.addEventListener('click', (e) => {
      if (!els.contextMenu.contains(e.target)) {
        els.contextMenu.classList.add('hidden');
      }
    });

    // Inspector header actions
    els.detURL.onclick = () => state.selectedFlow && copyText(state.selectedFlow.url, 'URL 已复制');
    els.btnCopyURL.onclick = () => state.selectedFlow && copyText(state.selectedFlow.url, 'URL 已复制');
    els.btnCopyCurl.onclick = () => state.selectedFlow && copyFlowCurl(state.selectedFlow.id);
    els.btnExportOneHAR.onclick = () => {
      if (state.selectedFlow) window.location.href = `/api/export/har?ids=${state.selectedFlow.id}`;
    };
    els.btnBypassHost.onclick = () => state.selectedFlow && bypassSSLForHost(state.selectedFlow.host);

    // Inspector sub-tabs
    els.reqTabs.onclick = (e) => {
      const btn = e.target.closest('.sub-tab');
      if (!btn || !state.selectedFlow) return;
      state.reqTab = btn.dataset.tab;
      syncSubTabActive(els.reqTabs, state.reqTab);
      renderRequestPane(state.selectedFlow);
    };
    els.resTabs.onclick = (e) => {
      const btn = e.target.closest('.sub-tab');
      if (!btn || !state.selectedFlow) return;
      state.resTab = btn.dataset.tab;
      syncSubTabActive(els.resTabs, state.resTab);
      renderResponsePane(state.selectedFlow);
    };

    // Keyboard shortcuts
    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        els.btnClear.click();
      } else if (e.key === 'Escape') {
        els.contextMenu.classList.add('hidden');
        closeModal('modalCert');
        closeModal('modalSSL');
        closeModal('modalAndroid');
      }
    });
  }

  function openContextMenu(x, y, flowId) {
    state.ctxFlowId = flowId;
    const menu = els.contextMenu;
    menu.classList.remove('hidden');
    const rect = menu.getBoundingClientRect();
    const left = Math.min(x, window.innerWidth - rect.width - 8);
    const top = Math.min(y, window.innerHeight - rect.height - 8);
    menu.style.left = `${Math.max(4, left)}px`;
    menu.style.top = `${Math.max(4, top)}px`;
  }

  // ---- Init ----
  async function init() {
    const savedTheme = localStorage.getItem('xmcharles_theme');
    if (savedTheme === 'light' || savedTheme === 'dark') {
      document.documentElement.setAttribute('data-theme', savedTheme);
    }

    setupResizers();
    bindEvents();

    try {
      const [app, listData] = await Promise.all([
        api('/api/state'),
        api('/api/flows')
      ]);
      applyAppState(app);
      state.flows = listData.flows || [];
      state.flowMap = new Map(state.flows.map((f) => [f.id, f]));
      renderFlowList();
    } catch (err) {
      showToast(`初始化连接失败: ${err.message}`, 4000);
    }

    connectSSE();
    refreshAndroidDevices(true);
  }

  init();
})();
