import {get, query, ApiError} from './api.js';
import {$, $$, el, loading, showError, toast, date, closeDialog} from './ui.js';

const ROUTES = {
  dashboard: ['Tổng quan', () => import('./views/dashboard.js')], live: ['Giám sát mạng', () => import('./views/live.js')],
  analysis: ['Phân tích file', () => import('./views/analysis.js')], alerts: ['Cảnh báo an ninh', () => import('./views/alerts.js')],
  network: ['Phân tích mạng', () => import('./views/network.js')],
  history: ['Lịch sử kết quả', () => import('./views/history.js')], model: ['Mô hình AI', () => import('./views/model.js')],
  reports: ['Báo cáo', () => import('./views/reports.js')], settings: ['Cài đặt', () => import('./views/settings.js')],
};
const mobileLayout = window.matchMedia('(max-width: 800px)');

class Workspace {
  constructor() {
    this.health = null; this.settings = null; this.model = null; this.current = null;
    this.socketState = 'connecting'; this.socket = null; this.backoff = 1000; this.reconnect = null;
    this.refreshTimer = null; this.pollTimer = null; this.lastHealthPoll = 0; this.upload = null; this.closed = false;
    this.previousHash = '#/dashboard';
  }
  setHealth(value) { this.lastHealthPoll = Date.now(); this.health = value; this.healthError = false; this.updateShell(); this.synced(); }
  setSettings(value) {
    this.settings = value;
    let theme = value.theme;
    try { const stored = localStorage.getItem('wifi-sentinel-theme'); if (stored === 'light' || stored === 'dark') theme = stored; } catch { /* optional */ }
    this.applyTheme(theme);
  }
  applyTheme(theme) {
    const changed = document.documentElement.dataset.theme !== theme;
    if (changed) document.documentElement.dataset.theme = theme;
    const toggle = $('#theme-toggle');
    toggle.setAttribute('aria-label', theme === 'dark' ? 'Chuyển giao diện sáng' : 'Chuyển giao diện tối');
    toggle.setAttribute('aria-pressed', String(theme === 'light'));
    if (changed) document.dispatchEvent(new Event('sentinel:theme'));
    try { localStorage.setItem('wifi-sentinel-theme', theme); } catch { /* optional browser preference */ }
  }
  synced() { $('#last-sync').textContent = 'Đồng bộ lúc ' + date(new Date().toISOString(), true); }
  updateShell() {
    const badge = $('#api-connection'); const text = badge.lastElementChild; const banner = $('#connection-banner');
    if (this.healthError) { badge.className = 'connection bad'; text.textContent = 'Backend mất kết nối'; banner.hidden = false; banner.textContent = 'Chưa kết nối được backend. Dữ liệu đã tải có thể đã cũ; giao diện không thay thế bằng số liệu mẫu.'; }
    else if (this.health) {
      const ok = this.health.status === 'ok'; badge.className = 'connection ' + (ok ? 'good' : 'warn');
      text.textContent = ok ? 'Backend sẵn sàng' : 'Backend cần kiểm tra';
      banner.hidden = ok; banner.textContent = 'Backend đang báo trạng thái suy giảm. Kiểm tra tác vụ và dung lượng trước khi phân tích tiếp.';
    }
    $('#socket-status').textContent = this.socketState === 'connected' ? 'Events: đã kết nối' : this.socketState === 'closed' ? 'Events: đã dừng' : 'Events: kết nối lại';
    if (this.model) {
      $('#model-mini-title').textContent = this.model.status === 'loaded' ? 'AI Wi-Fi sẵn sàng' : 'Model chưa sẵn sàng';
      $('#model-mini-detail').textContent = `${this.model.algorithm} · ${this.model.schema.count} đặc trưng`;
    }
  }
  async loadSystem() {
    const results = await Promise.allSettled([get('/api/health'), get('/api/settings'), get('/api/model/info')]);
    if (results[0].status === 'fulfilled') this.setHealth(results[0].value); else { this.healthError = true; this.updateShell(); }
    if (results[1].status === 'fulfilled') this.setSettings(results[1].value.settings);
    if (results[2].status === 'fulfilled') { this.model = results[2].value; this.updateShell(); }
  }
  menu(open) {
    const wasOpen = document.body.classList.contains('nav-open');
    document.body.classList.toggle('nav-open', open); $('#nav-backdrop').hidden = !open;
    $('#sidebar').inert = mobileLayout.matches && !open;
    $('#menu-toggle').setAttribute('aria-expanded', String(open));
    $('#menu-toggle').setAttribute('aria-label', open ? 'Đóng điều hướng' : 'Mở điều hướng');
    if (mobileLayout.matches && open) $('#sidebar a').focus();
    else if (mobileLayout.matches && wasOpen) $('#menu-toggle').focus();
  }
  cancelRefresh() {
    clearTimeout(this.refreshTimer);
    this.refreshTimer = null;
  }
  disposeView() {
    this.cancelRefresh();
    if (!this.current) return;
    this.current.controller.abort();
    for (const cleanup of this.current.cleanups) cleanup();
    this.current = null;
  }
  async route() {
    if (this.upload) { history.replaceState(null, '', this.previousHash); toast('Hoàn tất hoặc hủy tải file trước khi đổi màn hình.'); return; }
    const hash = location.hash || '#/dashboard';
    const [name, search = ''] = hash.replace(/^#\/?/, '').split('?');
    const route = ROUTES[name];
    document.body.dataset.route = name;
    if (!route) { history.replaceState(null, '', '#/dashboard'); return this.route(); }
    this.previousHash = hash; this.menu(false); closeDialog();
    const initialView = this.current === null;
    this.disposeView();
    const controller = new AbortController();
    const current = {name, controller, cleanups: [], busy: false, again: false, refresh: null}; this.current = current;
    const view = $('#view'); const errors = el('div', {class: 'page-notice', role: 'status', hidden: true}); const content = el('div');
    view.replaceChildren(errors, content); loading(content); current.errors = errors;
    $('#breadcrumb').textContent = route[0]; document.title = `${route[0]} · WiFi Sentinel AI`;
    for (const item of $$('[data-route]')) {
      if (item.dataset.route === name) item.setAttribute('aria-current', 'page'); else item.removeAttribute('aria-current');
    }
    const activeNav = $('#primary-nav [aria-current="page"]');
    if (activeNav) $('#primary-nav').style.setProperty('--active-y', `${activeNav.offsetTop}px`);
    try {
      const module = await route[1](); if (this.current !== current) return;
      content.replaceChildren();
      const ctx = {signal: controller.signal, params: new URLSearchParams(search),
        get: (path, params, timeout) => get(path, params, controller.signal, timeout), cleanup: fn => current.cleanups.push(fn)};
      current.refresh = module.mount(this, content, ctx);
      await this.refresh();
      if (this.current === current) {
        window.scrollTo({top: 0, behavior: 'auto'});
        if (!initialView) $('#main').focus({preventScroll: true});
      }
    } catch (error) { if (!controller.signal.aborted) { errors.hidden = false; showError(errors, error, () => this.route()); } }
  }
  async refresh() {
    const current = this.current;
    if (!current?.refresh || current.controller.signal.aborted || document.hidden) return;
    this.cancelRefresh();
    if (current.busy) { current.again = true; return; }
    current.busy = true;
    try {
      await current.refresh();
      if (this.current === current) { current.errors.hidden = true; current.errors.replaceChildren(); this.synced(); }
    } catch (error) {
      if (!current.controller.signal.aborted && this.current === current) { current.errors.hidden = false; showError(current.errors, error, () => this.refresh()); }
    } finally {
      current.busy = false;
      if (current.again && this.current === current) { current.again = false; this.scheduleRefresh(); }
    }
  }
  scheduleRefresh() {
    if (this.closed || document.hidden || this.refreshTimer !== null) return;
    this.refreshTimer = setTimeout(() => { this.refreshTimer = null; this.refresh(); }, 1000);
  }
  connectEvents() {
    if (this.closed || this.socket?.readyState === WebSocket.OPEN || this.socket?.readyState === WebSocket.CONNECTING) return;
    const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const socket = new WebSocket(`${protocol}//${location.host}/ws/events`); this.socket = socket;
    socket.addEventListener('open', () => { this.socketState = 'connected'; this.backoff = 1000; this.updateShell(); this.scheduleRefresh(); });
    socket.addEventListener('message', event => {
      if (typeof event.data !== 'string' || event.data.length > 32768) { socket.close(1009); return; }
      let message; try { message = JSON.parse(event.data); } catch { socket.close(1008); return; }
      if (message.type === 'heartbeat' || message.type === 'pong') return;
      if (message.type === 'settings.updated') this.loadSystem();
      if (message.type === 'server_stopping') socket.close(1000);
      // Events are bounded refresh hints, never a source of predicted rows/counters.
      this.scheduleRefresh();
    });
    socket.addEventListener('close', () => {
      if (this.socket !== socket) return;
      this.socket = null; this.socketState = this.closed ? 'closed' : 'reconnecting'; this.updateShell();
      if (!this.closed) {
        clearTimeout(this.reconnect);
        this.reconnect = setTimeout(() => this.connectEvents(), this.backoff);
        this.backoff = Math.min(30000, this.backoff * 2);
      }
    });
    socket.addEventListener('error', () => socket.close());
  }
  start() {
    this.closed = false; this.connectEvents(); clearInterval(this.pollTimer);
    this.pollTimer = setInterval(async () => {
      if (document.hidden) return;
      if (Date.now() - this.lastHealthPoll >= 15000) {
        this.lastHealthPoll = Date.now();
        try { this.setHealth(await get('/api/health')); } catch { this.healthError = true; this.updateShell(); }
      }
      if (this.socketState !== 'connected' || this.current?.name === 'analysis') this.scheduleRefresh();
    }, 5000);
  }
  stop() {
    this.closed = true; clearInterval(this.pollTimer); clearTimeout(this.reconnect);
    this.pollTimer = this.reconnect = null;
    this.socket?.close(1000); this.disposeView();
  }
  async uploadFile(file, onProgress, endpoint, analysisMode = null) {
    if (this.upload) throw new ApiError('Đang có một lượt tải file.', 'job_capacity');
    const xhr = new XMLHttpRequest(); this.upload = xhr;
    return new Promise((resolve, reject) => {
      const finish = () => { if (this.upload === xhr) this.upload = null; };
      xhr.open('POST', query(endpoint, {filename: file.name, analysis_mode: analysisMode}));
      xhr.setRequestHeader('Content-Type', 'application/octet-stream'); xhr.timeout = 150000;
      xhr.upload.addEventListener('progress', event => onProgress(event.lengthComputable ? event.loaded / event.total : null));
      xhr.addEventListener('load', () => {
        finish(); let value;
        try { value = JSON.parse(xhr.responseText); } catch { reject(new ApiError('Backend trả phản hồi không hợp lệ.', 'response_format', xhr.status)); return; }
        if (xhr.status === 200 || xhr.status === 201) resolve(value); else reject(new ApiError(value.error?.message || (typeof value.detail === 'string' && value.detail) || 'Không nhận được file.', value.error?.code || 'upload_failed', xhr.status));
      });
      xhr.addEventListener('error', () => { finish(); reject(new ApiError('Không thể tải file tới backend.', 'network_error')); });
      xhr.addEventListener('timeout', () => { finish(); reject(new ApiError('Tải file quá thời gian chờ. Hãy chọn lại file để thử lại.', 'upload_timeout')); });
      xhr.addEventListener('abort', () => { finish(); reject(new ApiError('Đã dừng tải trên trình duyệt. Nếu backend đã nhận xong, phiên vẫn có thể xuất hiện trong danh sách.', 'upload_cancelled')); });
      try { xhr.send(file); }
      catch { finish(); reject(new ApiError('Không thể đọc file đã chọn. Hãy chọn lại file.', 'file_read')); }
    });
  }
}

const app = new Workspace();
$('#theme-toggle').addEventListener('click', () => app.applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'));
$('#sidebar-collapse').addEventListener('click', () => {
  const compact = document.documentElement.classList.toggle('nav-compact');
  $('#sidebar-collapse').setAttribute('aria-expanded', String(!compact));
  $('#sidebar-collapse').setAttribute('aria-label', compact ? 'Mở rộng điều hướng' : 'Thu gọn điều hướng');
  try { localStorage.setItem('wifi-sentinel-nav', compact ? 'collapsed' : 'expanded'); } catch { /* optional */ }
});
$('#sidebar-collapse').setAttribute('aria-expanded', String(!document.documentElement.classList.contains('nav-compact')));
for (const a of $$('[data-route]')) { a.title = a.textContent.trim(); }

$('#menu-toggle').addEventListener('click', () => app.menu(!document.body.classList.contains('nav-open')));
$('#nav-backdrop').addEventListener('click', () => app.menu(false));
document.addEventListener('keydown', event => {
  if (event.key === 'Escape') app.menu(false);
  if (event.key === 'Tab' && mobileLayout.matches && document.body.classList.contains('nav-open')) {
    const items = [...$$('#sidebar a'), $('#menu-toggle')];
    const index = items.indexOf(document.activeElement);
    if (event.shiftKey && index <= 0) { event.preventDefault(); items.at(-1).focus(); }
    else if (!event.shiftKey && (index < 0 || index === items.length - 1)) { event.preventDefault(); items[0].focus(); }
  }
});
mobileLayout.addEventListener('change', () => app.menu(false));
$('.skip-link').addEventListener('click', event => { event.preventDefault(); $('#main').focus(); });
window.addEventListener('hashchange', () => app.route());
window.addEventListener('beforeunload', event => { if (app.upload) { event.preventDefault(); event.returnValue = ''; } });
window.addEventListener('pagehide', () => app.stop());
window.addEventListener('pageshow', event => { if (event.persisted) { app.start(); app.route(); } });
document.addEventListener('visibilitychange', () => {
  if (document.hidden) app.cancelRefresh();
  else { app.connectEvents(); app.scheduleRefresh(); }
});
document.addEventListener('click', event => {
  if (app.upload && event.target.closest('a[href^="#/"]')) { event.preventDefault(); toast('Hoàn tất hoặc hủy tải file trước khi đổi màn hình.'); }
});
for (const svg of $$('svg')) { svg.setAttribute('aria-hidden', 'true'); svg.setAttribute('focusable', 'false'); }
if (!location.hash) history.replaceState(null, '', '#/dashboard');
await app.loadSystem(); await app.route(); app.start();
