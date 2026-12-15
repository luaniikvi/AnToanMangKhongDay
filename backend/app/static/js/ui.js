import {errorTitle, post, remove, request} from './api.js';

export const $ = (selector, root = document) => root.querySelector(selector);
export const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
export function el(tag, attrs = {}, ...children) {
  const element = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === null || value === undefined || value === false) continue;
    if (key === 'class') element.className = value;
    else if (key === 'text') element.textContent = value;
    else if (key.startsWith('on') && typeof value === 'function') element.addEventListener(key.slice(2), value);
    else if (key in element && !key.startsWith('aria') && key !== 'form') element[key] = value;
    else element.setAttribute(key, value === true ? '' : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child !== null && child !== undefined && child !== false) element.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return element;
}
export function icon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('aria-hidden', 'true'); svg.setAttribute('focusable', 'false');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', '/static/icons.svg#' + name); svg.append(use); return svg;
}
// A results page may render hundreds of values in a single refresh.
const numberFormat = new Intl.NumberFormat('vi-VN');
const sizeFormat = new Intl.NumberFormat('vi-VN', {maximumFractionDigits: 1});
const percentFormats = new Map();
const shortDate = {hour: '2-digit', minute: '2-digit', day: '2-digit', month: '2-digit'};
const shortDateFormat = new Intl.DateTimeFormat('vi-VN', shortDate);
const dateFormat = new Intl.DateTimeFormat('vi-VN', {...shortDate, second: '2-digit', year: 'numeric'});

export const number = value => Number.isFinite(value) ? numberFormat.format(value) : '—';
export function percent(value, digits = 1) {
  if (!Number.isFinite(value)) return '—';
  if (!percentFormats.has(digits)) {
    percentFormats.set(digits, new Intl.NumberFormat('vi-VN', {style: 'percent', maximumFractionDigits: digits}));
  }
  return percentFormats.get(digits).format(value);
}
export function bytes(value) {
  if (!Number.isFinite(value)) return '—';
  if (value < 1024) return number(value) + ' B';
  const unit = value < 1024 ** 2 ? 'KiB' : value < 1024 ** 3 ? 'MiB' : 'GiB';
  const divisor = unit === 'KiB' ? 1024 : unit === 'MiB' ? 1024 ** 2 : 1024 ** 3;
  return sizeFormat.format(value / divisor) + ' ' + unit;
}
export function date(value, short = false) {
  if (value === null || value === undefined || value === '') return '—';
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime())) return '—';
  return (short ? shortDateFormat : dateFormat).format(parsed);
}
export function sourceTime(value) {
  if (value === null || value === undefined || value === '') return '—';
  const seconds = Number(value); return Number.isFinite(seconds) ? date(seconds * 1000) : '—';
}
export const shortId = value => value ? String(value).slice(0, 8) : '—';
export const CLASS_NAMES = {normal: 'Normal', flooding: 'Flooding', impersonation: 'Impersonation', injection: 'Injection'};
export const COLORS = {normal: 'var(--green)', flooding: 'var(--orange)', impersonation: 'var(--purple)', injection: 'var(--red)'};
export function badge(text, tone = '') { return el('span', {class: 'badge ' + tone}, text); }
const STATES = {queued: ['Đang chờ', ''], running: ['Đang phân tích', 'info'], complete: ['Hoàn tất', 'good'],
  failed: ['Thất bại', 'bad'], cancelled: ['Đã hủy', ''], predicted: ['Đã phân loại', ''],
  low_confidence: ['Độ tin cậy thấp', 'warn'], insufficient_data: ['Thiếu dữ liệu', 'warn'],
  open: ['Mở', 'bad'], investigating: ['Đang điều tra', 'warn'], resolved: ['Đã giải quyết', 'good'],
  building: ['Đang tạo', 'info'], ready: ['Sẵn sàng', 'good']};
export function status(value) { const state = STATES[value] || [value || 'Chưa có', '']; return badge(...state); }
const MODES = {offline: 'Offline', replay: 'Replay', live: 'Live'};
export const SEVERITIES = {low: 'Thấp', medium: 'Trung bình', high: 'Cao'};
export const EVIDENCE = {provisional: 'Bằng chứng tạm', valid: 'Phiên hoàn tất', invalidated: 'Mất hiệu lực'};
export function mode(value) { return badge(MODES[value] || 'Chưa xác định', value === 'offline' ? 'info' : ''); }
export function priority(value) { return badge(SEVERITIES[value] || value, value === 'high' ? 'bad' : value === 'medium' ? 'warn' : ''); }
export function validity(value) { return badge(EVIDENCE[value] || value, value === 'valid' ? 'good' : 'warn'); }
export function sourceFilter() { return select([['', 'Tất cả nguồn'], ...Object.entries(MODES)]); }
export function dateRange(from, to, errors) {
  errors.replaceChildren();
  const start = from.value ? new Date(from.value) : null;
  const end = to.value ? new Date(to.value) : null;
  if (start && end && start > end) {
    errors.append(notice('Thời gian bắt đầu phải trước thời gian kết thúc.', 'error'));
    return null;
  }
  return {from_time: start?.toISOString() ?? '', to_time: end?.toISOString() ?? ''};
}
export function category(row) {
  if (row.class_id === null || row.predicted_label == null) return el('span', {class: 'muted'}, 'Chưa đủ dữ liệu');
  const dot = el('span', {class: 'key-dot'}); dot.style.setProperty('--key-color', COLORS[row.predicted_label] || 'var(--muted)');
  return el('span', {class: 'prediction-label'}, dot, CLASS_NAMES[row.predicted_label] || row.predicted_label);
}
export function button(label, name, action, type = '') { return el('button', {type: 'button', class: 'button ' + type, onclick: action}, name ? icon(name) : null, label); }
export function iconButton(label, name, action) { return el('button', {type: 'button', class: 'icon-button', title: label, 'aria-label': label, onclick: action}, icon(name)); }
export function link(label, hash, name, type = '') { return el('a', {class: 'button ' + type, href: '#/' + hash}, name ? icon(name) : null, label); }
export function notice(text, tone = '', title = null) {
  return el('div', {class: 'notice ' + tone}, icon(tone === 'error' ? 'alert' : 'info'), el('div', {}, title ? el('strong', {}, title) : null, el('p', {}, text)));
}
export function empty(title, description, name = 'file', action = null) {
  return el('div', {class: 'empty-state'}, el('div', {class: 'empty-icon'}, icon(name)), el('h3', {}, title), el('p', {}, description), action);
}
export function pageHeader(title, description, actions = []) {
  return el('div', {class: 'page-header'}, el('div', {}, el('h1', {}, title), el('p', {}, description)), el('div', {class: 'header-actions'}, actions));
}
export function loading(target) { target.replaceChildren(el('div', {class: 'initial-state'}, el('span', {class: 'spinner', 'aria-hidden': 'true'}), el('p', {}, 'Đang tải dữ liệu…'))); }
export function panel(title, subtitle, body, action = null) {
  return el('section', {class: 'panel'}, el('div', {class: 'panel-head'}, el('div', {}, el('h2', {}, title), subtitle ? el('p', {}, subtitle) : null), action), body);
}
export function stat(label, value, note, name = 'activity', tone = '') {
  return el('article', {class: 'stat-card', 'data-tone': tone}, el('div', {class: 'stat-top'}, el('span', {}, label), el('span', {class: 'stat-icon'}, icon(name))), el('div', {class: 'stat-value'}, value), el('div', {class: 'stat-note'}, note));
}
export function detail(label, value) { return el('div', {class: 'detail-line'}, el('span', {}, label), el('span', {}, value ?? '—')); }
export function field(id, title, control, help) {
  control.id = id; return el('div', {class: 'field'}, el('label', {htmlFor: id}, title), control, help ? el('small', {}, help) : null);
}
export function select(options, value = '') { return el('select', {}, options.map(([key, title]) => el('option', {value: key, selected: String(key) === String(value)}, title))); }
export function table(headings, rows, {title = 'Chưa có dữ liệu', description = 'Dữ liệu sẽ xuất hiện khi có phiên phù hợp.'} = {}) {
  const body = el('tbody');
  if (!rows.length) body.append(el('tr', {class: 'table-empty'}, el('td', {colSpan: headings.length}, el('strong', {}, title), el('div', {class: 'subtext'}, description))));
  else for (const cells of rows) body.append(el('tr', {}, cells.map(cell => el('td', {}, cell))));
  return el('div', {class: 'table-scroll', tabIndex: 0, role: 'region', 'aria-label': 'Bảng dữ liệu có thể cuộn'}, el('table', {}, el('thead', {}, el('tr', {}, headings.map(heading => el('th', {scope: 'col'}, heading)))), body));
}
export function tableEditor(ctx, endpoint, noun, finished) {
  const checked = new Set();
  let editing = false, busy = false;
  return function render(container, data, columns, rows, empty, onPage) {
    const redraw = () => render(container, data, columns, rows, empty, onPage);
    const ids = data.items.map(item => item.id);
    const controls = el('div', {class:'actions'});
    const count = el('span', {role:'status'});
    const boxes = (editing ? ids : []).map((id, index) => el('input', {type:'checkbox', checked:checked.has(id),
      'aria-label':'Chọn hàng ' + (index+1), onchange:event => {
        if (event.target.checked) checked.add(id); else checked.delete(id);
        sync();
      }}));
    const master = el('input', {type:'checkbox', 'aria-label':'Chọn tất cả trên trang', disabled:!ids.length,
      onchange:() => {
        for (const id of ids) if (master.checked) checked.add(id); else checked.delete(id);
        sync();
      }});
    const selected = button('Xóa các mục đã chọn', 'trash', () => ask(false), 'small danger');
    function sync() {
      const n = ids.filter(id => checked.has(id)).length;
      master.checked = n > 0 && n === ids.length;
      master.indeterminate = n > 0 && n < ids.length;
      boxes.forEach((box, i) => { box.checked = checked.has(ids[i]); });
      selected.disabled = !checked.size;
      count.textContent = 'Đã chọn ' + checked.size;
    }
    async function ask(all) {
      if (busy) return;
      const targets = new Set(all ? [] : checked);
      if (all) {
        busy = true;
        try {
          let offset = 0;
          do {
            const page = await ctx.get(endpoint, {limit:200, offset, session_list: endpoint === '/api/analysis/jobs'});
            page.items.forEach(item => targets.add(item.id));
            offset += page.items.length;
            if (!page.items.length || offset >= page.total) break;
          } while (true);
        } catch (error) { toast(error.message, 'error'); return; }
        finally { busy = false; }
      }
      if (!targets.size || !editing || ctx.signal.aborted) return;
      const scope = all ? 'tất cả ' + targets.size + ' ' + noun + ' trên mọi trang, kể cả ngoài bộ lọc'
                        : targets.size + ' ' + noun + ' đã chọn';
      const sessions = endpoint === '/api/analysis/jobs';
      const warning = sessions ? 'Kết quả AI, lịch sử, cảnh báo, bằng chứng, báo cáo PDF/CSV/XLSX và bản capture LIVE/REPLAY nội bộ không còn dùng chung sẽ bị xóa vĩnh viễn. Giữ lại file gốc bên ngoài và phiên đang chạy.' : 'Thao tác này không thể hoàn tác.';
      confirmAction(all ? 'Xóa tất cả' : 'Xóa các mục đã chọn',
        'Xóa ' + scope + '? ' + warning, 'Xóa', async () => {
          if (busy || ctx.signal.aborted) return;
          busy = true;
          const deleted = new Set();
          try {
            if (sessions) {
              const result = await request(endpoint + '/delete', {method:'POST', body:{ids:[...targets]}, timeout:240000});
              result.deleted.forEach(id => deleted.add(id));
              if (result.cleanup_pending) toast('Một số file đang chờ dọn dẹp. Ứng dụng sẽ tự thử lại.', 'warn');
            } else for (const id of targets) {
              try { await remove(endpoint + '/' + id); deleted.add(id); }
              catch (error) {
                if (![404,409,429].includes(error.status)) { toast(error.message, 'error'); break; }
              }
            }
          } catch (error) {
            busy = false;
            throw error;
          }
          busy = editing = false;
          checked.clear();
          const skipped = targets.size - deleted.size;
          toast('Đã xóa ' + deleted.size + ' ' + noun + '.' + (skipped ? ' Bỏ qua ' + skipped + ' mục chưa thể xóa.' : ''));
          if (!ctx.signal.aborted) finished(deleted);
        });
    }
    if (editing) {
      controls.append(selected, button('Xóa tất cả', null, () => ask(true), 'small danger'),
        button('Hủy', null, () => { if (!busy) { checked.clear(); editing = false; redraw(); } }, 'small ghost'), count);
      sync();
    } else if (ids.length) controls.append(button('Sửa', null, () => { editing = true; redraw(); }, 'small ghost'));
    const grid = editing ? table([master, ...columns], rows.map((row, i) => [boxes[i], ...row]), empty)
                         : table(columns, rows, empty);
    const footer = el('div', {class:'pager'}, controls);
    if (onPage && data.total > data.limit) footer.append(pageButtons(data, onPage));
    container.replaceChildren(grid);
    if (editing || ids.length || data.offset) container.append(footer);
  };
}

function pageButtons(data, onPage) {
  const previous = button('Trước', null, () => onPage(Math.max(0, data.offset - data.limit)), 'small ghost');
  const next = button('Sau', null, () => onPage(data.offset + data.limit), 'small ghost');
  previous.disabled = data.offset === 0; next.disabled = data.offset + data.items.length >= data.total;
  return el('div', {class:'pager-actions'}, previous, next);
}
export function pager(data, onPage) {
  if (data.total <= data.limit && !data.offset) return document.createDocumentFragment();
  return el('div', {class:'pager'}, el('span'), pageButtons(data, onPage));
}
export function score(value) { return el('span', {class: 'nowrap'}, percent(value, 1)); }
export function toast(text, tone = '', action = null) {
  const target = $('#toasts'); while (target.children.length >= 3) target.firstElementChild.remove();
  const item = el('div', {class: 'toast ' + tone, role: tone === 'error' ? 'alert' : 'status'}, icon(tone === 'error' ? 'alert' : 'check-circle'), el('div', {}, text, action), iconButton('Đóng thông báo', 'close', () => item.remove()));
  target.append(item); setTimeout(() => item.remove(), 6500);
}
export function showError(target, error, retry = null) {
  if (error.name === 'AbortError') return;
  const box = notice(String(error.message), 'error', errorTitle(error));
  if (retry) box.append(button('Thử lại', 'refresh', retry, 'small ghost'));
  target.replaceChildren(box);
}

let dialogReturnFocus = null;
export function closeDialog() { if ($('#app-dialog').open) $('#app-dialog').close(); }
$('#app-dialog').addEventListener('close', () => { if (dialogReturnFocus?.isConnected) dialogReturnFocus.focus({preventScroll: true}); dialogReturnFocus = null; });
export function dialog(title, subtitle, body, actions = []) {
  const container = $('#app-dialog'); dialogReturnFocus = document.activeElement;
  $('#dialog-content').replaceChildren(el('div', {class: 'dialog-head'}, el('div', {}, el('h2', {id: 'dialog-title'}, title), subtitle ? el('p', {}, subtitle) : null), iconButton('Đóng cửa sổ', 'close', closeDialog)),
    el('div', {class: 'dialog-body'}, body), actions.length ? el('div', {class: 'dialog-footer'}, actions) : null);
  if (!container.open) container.showModal();
  return container;
}
export function confirmAction(title, description, label, action) {
  const errors = el('div'); const submit = button(label, 'trash', async () => {
    submit.disabled = true; errors.replaceChildren();
    try { await action(); closeDialog(); } catch (error) { showError(errors, error); submit.disabled = false; }
  }, 'danger');
  dialog(title, null, el('div', {}, el('p', {class: 'subtext'}, description), errors), [button('Hủy', null, closeDialog, 'ghost'), submit]);
}
export function reviewDialog(row, done) {
  const form = el('form', {class: 'form-stack'});
  const title = el('input', {required: true, maxLength: 160, value: `Xem xét ${CLASS_NAMES[row.predicted_label] || row.predicted_label} · dòng ${row.source_row}`});
  const severity = select(Object.entries(SEVERITIES), 'medium');
  const note = el('textarea', {required: true, maxLength: 1000, placeholder: 'Lý do cần xem xét và ngữ cảnh quan sát được…'});
  const errors = el('div');
  form.append(notice('Review alert do bạn chủ động lập từ một dự đoán. Đây chưa phải kết luận tấn công đã được xác minh.'),
    field('review-title', 'Tiêu đề', title), field('review-severity', 'Mức cần ưu tiên xem xét', severity), field('review-note', 'Ghi chú', note), errors);
  const submit = el('button', {type: 'submit', class: 'button primary', form: 'review-form'}, icon('alert'), 'Lập review alert'); form.id = 'review-form';
  form.addEventListener('submit', async event => {
    event.preventDefault(); submit.disabled = true; errors.replaceChildren();
    try { await post('/api/alerts', {detection_id: row.id, title: title.value, severity: severity.value, note: note.value}); closeDialog(); toast('Đã lập cảnh báo để xem xét.'); await done?.(); }
    catch (error) { showError(errors, error); submit.disabled = false; }
  });
  dialog('Lập cảnh báo xem xét', `Detection #${row.id} · ${String(row.mode).toUpperCase()}`, form, [button('Hủy', null, closeDialog, 'ghost'), submit]);
}
export function detectionDialog(row, done) {
  const body = el('div');
  body.append(el('div', {class: 'actions'}, category(row), status(row.status), mode(row.mode)));
  const grid = el('div', {class: 'detail-grid section-gap'});
  for (const [title, value] of [['Dòng / frame nguồn', number(row.source_row)], ['Score chưa hiệu chỉnh', percent(row.prediction_score)], ['Thời gian xử lý', date(row.timestamp)], ['Thời gian gốc trong capture', sourceTime(row.source_timestamp)], ['Đặc trưng quan sát', number(row.available_features)], ['Độ phủ đặc trưng', percent(row.feature_coverage)]])
    grid.append(el('div', {class: 'detail-item'}, el('span', {}, title), el('strong', {}, value)));
  body.append(grid, el('hr', {class: 'panel-divider'}));
  if (row.class_probabilities) {
    body.append(el('h3', {class: 'section-title'}, 'Score theo lớp'));
    for (const [name, value] of Object.entries(row.class_probabilities)) body.append(el('div', {class: 'probability-row'}, el('span', {}, CLASS_NAMES[name] || name), el('progress', {max: 1, value, 'aria-label': `Score ${name}`}), el('span', {}, percent(value))));
  }
  body.append(notice('Score là đầu ra classifier chưa hiệu chỉnh, không phải xác suất mạng bị xâm nhập. Chất lượng dự đoán còn phụ thuộc dữ liệu đầu vào.', '', null));
  if(row.alert_id)body.append(link('Mở sự kiện liên quan','alerts?alert='+row.alert_id,'alert','small ghost'));
  const eligible = row.class_id > 0 && row.status === 'predicted' && !row.results_provisional;
  const review = button('Lập review alert', 'alert', () => reviewDialog(row, done), 'primary'); review.disabled = !eligible || !!row.alert_id;
  if (!eligible) body.append(el('p', {class: 'subtext section-gap'}, 'Chỉ dự đoán bất thường đủ confidence trong phiên hoàn tất mới được dùng để lập review alert.'));
  dialog('Chi tiết dự đoán', `Detection #${row.id}`, body, [button('Đóng', null, closeDialog, 'ghost'), review]);
}
