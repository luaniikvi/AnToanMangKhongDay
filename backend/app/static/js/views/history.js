import {el, pageHeader, button, link, panel, field, select, notice, number} from '../ui.js';
import {records} from '../records.js';

export function mount(app, root, ctx) {
  const initialJob = ctx.params.get('job') || ''; let params = {job_id: initialJob}; let offset = 0; let revision = 0; let loadedSessions = false;
  const session = select([['', 'Tất cả phiên']], initialJob);
  const category = select([['', 'Tất cả nhóm'], ['0', 'Normal'], ['1', 'Flooding'], ['2', 'Impersonation'], ['3', 'Injection']]);
  const quality = select([['', 'Tất cả trạng thái'], ['predicted', 'Đã phân loại'], ['low_confidence', 'Độ tin cậy thấp'], ['insufficient_data', 'Thiếu dữ liệu']]);
  const source = select([['', 'Tất cả nguồn'], ['offline', 'Offline'], ['replay', 'Replay'], ['live', 'Live']]);
  const severity = select([['', 'Mọi mức ưu tiên'], ['low', 'Thấp'], ['medium', 'Trung bình'], ['high', 'Cao']]);
  const search = el('input',{type:'search',maxLength:128,placeholder:'File, nhóm dự đoán, số frame hoặc ID phiên'});
  const from = el('input', {type: 'datetime-local'}), to = el('input', {type: 'datetime-local'});
  const filterErrors = el('div', {class: 'panel-body'}); const results = el('div');
  const form = el('form', {class: 'filters'}, field('history-query','Tìm kiếm',search), field('history-session', 'Phiên phân tích', session), field('history-class', 'Nhóm dự đoán', category),
    field('history-quality', 'Chất lượng', quality), field('history-mode', 'Nguồn', source), field('history-severity', 'Mức xem xét', severity),
    field('history-from', 'Từ thời gian xử lý', from), field('history-to', 'Đến thời gian xử lý', to), el('button', {class: 'button primary', type: 'submit'}, 'Áp dụng'),
    button('Đặt lại', null, () => { form.reset(); params = {}; offset = 0; revision++; filterErrors.replaceChildren(); app.refresh(); }, 'ghost'));
  form.addEventListener('submit', event => {
    event.preventDefault(); filterErrors.replaceChildren();
    if (from.value && to.value && new Date(from.value) > new Date(to.value)) { filterErrors.append(notice('Thời gian bắt đầu phải trước thời gian kết thúc.', 'error')); return; }
    params = {job_id: session.value, class_id: category.value, status: quality.value, mode: source.value, severity: severity.value, q:search.value,
      from_time: from.value ? new Date(from.value).toISOString() : '', to_time: to.value ? new Date(to.value).toISOString() : ''};
    offset = 0; revision++; app.refresh();
  });
  root.append(pageHeader('Lịch sử phân loại', 'Tra cứu các chi tiết dự đoán còn được lưu trong lịch sử.', [link('Phân tích file', 'analysis', 'scan', 'primary')]),
    el('div', {class: 'page-notice'}, notice('Lịch sử mặc định chỉ gồm phiên hoàn tất. Score chưa hiệu chỉnh; ưu tiên đến từ sự kiện được policy tổng hợp hoặc review thủ công, không xác nhận tấn công.')),
    panel('Lịch sử phân loại', 'Thời gian lọc theo múi giờ của trình duyệt · Có phân trang', el('div', {}, form, filterErrors, results)));
  return async () => {
    const version = revision;
    if (!loadedSessions) {
      const jobs = await ctx.get('/api/analysis/jobs', {limit: 200});
      session.replaceChildren(el('option', {value: ''}, 'Tất cả phiên'), ...jobs.items.map(job => el('option', {value: job.id}, job.filename + ' · ' + job.id.slice(0, 8))));
      if (initialJob && !jobs.items.some(job => job.id === initialJob)) {
        const job = await ctx.get('/api/analysis/jobs/' + encodeURIComponent(initialJob)); session.append(el('option', {value: job.id}, job.filename));
      }
      session.value = initialJob; loadedSessions = true;
    }
    const data = await ctx.get('/api/history', {...params, limit: app.settings?.page_size || 25, offset});
    if (version !== revision) return;
    results.replaceChildren(records(data, next => { offset = next; revision++; app.refresh(); }, () => app.refresh()));
    if (params.mode === 'live' || params.mode === 'replay') results.prepend(notice('Đang lọc riêng nguồn '+params.mode.toUpperCase()+'. Lịch sử chỉ gồm phiên hoàn tất còn được giữ; dự đoán không tự xác nhận là tấn công thực tế.'));
  };
}
