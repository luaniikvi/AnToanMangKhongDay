import {detectorForm} from './detectors.js';
import {put} from '../api.js';
import {el, pageHeader, button, panel, field, select, notice, detail, bytes, number, showError, toast} from '../ui.js';

export function mount(app, root, ctx) {
  const content = el('div'); let dirty = false; let initialized = false; let saved;
  root.append(pageHeader('Cài đặt', 'Cấu hình inference và tùy chọn cho không gian làm việc.', [button('Tải lại cài đặt', 'refresh', () => { dirty = false; initialized = false; app.refresh(); })]), content);
  return async () => {
    if (dirty || initialized) return;
    const [value, health] = await Promise.all([ctx.get('/api/settings'), ctx.get('/api/health')]);
    saved = value.settings; app.setSettings(saved); app.setHealth(health);
    const form = el('form', {id: 'settings-form', class: 'form-stack'});
    const threshold = el('input', {type: 'number', min: 0, max: 1, step: .01, required: true, value: saved.confidence_threshold});
    const batchOptions = [...new Set([32, 64, 128, 256, 512, saved.batch_size])].sort((a, b) => a - b).map(n => [String(n), String(n) + ' mẫu']);
    const batch = select(batchOptions, saved.batch_size);
    const theme = select([['dark', 'Dark Mode'], ['light', 'Light Mode']], document.documentElement.dataset.theme);
    const size = el('input', {type: 'number', min: 1, max: 200, step: 1, required: true, value: saved.page_size});
    const errors = el('div'); const submit = el('button', {type: 'submit', class: 'button primary'}, 'Lưu cài đặt');
    form.append(el('div', {class: 'form-grid'}, field('threshold', 'Ngưỡng đánh dấu low confidence', threshold, 'Giá trị 0–1. Không phải xác suất mạng bị xâm nhập.'),
      field('batch-size', 'Kích thước batch dự đoán', batch, 'Batch lớn hơn có thể dùng thêm RAM.'), field('theme', 'Giao diện', theme), field('page-size', 'Số dòng mặc định mỗi trang', size, 'Từ 1 đến 200 dòng.')),
      notice('Đổi ngưỡng ảnh hưởng trạng thái low confidence và điều kiện lập review alert. Các thiết lập này không train lại hoặc ghi đè model.'), errors,
      el('div', {class: 'form-actions'}, submit, button('Bỏ thay đổi', null, () => { dirty = false; initialized = false; app.refresh(); }, 'ghost')));
    form.addEventListener('input', () => { dirty = true; }); form.addEventListener('change', () => { dirty = true; });
    form.addEventListener('submit', async event => {
      event.preventDefault(); errors.replaceChildren(); submit.disabled = true;
      const body = {confidence_threshold: Number(threshold.value), batch_size: Number(batch.value), theme: theme.value, page_size: Number(size.value)};
      try { const result = await put('/api/settings', body); saved = result.settings; app.applyTheme(document.documentElement.dataset.theme); app.setSettings(saved); dirty = false; initialized = false; toast('Đã lưu cài đặt.'); app.refresh(); }
      catch (error) { showError(errors, error); } finally { submit.disabled = false; }
    });
    if (health.jobs.admitted_uploads_and_jobs || health.jobs.stream_active) { submit.disabled = true; errors.append(notice('Có upload, phân tích file hoặc Live/Replay đang hoạt động. Chờ tác vụ kết thúc rồi tải lại cài đặt để lưu thay đổi.', 'warn')); }
    const limits = value.read_only_limits;
    const resources = el('div', {class: 'panel-body resource-block'});
    for (const [title, used, cap, description] of [
      ['Database & lịch sử', health.database.bytes, limits.database_bytes_including_wal_shm, 'Bao gồm SQLite, WAL và SHM.'],
      ['Capture đang lưu', health.storage.capture_bytes, limits.capture_bytes, 'Tính cả file đang hoạt động.'],
      ['Kho báo cáo', health.storage.report_bytes, limits.report_bytes, 'Xóa báo cáo không cần thiết trong Reports.']]) {
      resources.append(el('div', {}, el('div', {class: 'resource-title'}, title), el('div', {class: 'resource-amount'}, el('span', {}, bytes(used)), el('span', {}, bytes(cap))),
        el('progress', {max: cap, value: used, 'aria-label': title}), el('p', {class: 'resource-description'}, description)));
    }
    resources.append(el('div', {class: 'settings-info'}, detail('CSV tối đa / file', bytes(limits.csv_upload_bytes)), detail('Capture tối đa / file', bytes(limits.capture_upload_bytes)),
      detail('Chi tiết giữ lại / phiên', number(limits.retained_detections_per_job)), detail('Số phiên tối đa', number(limits.history_jobs)), detail('Tuổi lưu mục tiêu', number(limits.history_days) + ' ngày'), detail('Worker / CPU inference', `${limits.analysis_workers} / ${limits.inference_cpu_threads}`)));
    content.replaceChildren(el('div', {class: 'grid-2'}, panel('Tùy chọn vận hành', 'Thiết lập có hiệu lực từ các phiên mới', el('div', {class: 'panel-body'}, form)), panel('Tài nguyên & giới hạn', 'Giới hạn backend · chỉ đọc', resources)));
    content.append(detectorForm(await ctx.get('/api/network/config'),ctx));
    initialized = true;
  };
}
