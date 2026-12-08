import {pipeline} from '../pipeline.js';
import {post, remove, ApiError} from '../api.js';
import {$, el, icon, pageHeader, button, link, panel, notice, empty, field, select, badge, mode, status, table, pager, number, bytes, date, detail, score, percent, toast, showError, confirmAction, shortId} from '../ui.js';
import {records} from '../records.js';

export function mount(app, root, ctx) {
  const flow = pipeline();
  const uploadBody = el('div', {class: 'panel-body'}); const jobArea = el('div'); const listArea = el('div'); const resultsArea = el('div');
  const selectedKey = ctx.params.get('job'); let selectedFile = null; let limits = null; let listOffset = 0; let resultsOffset = 0; let revision = 0;
  const errors = el('div', {class: 'section-gap', role: 'status'});
  const input = el('input', {type: 'file', accept: '.csv,.pcap,.pcapng', hidden: true, id: 'analysis-file', 'aria-label': 'Chọn file CSV hoặc PCAP'});
  const chosen = el('div'); const submit = button('Phân tích file', 'scan', start, 'primary'); submit.disabled = true;
  const clear = button('Bỏ chọn', null, () => choose(null), 'small ghost');
  const layout = select([['awid', 'AWID 2 · 154/155 cột gốc'], ['features', '75 cột feat_N đã chuẩn bị']], 'awid');
  const layoutField = field('csv-layout', 'Schema CSV', layout, 'Dữ liệu phải tương thích với model AWID 2 hiện tại.');
  const progress = el('progress', {max: 1, 'aria-label': 'Tiến độ tải file'}); const progressText = el('span');
  const abort = button('Hủy tải', 'close', () => app.upload?.abort(), 'small ghost');
  const uploadProgress = el('div', {class: 'progress-block', hidden: true}, el('div', {class: 'progress-label'}, el('span', {}, 'Đang tải file'), progressText), progress, el('div', {class: 'actions section-gap'}, abort));
  const selectButton = button('Chọn file từ máy', 'upload', () => input.click());
  const dropzone = el('div', {class: 'dropzone', id: 'file-dropzone'}, el('div', {class: 'drop-icon'}, icon('upload')), el('h3', {}, 'Thả file để bắt đầu phân tích'),
    el('p', {}, 'CSV chuẩn AWID 2 hoặc capture Wi-Fi PCAP / PCAPNG'), selectButton, input);
  const limitText = el('p', {class: 'subtext'}, 'Đang đọc giới hạn upload từ backend…');
  function choose(file) {
    errors.replaceChildren();
    if (app.upload) return;
    if (file) {
      const suffix = file.name.split('.').pop().toLowerCase();
      if (!['csv', 'pcap', 'pcapng'].includes(suffix)) { choose(null); showError(errors, new ApiError('Chỉ nhận CSV, PCAP hoặc PCAPNG.', 'file_type')); return; }
      if (!limits) { choose(null); showError(errors, new ApiError('Chưa tải được giới hạn backend. Hãy thử làm mới.', 'network_error')); return; }
      const cap = suffix === 'csv' ? limits.csv_upload_bytes : limits.capture_upload_bytes;
      if (!file.size || file.size > cap) { choose(null); showError(errors, new ApiError(`File phải lớn hơn 0 byte và không vượt ${bytes(cap)}.`, 'upload_limit')); return; }
    }
    selectedFile = file; chosen.replaceChildren();
    if (file) chosen.append(el('div', {class: 'file-selected'}, icon('file'), el('div', {}, el('strong', {class: 'filename', title: file.name}, file.name), el('div', {class: 'cell-secondary'}, bytes(file.size))), clear));
    else input.value = '';
    layoutField.hidden = !!file && !file.name.toLowerCase().endsWith('.csv');
    submit.disabled = !file || !limits || app.health?.status === 'degraded';
  }
  input.addEventListener('change', () => choose(input.files[0] || null));
  for (const name of ['dragenter', 'dragover']) dropzone.addEventListener(name, event => { event.preventDefault(); dropzone.classList.add('drag-over'); });
  for (const name of ['dragleave', 'drop']) dropzone.addEventListener(name, () => dropzone.classList.remove('drag-over'));
  dropzone.addEventListener('drop', event => { event.preventDefault(); if (event.dataTransfer.files.length !== 1) { toast('Chọn một file mỗi lượt.'); return; } choose(event.dataTransfer.files[0]); });
  async function start() {
    if (!selectedFile || !limits) return;
    const file = selectedFile; submit.disabled = true; selectButton.disabled = true; clear.disabled = true; layout.disabled = true; errors.replaceChildren();
    uploadProgress.hidden = false; progress.value = 0; progressText.textContent = '0%';
    try {
      const result = await app.uploadFile(file, layout.value, fraction => {
        if (fraction === null) { progress.removeAttribute('value'); progressText.textContent = 'Đang truyền dữ liệu'; }
        else { progress.value = fraction; progressText.textContent = fraction === 1 ? 'Đang chờ xác nhận' : percent(fraction, 0); }
      });
      selectedFile = null; input.value = ''; toast('Backend đã nhận file. Đang theo dõi phiên phân tích.'); location.hash = '#/analysis?job=' + result.id;
    } catch (error) { showError(errors, error); }
    finally { uploadProgress.hidden = true; selectButton.disabled = false; clear.disabled = false; layout.disabled = false; submit.disabled = !selectedFile; }
  }
  uploadBody.append(dropzone, chosen, el('div', {class: 'upload-options'}, layoutField),
    el('div', {class: 'upload-actions'}, el('div', {class: 'file-types'}, ['CSV', 'PCAP', 'PCAPNG'].map(type => el('span', {}, type))), submit),
    el('div', {class: 'section-gap'}, limitText), uploadProgress, errors);
  root.append(pageHeader('Phân tích & phát hiện AI', 'Phân tích file với model hiện tại. Dữ liệu được xử lý trên máy của bạn.', [badge('UPLOAD OFFLINE', 'info')]),
    el('div', {class: 'grid-2'}, panel('Phân tích file mới', 'Không train lại model · Không upload lên cloud', uploadBody), panel('Phiên đang xem', 'Theo dõi trạng thái và kết quả từ backend', el('div', {}, flow.node, el('div', {class: 'panel-body section-gap'}, jobArea)))),
    resultsArea, panel('Các phiên phân tích', 'Chọn một phiên để xem kết quả chi tiết', listArea));
  jobArea.append(empty('Chưa chọn phiên', 'Tải một file mới hoặc mở phiên trong danh sách bên dưới.', 'scan'));

  return async () => {
    const version = revision;
    const [settings, jobs, job] = await Promise.all([ctx.get('/api/settings'), ctx.get('/api/analysis/jobs', {limit: 10, offset: listOffset}), selectedKey ? ctx.get('/api/analysis/jobs/' + encodeURIComponent(selectedKey)) : Promise.resolve(null)]);
    if (version !== revision) return;
    limits = settings.read_only_limits;
    limitText.textContent = `CSV tối đa ${bytes(limits.csv_upload_bytes)} · Capture tối đa ${bytes(limits.capture_upload_bytes)} / file.`;
    if (!app.upload) submit.disabled = !selectedFile || app.health?.status === 'degraded';
    const listRows = jobs.items.map(value => [el('div', {class: 'table-title'}, icon('file'), el('div', {}, el('span', {class: 'filename', title: value.filename}, value.filename), el('div', {class: 'cell-secondary'}, value.kind.toUpperCase() + ' · ' + value.mode.toUpperCase() + ' · ' + shortId(value.id)))),
      status(value.status), number(value.summary?.samples), number(value.retained_rows), date(value.created_at, true), el('a', {class: 'text-button', href: '#/analysis?job=' + value.id}, 'Xem phiên')]);
    listArea.replaceChildren(table(['File nguồn', 'Trạng thái', 'Mẫu đã xử lý', 'Chi tiết giữ lại', 'Thời gian tạo', ''], listRows,
      {title: 'Chưa có phiên phân tích', description: 'File được nhận thành công sẽ tạo một phiên trong danh sách này.'}), pager(jobs, offset => { listOffset = offset; revision++; app.refresh(); }));
    flow.update(job);
    if (!job) return;
    jobArea.replaceChildren(el('div', {class: 'job-heading'}, el('div', {}, el('strong', {class: 'filename'}, job.filename), el('div', {class: 'job-meta'}, status(job.status), mode(job.mode), badge(job.kind.toUpperCase())))));
    const p = job.progress; const running = ['queued', 'running'].includes(job.status);
    if (running) {
      const bar = el('progress', {max: 1, 'aria-label': 'Tiến độ xử lý phiên'}); if (typeof p.fraction === 'number') bar.value = p.fraction;
      jobArea.append(el('div', {class: 'progress-block'}, el('div', {class: 'progress-label'}, el('span', {}, job.status === 'queued' ? 'Đang chờ worker' : 'Đang phân tích'),
        el('span', {}, typeof p.fraction === 'number' ? percent(p.fraction, 0) + ' đã đọc' : 'Chưa có tỷ lệ')), bar));
    }
    jobArea.append(el('div', {class: 'mini-summary'}, el('div', {}, el('span', {}, 'MẪU ĐÃ XỬ LÝ'), el('strong', {}, number(job.summary.samples ?? p.processed_samples))),
      el('div', {}, el('span', {}, 'ĐÃ PHÂN LOẠI'), el('strong', {}, number(job.summary.predicted_samples))), el('div', {}, el('span', {}, 'CHI TIẾT GIỮ LẠI'), el('strong', {}, number(job.retained_rows)))),
      el('div', {class: 'detail-list'}, detail('Kích thước nguồn', bytes(job.source_bytes)), detail('Tạo phiên', date(job.created_at, true)), detail('ID phiên', el('span', {class: 'mono'}, job.id))));
    const actions = el('div', {class: 'actions section-gap'});
    if (running) {
      const cancel = button(job.cancel_requested ? 'Đã yêu cầu hủy' : 'Yêu cầu hủy', 'stop', async () => {
        cancel.disabled = true; try { await post('/api/analysis/jobs/' + job.id + '/cancel'); toast('Đã gửi yêu cầu hủy. Chờ backend xác nhận trạng thái.'); app.refresh(); }
        catch (error) { showError(errors, error); cancel.disabled = false; }
      }, 'danger'); cancel.disabled = job.cancel_requested; actions.append(cancel);
    } else actions.append(button('Xóa phiên', 'trash', () => confirmAction('Xóa phiên phân tích?', `Xóa ${job.filename} và chi tiết được lưu. Report và alert chưa giải quyết vẫn được bảo vệ.`, 'Xóa phiên', async () => {
      await remove('/api/analysis/jobs/' + job.id); toast('Đã xóa phiên.'); location.hash = '#/analysis';
    }), 'small ghost'));
    if (job.status === 'complete') actions.prepend(link('Xem lịch sử', 'history?job=' + job.id, 'history', 'small'));
    jobArea.append(actions);
    if (job.error) jobArea.append(el('div', {class: 'section-gap'}, notice(job.error.message, 'error', `Phiên ${job.status === 'cancelled' ? 'đã hủy' : 'thất bại'} · ${job.error.code}`)));
    if (job.status !== 'complete') { resultsArea.replaceChildren(); return; }
    const result = await ctx.get('/api/detections', {job_id: job.id, limit: app.settings?.page_size || 25, offset: resultsOffset});
    if (version !== revision) return;
    const results = records(result, offset => { resultsOffset = offset; revision++; app.refresh(); }, () => app.refresh(), true);
    results.append(el('div', {class: 'retention-note'}, `${number(job.retained_rows)} / ${number(job.summary.samples)} chi tiết được giữ. ${number(job.retention.omitted_rows)} mẫu không lưu chi tiết. Score chưa hiệu chỉnh; thời gian nguồn có thể không có trong CSV.`));
    resultsArea.replaceChildren(panel('Kết quả phân tích', 'Chi tiết từ phiên hoàn tất · không bao gồm kết quả tạm', results));
    if (job.summary.metrics) {
      const metrics = job.summary.metrics;
      resultsArea.append(panel('Đối chiếu nhãn trong file', 'Chưa xác minh tính độc lập của dữ liệu', el('div', {class: 'panel-body'},
        el('div', {class: 'mini-summary'}, el('div', {}, el('span', {}, 'ACCURACY TRÊN INPUT'), el('strong', {}, percent(metrics.accuracy))), el('div', {}, el('span', {}, 'MACRO F1 TRÊN INPUT'), el('strong', {}, percent(metrics.macro_f1))), el('div', {}, el('span', {}, 'HÀNG ĐƯỢC CHẤM'), el('strong', {}, number(metrics.evaluated_rows)))),
        notice(`Có ${number(metrics.excluded_insufficient_rows)} hàng thiếu dữ liệu bị loại khỏi phép chấm. Các chỉ số này chỉ đối chiếu nhãn do file cung cấp, không chứng minh hiệu quả trên traffic độc lập.`))));
    }
  };
}
