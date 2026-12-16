import {pipeline} from '../pipeline.js';
import {post} from '../api.js';
import {batchUpload, rename} from './upload.js';
import {networkSummary, alertSummary} from './network.js';
import {el, icon, pageHeader, button, link, panel, notice, CLASS_NAMES, COLORS, badge, mode, status, table, number, bytes, date, detail, percent, toast, showError, tableEditor, shortId, sourceTime} from '../ui.js';
import {records} from '../records.js';
import {contributionChart} from '../charts.js';

function explanationPanel(items, meta, renderChart, source) {
  const body = el('div', {class: 'panel-body'});
  if (!items.length) {
    body.append(notice(meta?.explanation_status?.status === 'unavailable'
      ? 'Không thể tính TreeSHAP trong phiên này. Xem lại khả năng hỗ trợ của mô hình.'
      : 'Chưa có giải thích cho phiên này. TreeSHAP chỉ xét mẫu bất thường có điểm mô hình từ 80%.',
      'warn', 'Chưa có giải thích'));
    return panel('Vì sao AI kết luận như vậy?', 'Đóng góp của đặc trưng theo TreeSHAP, đơn vị log-odds', body);
  }
  const preview = el('div');
  const chart = el('div', {class: 'chart-wrap shap-chart'});
  const canvas = el('canvas', {role: 'img', 'aria-label': 'Đóng góp đặc trưng TreeSHAP'});
  chart.append(canvas);
  const show = row => {
    preview.replaceChildren(
      el('div', {class: 'shap-head'},
        badge(`${source} #${number(row.source_row)}`, 'info'),
        badge(row.predicted_label, 'warn'),
        el('span', {class: 'subtext'}, `score ${percent(row.prediction_score)}`),
        el('span', {class: 'subtext'}, `${number(row.available_features)}/75 đặc trưng`),
        row.source_timestamp ? el('span', {class: 'subtext'}, sourceTime(row.source_timestamp)) : null),
      chart,
      el('div', {class: 'shap-legend'},
        el('span', {}, el('i', {style: 'background:var(--red)'}), 'Đẩy về phía lớp dự đoán (+)'),
        el('span', {}, el('i', {style: 'background:var(--cyan)'}), 'Kéo về phía lớp khác (−)')),
      el('p', {class: 'shap-equation'}, `margin = giá trị nền ${row.base_value.toFixed(2)} + Σ đóng góp ${(row.raw_margin - row.base_value).toFixed(2)} = ${row.raw_margin.toFixed(2)}`),
      el('p', {class: 'subtext'}, 'Bảng đặc trưng chỉ hiển thị các đóng góp lớn nhất. Bảng theo nhóm tổng hợp cả 75 đặc trưng.'),
      el('div', {class: 'grid-even section-gap'},
        panel('Đặc trưng đóng góp mạnh nhất', 'Đẩy điểm lên (+) hoặc xuống (−)',
          table(['Đặc trưng', 'Trường AWID', 'Đóng góp'], row.features.map(feature => [
            el('span', {}, feature.label, el('div', {class: 'cell-secondary'}, feature.family_label)),
            el('span', {class: 'mono'}, feature.awid_field || '—'),
            el('span', {class: feature.contribution > 0 ? 'shap-pos' : 'shap-neg'},
              (feature.contribution > 0 ? '+' : '') + feature.contribution.toFixed(3))]))),
        panel('Theo nhóm đặc trưng', 'Tổng hợp có dấu trong cùng đơn vị',
          table(['Nhóm', 'Tổng đóng góp'], row.families.map(family => [
            family.family_label,
            el('span', {class: family.contribution > 0 ? 'shap-pos' : 'shap-neg'},
              (family.contribution > 0 ? '+' : '') + family.contribution.toFixed(3))])))));
    renderChart(canvas, row.features);
  };
  const picker = el('div', {class: 'shap-picker'});
  const picked = new Set();
  for (const row of items) {
    if (picked.size >= 9 || picked.has(row.predicted_label)) continue;
    picked.add(row.predicted_label);
    const option = button(`#${number(row.source_row)} · ${row.predicted_label} · ${percent(row.prediction_score, 0)}`,
      null, () => show(row), 'small ghost');
    picker.append(option);
  }
  if (picker.children.length < items.length) {
    const all = el('details', {class: 'section-gap'},
      el('summary', {}, `Xem tất cả ${number(items.length)} mẫu đã giải thích`),
      el('div', {class: 'shap-picker'}, ...items.map(row =>
        button(`#${number(row.source_row)} · ${row.predicted_label}`, null, () => show(row), 'small ghost'))));
    picker.append(all);
  }
  body.append(
    notice(`Giải thích được tính bằng TreeSHAP chính xác cho ${number(items.length)} mẫu được dự đoán bất thường trong phiên này. Giá trị là log-odds margin, không phải xác suất và không chứng minh tấn công.`, '', 'Phương pháp'),
    picker, preview);
  show(items[0]);
  return panel('Vì sao AI kết luận như vậy?', 'Chọn một mẫu để xem đóng góp của từng đặc trưng', body);
}


function classSummary(summary) {
  const counts = summary.class_counts;
  const total = summary.predicted_samples;
  const anomalies = counts ? counts.flooding + counts.impersonation + counts.injection : null;
  const bars = el('figure',{class:'class-distribution','aria-label':'Phân bố dự đoán trên toàn phiên'});
  for (const [key,title] of Object.entries(CLASS_NAMES)) {
    const value = counts?.[key];
    const line = el('div',{},el('span',{},title),
      total > 0 && Number.isFinite(value)
        ? el('progress',{max:total,value,'aria-label':title}) : el('span'),
      el('strong',{},number(value)));
    line.style.setProperty('--class-color',COLORS[key]);
    bars.append(line);
  }
  const information = summary.input_information;
  const facts = el('div',{class:'detail-list'},
    detail('Mẫu dự đoán bất thường',number(anomalies)),
    detail('Cảnh báo Wi-Fi sau khi gom',number(summary.threat_policy?.events_created)),
    detail('Mẫu có điểm thấp',number(summary.low_confidence_samples)),
    detail('Mẫu thiếu dữ liệu',number(summary.insufficient_samples)));
  const body = el('div',{class:'panel-body'},el('div',{class:'analysis-columns'},bars,facts),
    el('p',{class:'subtext'},'Điểm mô hình chưa hiệu chỉnh. Độ phủ thấp làm giảm căn cứ đánh giá. Một dự đoán bất thường chưa xác nhận mạng bị tấn công.'));
  if (information?.single_value_samples) body.append(notice(
    number(information.single_value_samples)+' mẫu chỉ có 1/75 đặc trưng có giá trị. Cần đối chiếu thêm dữ liệu nguồn.','warn'));
  return panel('Phân loại Wi-Fi toàn phiên',number(total)+' mẫu được phân loại trên '+
    number(summary.wireless_samples ?? summary.samples)+' mẫu Wi-Fi đã đọc',body);
}

function evaluationPanel(metrics) {
  if (!metrics?.evaluated_rows) {
    return el('p',{class:'subtext evaluation-empty'},metrics
      ? 'Không thể tính độ chính xác. Cả '+number(metrics.labeled_rows)+' mẫu có nhãn đều thiếu dữ liệu để phân loại.'
      : 'Không có nhãn gốc để đối chiếu độ chính xác của dự đoán.');
  }
  const order = metrics.class_order.map(key=>CLASS_NAMES[key] || key);
  const matrix = metrics.confusion_matrix_true_rows_predicted_columns;
  const summary = el('div',{class:'mini-summary'},
    [['Accuracy',metrics.accuracy],['Macro F1',metrics.macro_f1],['Weighted F1',metrics.weighted_f1]]
      .map(([name,value])=>el('div',{},el('span',{},name),el('strong',{},percent(value,2)))));
  const rows = metrics.per_class.map((row,i)=>{
    const predicted = row.predicted ?? matrix.reduce((sum,values)=>sum+values[i],0);
    const tp = matrix[i][i];
    return [order[i],number(row.support),number(predicted),percent(predicted ? row.precision : null,2),
      percent(row.support ? row.recall : null,2),percent(row.support || predicted ? row.f1 : null,2),
      number(row.false_positive ?? predicted-tp),number(row.false_negative ?? row.support-tp)];
  });
  const body = el('div',{id:'file-evaluation',class:'panel-body'},
    el('p',{class:'subtext'},number(metrics.evaluated_rows)+' / '+number(metrics.labeled_rows)+
      ' mẫu có nhãn được đánh giá, gồm cả dự đoán có điểm thấp. Loại '+number(metrics.excluded_insufficient_rows)+
      ' mẫu thiếu dữ liệu. Dự đoán sai '+number(metrics.incorrect)+' mẫu.'),
    summary,
    el('h3',{},'Theo từng lớp'),
    table(['Lớp','Nhãn gốc','Dự đoán','Precision','Recall','F1-score','FP','FN'],rows),
    el('p',{class:'subtext'},'Dấu — chỉ tỷ lệ chưa xác định do mẫu số bằng 0. Khi tính trung bình, bộ đánh giá quy các chỉ số này về 0.'),
    el('h3',{},'Ma trận nhầm lẫn (Confusion Matrix)'),
    table(['Gốc ↓ / Dự đoán →',...order],matrix.map((values,i)=>[order[i],...values.map(number)])),
    el('p',{class:'subtext'},'Gộp ba lớp bất thường để đối chiếu với Normal. Dương tính giả (FP) '+
      number(metrics.false_positive)+'. Âm tính giả (FN) '+number(metrics.false_negative)+'.'));
  return panel('Đối chiếu với nhãn trong file','Chỉ áp dụng cho các mẫu đã phân loại trong file này. Chưa xác minh tính độc lập của dữ liệu.',body);
}

export function mount(app, root, ctx) {
  const flow = pipeline();
  const uploadBody = el('div', {class: 'panel-body'}); const jobArea = el('div'); const listArea = el('div'); const resultsArea = el('div',{class:'analysis-results'});
  let recordsPanel = null;
  let chart = null;
  let chartFeatures = null;
  function renderChart(canvas, features) {
    chart?.destroy();
    chartFeatures = features;
    chart = contributionChart(canvas, features);
  }
  document.addEventListener('sentinel:theme', () => {
    if (chart) renderChart(chart.canvas, chartFeatures);
  }, {signal: ctx.signal});
  function clearResults() {
    chart?.destroy();
    chart = chartFeatures = recordsPanel = null;
    resultsArea.replaceChildren();
  }
  ctx.cleanup(clearResults);
  const sessions = tableEditor(ctx, '/api/analysis/jobs', 'phiên', deleted => {
    listOffset = 0;
    revision++;
    if (deleted.has(selectedKey)) location.hash = '#/analysis';
    else app.refresh();
  });
  const selectedKey = ctx.params.get('job'); let listOffset = 0; let resultsOffset = 0; let revision = 0;
  const errors = el('div', {class: 'section-gap', role: 'status'});
  const reviewBody = el('div', {class:'panel-body'});
  const setLimits = selectedKey ? null : batchUpload(app,ctx,uploadBody,reviewBody,errors);
  const input = el('div',{class:'grid-even analysis-input-grid'},
    panel('Chọn file','Có thể chọn nhiều file cùng lúc. Mỗi file được phân tích trong một phiên riêng.', uploadBody),
    panel('Kiểm tra tương thích','Ứng dụng tự nhận diện cấu trúc và đối chiếu với dữ liệu đầu vào.',reviewBody));
  const session = selectedKey && panel('Thông tin phiên','',el('div',{},flow.node,el('div',{class:'panel-body section-gap'},jobArea,errors)));
  root.append(pageHeader('Phân tích file', 'Kiểm tra và phân tích dữ liệu có sẵn trên máy.',
    selectedKey ? [link('Phân tích file khác','analysis','upload','primary')] : []),
    selectedKey ? session : input, resultsArea,
    panel('Các phiên phân tích', 'Chọn một phiên để xem kết quả chi tiết', listArea));

  return async () => {
    const version = revision;
    const [settings, jobs, job] = await Promise.all([ctx.get('/api/settings'), ctx.get('/api/analysis/jobs', {session_list:true,limit: 10, offset: listOffset}), selectedKey ? ctx.get('/api/analysis/jobs/' + encodeURIComponent(selectedKey)) : Promise.resolve(null)]);
    if (version !== revision) return;
    setLimits?.(settings.read_only_limits);
    const listRows = jobs.items.map(value => [el('div', {class: 'table-title'}, icon('file'), el('div', {}, el('span', {class: 'filename', title: value.filename}, value.name || value.filename), el('div', {class: 'cell-secondary'}, (value.analysis_mode || value.kind || '—').toUpperCase() + ' · ' + value.mode.toUpperCase() + ' · ' + shortId(value.id)))),
      status(value.status), number(value.samples), number(value.network_packets), date(value.created_at, true), el('a', {class: 'text-button', href: '#/analysis?job=' + value.id}, 'Xem phiên'),button('Đổi tên',null,()=>rename(value,app,ctx),'small ghost')]);
    sessions(listArea, jobs, ['File nguồn', 'Trạng thái', 'Mẫu đã xử lý', 'Gói mạng', 'Thời gian tạo', '', ''], listRows,
      {title: 'Chưa có phiên phân tích', description: 'File được nhận thành công sẽ tạo một phiên trong danh sách này.'}, offset => { listOffset = offset; revision++; app.refresh(); });
    flow.update(job);
    if (!job) return;
    jobArea.replaceChildren(el('div', {class: 'job-heading'}, el('div', {}, el('strong', {class: 'filename',title:job.filename}, job.name || job.filename), el('div', {class: 'job-meta'}, status(job.status), mode(job.mode), badge(job.kind.toUpperCase())))));
    const p = job.progress; const running = ['queued', 'running'].includes(job.status);
    if (running) {
      const bar = el('progress', {max: 1, 'aria-label': 'Tiến độ xử lý phiên'}); if (typeof p.fraction === 'number') bar.value = p.fraction;
      jobArea.append(el('div', {class: 'progress-block'}, el('div', {class: 'progress-label'}, el('span', {}, job.status === 'queued' ? 'Đang chờ worker' : 'Đang phân tích'),
        el('span', {}, typeof p.fraction === 'number' ? percent(p.fraction, 0) + ' đã đọc' : 'Chưa có tỷ lệ')), bar));
    }
    jobArea.append(el('div', {class: 'mini-summary'}, el('div', {}, el('span', {}, 'MẪU ĐÃ XỬ LÝ'), el('strong', {}, number(job.summary.samples ?? p.processed_samples))),
      el('div', {}, el('span', {}, job.summary.analysis_mode==='network'?'LUỒNG':'ĐÃ PHÂN LOẠI WI-FI'), el('strong', {}, number(job.summary.analysis_mode==='network'?job.summary.network?.flows:job.summary.predicted_samples))), el('div', {}, el('span', {}, job.summary.analysis_mode==='network'?'GÓI GIỮ LẠI':'CHI TIẾT WI-FI GIỮ LẠI'), el('strong', {}, number(job.summary.analysis_mode==='network'?job.summary.network?.retained?.packets:job.retained_rows)))),
      el('div', {class: 'detail-list'}, detail('Kích thước nguồn', bytes(job.source_bytes)), detail('Tạo phiên', date(job.created_at, true)), detail('ID phiên', el('span', {class: 'mono'}, job.id))));
    const actions = el('div', {class: 'actions section-gap'});
    if (running) {
      const cancel = button(job.cancel_requested ? 'Đã yêu cầu hủy' : 'Yêu cầu hủy', 'stop', async () => {
        cancel.disabled = true; try { await post('/api/analysis/jobs/' + job.id + '/cancel'); toast('Đã gửi yêu cầu hủy. Chờ backend xác nhận trạng thái.'); app.refresh(); }
        catch (error) { showError(errors, error); cancel.disabled = false; }
      }, 'danger'); cancel.disabled = job.cancel_requested; actions.append(cancel);
    }
    if (job.status === 'complete' && job.summary.analysis_mode!=='network') actions.prepend(link('Xem lịch sử', 'history?job=' + job.id, 'history', 'small'));
    if (job.kind !== 'csv') actions.prepend(link('Phân tích mạng','network?job='+job.id,'activity','primary'));
    jobArea.append(actions);
    if (job.summary.network?.packets) jobArea.append(networkSummary(job.summary.network),
      el('p',{class:'subtext'},'Cảnh báo theo nhóm · '+alertSummary(job.summary.network)));
    if (job.error) jobArea.append(el('div', {class: 'section-gap'}, notice(job.error.message, 'error', `Phiên ${job.status === 'cancelled' ? 'đã hủy' : 'thất bại'} · ${job.error.code}`)));
    if (job.status !== 'complete') { clearResults(); return; }
    if (job.summary.analysis_mode === 'network') {
      clearResults();
      resultsArea.append(notice('Phiên TCP/IP được phân tích riêng. Mở Phân tích mạng để xem gói tin, luồng, DNS và cảnh báo.'));
      return;
    }
    const result = await ctx.get('/api/detections', {job_id: job.id, ascending:job.mode === 'offline', limit: app.settings?.page_size || 25, offset: resultsOffset});
    if (version !== revision) return;
    const results = records(result, offset => { resultsOffset = offset; revision++; app.refresh(); }, () => app.refresh(), true, true);
    results.append(el('div', {class: 'retention-note'}, `${number(job.retained_rows)} / ${number(job.summary.wireless_samples ?? job.summary.samples)} chi tiết Wi-Fi được giữ. ${number(job.retention.omitted_rows)} mẫu không lưu chi tiết. Số đặc trưng có giá trị tính riêng cho từng mẫu. CSV có thể thiếu thời gian nguồn.`));
    const nextPanel = panel('Kết quả phân tích', 'Chi tiết từ phiên hoàn tất · không bao gồm kết quả tạm', results);
    // A route owns one job. Its completed summary is immutable, while review links can change.
    if (recordsPanel) {
      recordsPanel.replaceWith(nextPanel);
      recordsPanel = nextPanel;
      return;
    }
    resultsArea.replaceChildren(classSummary(job.summary),evaluationPanel(job.summary.metrics),nextPanel);
    const explanations = await ctx.get('/api/analysis/jobs/' + job.id + '/explanations');
    if (version !== revision) return;
    resultsArea.append(explanationPanel(explanations.items || [], explanations, renderChart,job.kind === 'csv' ? 'Dòng' : 'Khung'));
    recordsPanel = nextPanel;
  };
}
