import {el, icon, pageHeader, button, panel, stat, badge, notice, table, number, percent, detail} from '../ui.js';

export function mount(app, root, ctx) {
  const network = el('div'), saved = el('div');
  const content = el('div'); let loaded = false; let loadedSettings = '';
  const settingKey = value => JSON.stringify([value?.batch_size, value?.confidence_threshold]);
  const reload = button('Tải lại số liệu', 'refresh', () => { loaded = false; app.refresh(); });
  root.append(pageHeader('Mô hình AI', 'Nguồn gốc model, đánh giá trên tập giữ lại và playbook phòng thủ.', [reload]), network, content, saved);

  const metricsBlock = evaluation => {
    const matrix = evaluation.confusion_matrix_true_rows_predicted_columns;
    const display = name => name ? name.charAt(0).toUpperCase() + name.slice(1) : '—';
    const matrixRows = matrix.map((row, index) => [el('strong', {}, display(evaluation.class_order[index])),
      ...row.map((value, column) => el('span', {class: value && index === column ? 'conf-hit' : value ? 'conf-miss' : 'muted'}, number(value)))]);
    const confusion = panel('Ma trận nhầm lẫn giữ lại', `${number(evaluation.sample_rows)} dòng · hàng = nhãn thật, cột = dự đoán`,
      table(['Thật \\ Dự đoán', ...evaluation.class_order.map(display)], matrixRows));
    const metricRows = evaluation.per_class.map(row => [el('strong', {}, display(row.label)), number(row.support),
      percent(row.precision, 2), percent(row.recall, 2), percent(row.f1, 2),
      row.recall < .7 ? badge('Recall thấp', 'warn') : null]);
    const perClass = panel('Chỉ số từng lớp', 'Precision / Recall / F1 trên tập giữ lại',
      table(['Lớp', 'Số mẫu', 'Precision', 'Recall', 'F1', ''], metricRows));
    const sweepRows = evaluation.threshold_sweep.map(row => [percent(row.threshold, 0), number(row.accepted_alerts),
      number(row.true_positive), number(row.false_positive), percent(row.precision, 1),
      percent(row.recall, 1), percent(row.false_positive_rate, 1)]);
    const sweep = panel('Chọn ngưỡng vận hành', 'Bất thường = dự đoán khác Normal và score ≥ ngưỡng',
      table(['Ngưỡng', 'Cảnh báo', 'TP', 'FP', 'Precision', 'Recall', 'FPR'], sweepRows));
    const robustRows = evaluation.robustness.map(row => [percent(row.masked_fraction, 0),
      percent(row.mean_coverage, 1), percent(row.accuracy, 2), number(row.samples)]);
    const robust = panel('Độ bền khi thiếu đặc trưng', 'Xoá ngẫu nhiên giá trị để mô phỏng capture thiếu trường',
      table(['Tỉ lệ xoá', 'Độ phủ còn lại', 'Accuracy', 'Mẫu'], robustRows));
    return [confusion, perClass, sweep, robust];
  };

  return async () => {
    if (loaded && loadedSettings === settingKey(app.settings)) return;
    const [net, info, current, evaluation, playbooks, insight] = await Promise.all([
      ctx.get('/api/network/model'),
      ctx.get('/api/model/info'), ctx.get('/api/settings'),
      ctx.get('/api/model/evaluation?sample=120000', null, 90000).catch(error=>({error})), ctx.get('/api/playbooks'),ctx.get('/api/model/insights')]);
    const figures = insight.visuals.filter(v=>v.available).map(v=>el('details',{class:'section-gap'},
      el('summary',{},v.title),el('img',{src:v.url,alt:v.title,loading:'lazy',class:'model-figure'})));
    const features = table(['Đặc trưng','Vị trí AWID','Thông tin AWID','Trường TShark'],
      insight.features.map(f=>[f.feature,f.awid_index,f.awid_field,f.tshark_field]));
    saved.replaceChildren(panel('Tài liệu huấn luyện Wi-Fi','Dữ liệu từ mô hình đã lưu. Chưa xác minh trên mạng đang giám sát.',
      el('div',{class:'panel-body'},...figures,el('details',{class:'section-gap'},el('summary',{},'Lược đồ đầu vào AWID 2'),features))));
    const model = el('div',{class:'panel-body'},notice(net.message,net.ready?'':'warn'),
      detail('Tập dữ liệu',net.dataset),detail('Phiên bản',net.version),detail('Đặc trưng đầu vào',number(net.features.length)),
      el('details',{},el('summary',{},'Lược đồ và SHA-256'),el('pre',{class:'diagnostic-output'},net.features.join('\n')+'\n'+net.schema_checksum)));
    if (net.evaluation) {
      const m = net.evaluation;
      model.append(el('div',{class:'net-totals'},...['accuracy','macro_f1','weighted_f1','balanced_accuracy','false_positive_rate','false_negative_rate'].map(k=>
        el('div',{},el('span',{},k),el('strong',{},percent(m[k],2))))),
        el('h3',{class:'section-gap'},'Ma trận nhầm lẫn'),table(['Thật / Dự đoán',...net.classes],m.confusion_matrix.map((r,i)=>[net.classes[i],...r.map(number)])),
        el('details',{},el('summary',{},'Độ quan trọng đặc trưng'),table(['Đặc trưng','Giá trị'],Object.entries(m.feature_importance||{}).map(([k,v])=>[k,number(v)]))),
        el('details',{},el('summary',{},'Số liệu đánh giá'),el('pre',{class:'diagnostic-output'},JSON.stringify(m,null,2))));
    }
    model.append(...(net.limitations||[]).map(t=>el('p',{class:'subtext'},t)));
    network.replaceChildren(panel('Mô hình mạng / '+net.algorithm,'Phân loại luồng TCP/IP',model));
    if (evaluation.error) {
      content.replaceChildren(panel('Mô hình Wi-Fi / '+info.algorithm,info.dataset,
        el('div',{class:'panel-body'},detail('Đầu vào',number(info.schema.count)+' đặc trưng'),
          notice('Chưa có kết quả đối chứng mới. Xem dữ liệu huấn luyện đã lưu bên dưới.','warn','Đánh giá trên tập giữ lại chưa sẵn sàng'),
          el('details',{},el('summary',{},'Metadata Wi-Fi'),el('pre',{class:'diagnostic-output'},JSON.stringify(info,null,2))))));
      loaded=true; loadedSettings=settingKey(current.settings); return;
    }
    const metadata = info.recorded_training_metadata || {};
    const header = el('section', {class: 'panel model-hero'}, el('div', {class: 'model-hero-icon'}, icon('model')),
      el('div', {}, el('h2', {}, 'Wi-Fi / ' + info.algorithm), el('p', {}, info.dataset),
        badge(info.status === 'loaded' ? 'Model đã nạp' : info.status, info.status === 'loaded' ? 'good' : 'warn')));
    const cards = el('div', {class: 'stats-grid section-gap'},
      stat('Đặc trưng đầu vào', number(info.schema.count), 'Thứ tự theo model artifact', 'layers'),
      stat('Số cây đã lưu', number(metadata.total_trees), `${number(metadata.total_iterations)} vòng lặp`, 'model'),
      stat('Accuracy giữ lại', percent(evaluation.accuracy, 2), `${number(evaluation.sample_rows)} dòng test chưa từng train`, 'check-circle', 'good'),
      stat('Macro F1 giữ lại', percent(evaluation.macro_f1, 2), 'Trung bình đều bốn lớp', 'activity'));
    const ece = evaluation.calibration.expected_calibration_error;
    const calibration = panel('Hiệu chỉnh độ tin cậy', 'ECE càng thấp càng khớp giữa score và tỉ lệ đúng',
      el('div', {class: 'panel-body'},
        el('div', {class: 'mini-summary'}, el('div', {}, el('span', {}, 'EXPECTED CALIBRATION ERROR'), el('strong', {}, percent(ece, 2)))),
        notice('ECE đo mức lệch giữa score của classifier và tỉ lệ dự đoán đúng. Score vẫn chưa được hiệu chỉnh thành xác suất bị tấn công.', '', 'Cách đọc')));
    const checksums = el('div', {class: 'form-stack'});
    for (const [name, hash] of Object.entries(info.checksums)) checksums.append(el('div', {}, el('p', {class: 'section-title'}, name), el('div', {class: 'model-checksum'}, hash)));
    const detailPanels = el('div', {class: 'grid-even'},
      panel('Hợp đồng inference', 'Thông tin từ model đang được nạp', el('div', {class: 'panel-body detail-list'},
        detail('Luồng CPU inference', number(info.runtime_cpu_threads)),
        detail('Batch cho phiên mới', number(current.settings.batch_size)),
        detail('Ngưỡng low confidence', percent(current.settings.confidence_threshold)),
        detail('Chuyển đổi giá trị', 'Numeric / Hex → float32'),
        el('hr', {class: 'panel-divider'}),
        ...info.classes.map(value => detail(`Class ID ${value.class_id}`, value.label)))),
      panel('Định danh artifact', 'SHA-256 · chỉ đọc, không train lại', el('div', {class: 'panel-body'}, checksums)));
    const [confusion, perClass, sweep, robust] = metricsBlock(evaluation);
    content.replaceChildren(header, cards,
      notice(`Số liệu đánh giá được tính lại từ tập test giữ riêng (${number(evaluation.sample_rows)} dòng, seed ${evaluation.seed}). Các dòng này cùng bộ dữ liệu công bố, không phải capture độc lập từ mạng đang vận hành.`, '', 'Nguồn số liệu'),
      el('div', {class: 'grid-even'}, confusion, perClass), el('div', {class: 'grid-even'}, sweep, robust),
      calibration, detailPanels,
      panel('Playbook phòng thủ theo nhóm tấn công', 'Hướng dẫn và ánh xạ ATT&CK là diễn giải của ứng dụng',
        el('div', {}, el('div', {class: 'panel-body'}, notice(playbooks.scope, 'warn')),
          el('div', {class: 'grid-even section-gap'}, ...playbooks.classes.map(item => {
            const body = el('div', {class: 'panel-body'});
            body.append(el('p', {class: 'subtext'}, item.summary));
            if (item.indicators.length) body.append(el('h3', {class: 'section-title'}, 'Dấu hiệu cần đối chiếu'),
              el('ul', {class: 'playbook-list'}, item.indicators.map(text => el('li', {}, text))));
            body.append(el('h3', {class: 'section-title'}, 'Việc cần làm'),
              el('ol', {class: 'playbook-list'}, item.actions.map(text => el('li', {}, text))));
            if (item.mitre.length) body.append(el('div', {class: 'mitre-row'}, item.mitre.map(entry =>
              el('span', {class: 'mitre-chip', title: entry.note}, `${entry.id} · ${entry.name}`))));
            if (item.false_positive) body.append(el('p', {class: 'subtext'},
              el('strong', {}, 'Dương tính giả có thể do: '), item.false_positive));
            return panel(item.label, 'Playbook · liên hệ ATT&CK', body);
          })))),
      notice('Các chỉ số trên là đánh giá học thuật trên dữ liệu AWID 2 (testbed WEP). Chưa có capture độc lập từ mạng WPA2/WPA3 thực tế; không suy diễn thành độ chính xác trên mạng của bạn.', 'warn', 'Giới hạn'));
    loaded = true; loadedSettings = settingKey(current.settings);
  };
}
