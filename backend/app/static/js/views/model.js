import {el, icon, pageHeader, button, panel, stat, badge, notice, table, number, percent, bytes, detail, field} from '../ui.js';

export function mount(app, root, ctx) {
  const content = el('div'); let loaded = false; let loadedSettings = '';
  const settingKey = value => JSON.stringify([value?.batch_size, value?.confidence_threshold]);
  root.append(pageHeader('Mô hình AI', 'Nguồn gốc model, đặc trưng và kết quả training đã được lưu.', [button('Tải lại metadata', 'refresh', () => { loaded = false; app.refresh(); })]), content);
  return async () => {
    if (loaded && loadedSettings === settingKey(app.settings)) return;
    const [info, insights, current] = await Promise.all([ctx.get('/api/model/info'), ctx.get('/api/model/insights'), ctx.get('/api/settings')]);
    const metadata = info.recorded_training_metadata || {};
    const header = el('section', {class: 'panel model-hero'}, el('div', {class: 'model-hero-icon'}, icon('model')),
      el('div', {}, el('h2', {}, info.algorithm), el('p', {}, info.dataset)), badge(info.status === 'loaded' ? 'Model đã nạp' : info.status, info.status === 'loaded' ? 'good' : 'warn'));
    const cards = el('div', {class: 'stats-grid section-gap'}, stat('Đặc trưng đầu vào', number(info.schema.count), 'Thứ tự theo model artifact', 'layers'),
      stat('Số cây đã lưu', number(metadata.total_trees), `${number(metadata.total_iterations)} vòng lặp đã ghi nhận`, 'model'),
      stat('Accuracy đã ghi nhận', percent(metadata.last_accuracy, 2), 'Metadata training · không phải mạng hiện tại', 'check-circle', 'good'),
      stat('Macro F1 đã ghi nhận', percent(metadata.last_macro_f1, 2), 'Chưa đánh giá độc lập lại', 'activity'));
    const classList = el('div', {class: 'detail-list'}, info.classes.map(value => detail(`Class ID ${value.class_id}`, value.label)));
    const checksums = el('div', {class: 'form-stack'});
    for (const [name, hash] of Object.entries(info.checksums)) checksums.append(el('div', {}, el('p', {class: 'section-title'}, name), el('div', {class: 'model-checksum'}, hash)));
    const detailPanels = el('div', {class: 'grid-even'}, panel('Hợp đồng inference', 'Thông tin từ model đang được nạp', el('div', {class: 'panel-body detail-list'},
      detail('Luồng CPU inference', number(info.runtime_cpu_threads)), detail('Batch cho phiên mới', number(current.settings.batch_size)), detail('Ngưỡng low confidence cho phiên mới', percent(current.settings.confidence_threshold)),
      detail('Chuyển đổi giá trị', 'Numeric / Hex → float32'), el('hr', {class: 'panel-divider'}), classList)),
      panel('Định danh artifact', 'SHA-256 · chỉ đọc, không train lại', el('div', {class: 'panel-body'}, checksums)));
    const evaluation = panel('Đánh giá độc lập', 'Chỉ số ngoài tập training',
      el('div', {class: 'panel-body detail-list'}, ...['Accuracy', 'Precision', 'Recall', 'F1-Score', 'ROC Curve'].map(label => detail(label, 'Chưa có dữ liệu đánh giá độc lập'))));
    const visuals = el('div', {class: 'grid-even'});
    for (const visual of insights.visuals) {
      const body = el('div', {class: 'panel-body'});
      if (visual.available) {
        body.append(el('img', {class: 'visual-image', src: visual.url, alt: visual.title + ' từ artifact training cũ', loading: 'lazy'}),
          el('p', {class: 'subtext section-gap'}, `${bytes(visual.bytes)} · Biểu đồ training đã lưu, không phải giải thích cho mẫu hiện tại.`));
      } else body.append(notice('Không tìm thấy biểu đồ đã lưu. Giao diện không tạo biểu đồ thay thế.', 'warn'));
      visuals.append(panel(visual.title, 'Artifact gốc · không đánh giá lại model', body));
    }
    const search = el('input', {type: 'search', placeholder: 'Tên feat_N hoặc trường AWID…', 'aria-label': 'Tìm đặc trưng'});
    const rowsContainer = el('div');
    const renderFeatures = () => {
      const term = search.value.trim().toLowerCase();
      const selected = insights.features.filter(row => [row.feature, row.awid_field, row.tshark_field].some(value => value.toLowerCase().includes(term)));
      rowsContainer.replaceChildren(table(['Feature model', 'AWID index (từ 0)', 'Trường AWID gốc', 'Trường TShark'],
        selected.map(row => [row.feature, number(row.awid_index), row.awid_field, row.tshark_field]), {title: 'Không có đặc trưng phù hợp', description: 'Thử tên hoặc từ khóa khác.'}));
    };
    search.addEventListener('input', renderFeatures); renderFeatures();
    const featurePanel = panel('Schema đặc trưng', `${number(insights.features.length)} định nghĩa được đối chiếu với AWID 2`,
      el('div', {}, el('div', {class: 'feature-search'}, search), rowsContainer)); featurePanel.classList.add('feature-table');
    content.replaceChildren(header, cards, notice('Các chỉ số và hình ảnh ở đây đến từ artifact training. Chưa có dữ liệu độc lập hoặc cặp PCAP/AWID CSV để kiểm chứng lại; chưa xác lập hiệu quả trên Wi-Fi nhà riêng hoặc WPA2/WPA3.', 'warn', 'Phân biệt training và vận hành'),
      el('div', {class: 'section-gap'}, detailPanels), evaluation, visuals, featurePanel);
    loaded = true; loadedSettings = settingKey(current.settings);
  };
}
