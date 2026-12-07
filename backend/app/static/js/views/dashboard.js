import {el, icon, pageHeader, button, link, panel, stat, badge, mode, status, table, empty, number, bytes, date, category, score, COLORS, CLASS_NAMES} from '../ui.js';
import {Charts, distributionData} from '../charts.js';

export function mount(app, root, ctx) {
  const content = el('div'); const charts = new Charts(); ctx.cleanup(() => charts.destroy());
  root.append(pageHeader('Dashboard', 'Tổng quan an ninh từ các phiên phân tích đã hoàn tất.',
    [button('Làm mới', 'refresh', () => app.refresh()), link('Phân tích gói tin', 'analysis', 'scan', 'primary')]),
    el('div', {class: 'scope-line'}, badge('HISTORY', 'info'), 'Tổng hợp các phiên hoàn tất còn lưu · Offline, Replay và Live có nguồn riêng'), content);
  return async () => {
    const [data, jobs, health, alerts] = await Promise.all([ctx.get('/api/dashboard/stats'), ctx.get('/api/analysis/jobs', {limit: 5}), ctx.get('/api/health'),ctx.get('/api/alerts',{limit:5})]);
    app.setHealth(health); charts.destroy();
    const cards = el('div', {class: 'stats-grid'},
      stat('Mẫu đã phân tích', number(data.samples), `${number(data.completed_sessions)} phiên hoàn tất`, 'layers'),
      stat('Dự đoán Normal', number(data.class_counts.normal), 'Phân loại của model hiện tại', 'check-circle', 'good'),
      stat('Dự đoán bất thường', number(data.threat_predictions), 'Cần đối chiếu và xem xét thêm', 'alert', 'warn'),
      stat('Cảnh báo cần xem xét', number(data.alerts_requiring_attention), `${number(data.active_alerts)} Mở / Đang điều tra; gồm hoạt động mới sau review`, 'shield', 'bad'));
    const canvas = el('canvas', {'aria-label': 'Số mẫu theo thời điểm hoàn tất phiên', role: 'img'});
    const lineBody = el('div', {class: 'panel-body'}, el('div', {class: 'chart-wrap'}, data.timeline.length ? canvas :
      empty('Chưa có phiên hoàn tất', 'Phân tích file để xem diễn biến số mẫu theo phiên.', 'activity', link('Phân tích file', 'analysis', null, 'small ghost'))));
    const trend = panel('Hoạt động phân tích', 'Số mẫu theo thời điểm hoàn tất phiên', lineBody, badge('HISTORY', 'info'));
    const total = Object.values(data.class_counts).reduce((sum, n) => sum + n, 0);
    const donut = el('canvas', {'aria-label': 'Phân bố dự đoán theo nhóm', role: 'img'});
    const chart = total ? el('div', {class: 'donut-wrap'}, donut, el('div', {class: 'donut-center'}, el('strong', {}, number(total)), el('span', {}, 'đã phân loại'))) :
      el('div', {class: 'chart-empty'}, icon('pie'), el('span', {}, 'Chưa có dữ liệu phân loại'));
    const legend = el('div', {class: 'chart-key'});
    for (const name of Object.keys(CLASS_NAMES)) {
      const dot = el('span', {class: 'key-dot'}); dot.style.setProperty('--key-color', COLORS[name]);
      legend.append(el('div', {}, dot, CLASS_NAMES[name], el('strong', {}, number(data.class_counts[name]))));
    }
    const classes = panel('Phân bố dự đoán', 'Nhóm phân loại của mô hình', el('div', {class: 'panel-body'}, chart, legend));
    const recentRows = jobs.items.map(job => [el('div', {class: 'table-title'}, icon('file'), el('div', {},
      el('a', {href: '#/analysis?job=' + job.id, class: 'filename', title: job.filename}, job.filename), el('div', {class: 'cell-secondary'}, job.kind.toUpperCase() + ' · ' + job.mode.toUpperCase()))),
      status(job.status), number(job.summary?.samples), el('span', {class: 'nowrap'}, date(job.created_at, true)),
      el('a', {class: 'text-button', href: '#/analysis?job=' + job.id}, 'Chi tiết')]);
    const recent = panel('Phiên phân tích gần đây', 'Theo dõi tác vụ và kết quả đã lưu', table(['File nguồn', 'Trạng thái', 'Số mẫu', 'Thời gian', ''], recentRows,
      {title: 'Chưa có phiên phân tích', description: 'Bắt đầu bằng một file AWID CSV hoặc capture Wi-Fi tương thích.'}), link('Tất cả phiên', 'analysis', null, 'small ghost'));
    const operation = el('div', {class: 'panel-body'});
    for (const [name, symbol, value] of [['AI Inference', 'chip', health.model_loaded ? badge('Đã nạp model', 'good') : badge('Chưa sẵn sàng', 'warn')],
      ['Luồng sự kiện', 'activity', badge(app.socketState === 'connected' ? 'Đã kết nối' : 'Đang kết nối lại', app.socketState === 'connected' ? 'good' : 'warn')],
      ['Giám sát trực tiếp', 'radio', badge(({running:'Đang thu 802.11',blocked:'Cần kiểm tra thiết bị',idle:'Chưa có phiên',complete:'Đã kết thúc',failed:'Phiên lỗi',starting:'Đang chuẩn bị',stopping:'Đang dừng',verifying_80211:'Đang xác minh frame'})[data.live_monitoring]||data.live_monitoring, data.live_monitoring === 'running' ? 'good' : 'warn')]])
      operation.append(el('div', {class: 'status-row'}, el('span', {}, icon(symbol), name), value));
    operation.append(el('div', {class: 'storage-meter'}, el('div', {class: 'progress-label'}, el('span', {}, 'Kho lịch sử'), el('span', {}, `${bytes(health.database.bytes)} / ${bytes(health.database.budget_bytes)}`)),
      el('progress', {value: health.database.bytes, max: health.database.budget_bytes, 'aria-label': 'Dung lượng kho lịch sử'}),
      el('p', {class: 'subtext'}, 'Tự giới hạn lưu trữ · Thống kê không bao gồm phiên thất bại.')));
    const current = data.current_stream;
    const stream = current ? panel('Phiên '+current.mode.toUpperCase()+' hiện tại', 'Tách biệt với thống kê lịch sử · kết quả đang chạy là tạm thời',
      el('div', {class:'panel-body'}, el('div',{class:'actions'},mode(current.mode),badge(current.status),
        el('strong',{},'Packet rate: '+number(current.packet_rate)+' gói/s'), el('span',{class:'subtext'},'Đã xử lý: '+number(current.processed_samples))),
        current.last_prediction ? el('div',{class:'actions section-gap'},category(current.last_prediction),score(current.last_prediction.prediction_score),badge(current.last_prediction.status)) : noticePlaceholder(),
        link('Mở Live / Replay','live','radio','small ghost'))) : null;
    function noticePlaceholder(){return el('p',{class:'subtext section-gap'},'Chưa có dự đoán; chưa thay bằng kết quả mẫu.');}
    const alertRows=alerts.items.map(value=>[el('a',{class:'text-button',href:'#/alerts?alert='+value.id},value.title),category(value),number(value.sample_count),
      badge(value.severity,value.severity==='high'?'bad':value.severity==='medium'?'warn':''),mode(value.mode),
      badge(({provisional:'Bằng chứng tạm',valid:'Phiên hoàn tất',invalidated:'Mất hiệu lực'})[value.evidence_status],value.evidence_status==='valid'?'good':'warn')]);
    const alertSummary=el('div',{class:'panel-body'},el('div',{class:'quality-line'},...Object.entries(data.alerts_by_mode||{}).map(([source,counts])=>
      el('span',{},source.toUpperCase()+': '+number(counts.open+counts.investigating)+' đang mở'))),
      el('p',{class:'subtext'},'Ngưỡng policy tạo sự kiện từ dự đoán đủ điều kiện. Ưu tiên không xác nhận tấn công; bằng chứng mất hiệu lực không được tính là đang mở.'));
    const alertPanel=panel('Sự kiện gần đây','Cập nhật từ REST / WebSocket; nguồn dữ liệu được giữ riêng',el('div',{},alertSummary,
      table(['Sự kiện','Nhóm','Mẫu','Ưu tiên','Nguồn','Bằng chứng'],alertRows,{title:'Chưa có sự kiện',description:'Không tạo cảnh báo khi chưa có bằng chứng đủ điều kiện.'})),link('Quản lý cảnh báo','alerts','alert','small ghost'));
    content.replaceChildren(cards, ...(stream ? [el('div',{class:'section-gap'},stream)] : []),el('div',{class:'section-gap'},alertPanel), el('div', {class: 'quality-line'}, el('span', {}, 'Độ tin cậy thấp: ', el('strong', {}, number(data.low_confidence_samples))),
      el('span', {}, 'Thiếu dữ liệu: ', el('strong', {}, number(data.insufficient_samples))),
      el('span', {}, 'Inference: ', el('strong', {}, number(data.inference_ms_per_predicted_sample)), ' ms/mẫu'),
      el('span', {}, 'Live packet rate: ', el('strong', {}, number(data.packet_rate)), ' gói/s'), el('span', {}, 'Score chưa được hiệu chỉnh')),
      el('div', {class: 'grid-2'}, trend, classes), el('div', {class: 'grid-2'}, recent, panel('Trạng thái vận hành', 'Trạng thái từ backend local', operation)));
    if (data.timeline.length) {
      const points = data.timeline.slice(-300);
      charts.create(canvas, 'line', {labels: points.map(point => date(point.timestamp, true)), datasets: [{label: 'Số mẫu', data: points.map(point => point.samples), borderColor: '#46d5ec', backgroundColor: 'rgba(70,213,236,.06)', fill: true, tension: .25, borderWidth: 2, pointRadius: points.length < 30 ? 3 : 0, pointHoverRadius: 5}]});
    }
    if (total) charts.create(donut, 'doughnut', distributionData(data.class_counts));
  };
}
