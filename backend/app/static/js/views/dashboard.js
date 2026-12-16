import {el, detail, icon, pageHeader, button, link, panel, stat, badge, mode, status, table, empty, number, bytes, date, category, score, COLORS, CLASS_NAMES, priority, validity} from '../ui.js';
import {Charts, distributionData} from '../charts.js';
import {networkSummary, traffic, alertSummary} from './network.js';

export function mount(app, root, ctx) {
  const network = el('div'), netCharts = new Charts();
  ctx.cleanup(()=>netCharts.destroy());
  const charts = new Charts(); ctx.cleanup(() => charts.destroy());
  const cache = new Map();
  const changed = (key, data) => {
    const signature = JSON.stringify(data);
    if (cache.get(key) === signature) return false;
    cache.set(key, signature);
    return true;
  };
  const patch = (key, data, target, render) => {
    if (changed(key, data)) target.replaceChildren(render());
  };
  const cards = el('div', {class:'stats-grid'},
    stat('Mẫu đã phân tích', '—', 'Đang tải phiên hoàn tất', 'layers'),
    stat('Dự đoán Normal', '—', 'Phân loại của model hiện tại', 'check-circle','good'),
    stat('Dự đoán bất thường', '—', 'Cần đối chiếu và xem xét thêm', 'alert','warn'),
    stat('Cảnh báo Wi-Fi cần xem xét', '—', 'Đang tải trạng thái xử lý', 'shield'));
  const cardItems = [...cards.children];
  const set = (node, text) => { if (node.textContent !== text) node.textContent = text; };
  const quality = el('div',{class:'quality-line'});
  const canvas = el('canvas',{'aria-label':'Số mẫu theo thời điểm hoàn tất phiên',role:'img'});
  const lineEmpty = empty('Chưa có phiên hoàn tất','Phân tích file để xem diễn biến số mẫu theo phiên.','activity',link('Phân tích file','analysis',null,'small ghost'));
  const lineWrap = el('div',{class:'chart-wrap',hidden:true},canvas);
  const trend = panel('Hoạt động phân tích','Theo phiên hoàn tất · không phải lưu lượng Wi-Fi trực tiếp',el('div',{class:'panel-body'},lineWrap,lineEmpty),badge('Lịch sử','info'));
  const donut = el('canvas',{'aria-label':'Phân bố dự đoán theo nhóm',role:'img'});
  const totalText = el('strong');
  const donutWrap = el('div',{class:'donut-wrap',hidden:true},donut,el('div',{class:'donut-center'},totalText,el('span',{},'đã phân loại')));
  const donutEmpty = el('div',{class:'chart-empty'},icon('pie'),el('span',{},'Chưa có dữ liệu phân loại'));
  const legend = el('div',{class:'chart-key'}); const legendValues = {};
  for (const name of Object.keys(CLASS_NAMES)) {
    const dot=el('span',{class:'key-dot'}); dot.style.setProperty('--key-color',COLORS[name]); legendValues[name]=el('strong',{},'—');
    legend.append(el('div',{},dot,CLASS_NAMES[name],legendValues[name]));
  }
  const classes=panel('Phân bố dự đoán','Nhóm phân loại của mô hình',el('div',{class:'panel-body'},donutWrap,donutEmpty,legend));
  const recent=el('div'), operation=el('div',{class:'panel-body'}), alertsArea=el('div'), stream=el('div'), sources=el('div',{class:'quality-line'});
  root.append(pageHeader('Tổng quan','Tổng quan an ninh từ các phiên phân tích đã hoàn tất.',[button('Làm mới','refresh',()=>app.refresh()),link('Phân tích gói tin','analysis','scan','primary')]),
    el('div',{class:'scope-line'},badge('Lịch sử','info'),'Tổng hợp các phiên hoàn tất còn lưu · Offline, Replay và Live có nguồn riêng'),network,cards,stream,quality,
    el('div',{class:'grid-2 overview-charts'},trend,classes),
    el('div',{class:'grid-2'},panel('Phiên phân tích gần đây','Theo dõi tác vụ và kết quả đã lưu',recent,link('Tất cả phiên','analysis',null,'small ghost')),panel('Trạng thái vận hành','Trạng thái từ backend local',operation)),
    panel('Sự kiện gần đây','Cảnh báo giữ nguồn và trạng thái bằng chứng',el('div',{},el('div',{class:'panel-body'},sources,el('p',{class:'subtext'},'Ưu tiên phục vụ xem xét; chưa xác nhận tấn công. Bằng chứng mất hiệu lực không tính là đang mở.')),alertsArea),link('Quản lý cảnh báo','alerts','alert','small ghost')));
  return async () => {
    const [data,jobs,health,alerts]=await Promise.all([ctx.get('/api/dashboard/stats'),ctx.get('/api/analysis/jobs',{session_list:true,limit:200}),ctx.get('/api/health'),ctx.get('/api/alerts',{limit:5})]);
    if (ctx.signal.aborted) return;
    app.setHealth(health);
    const recentNetwork = jobs.items.find(j=>j.status==='complete' && ['network','hybrid'].includes(j.analysis_mode))
      || jobs.items.find(j=>j.status==='complete' && j.network_packets);
    if (recentNetwork) {
      const path = '/api/jobs/'+recentNetwork.id+'/network';
      const [incidents,model,snapshot] = await Promise.all([ctx.get(path+'/incidents',{limit:3}),ctx.get('/api/network/model'),ctx.get(path)]);
      const data = snapshot.summary;
      if (changed('network',[recentNetwork.id,data,model.status,incidents])) {
        netCharts.clear();
        const overview = el('div',{class:'panel-body'},networkSummary(data),traffic(data,recentNetwork.id,netCharts),
          el('p',{class:'subtext'},'Cảnh báo theo nhóm    '+alertSummary(data)),detail('AI mạng',model.message));
        for (const event of incidents.items) overview.append(detail(event.title,priority(event.severity)));
        if (!incidents.items.length) overview.append(el('p',{class:'subtext'},'Chưa có sự kiện liên quan được nhóm.'));
        network.replaceChildren(panel('Lưu lượng mạng',(recentNetwork.name || recentNetwork.filename)+' / Phiên mạng đã hoàn tất',
          overview,link('Xem phiên','network?job='+recentNetwork.id,'activity','small')));
      }
    } else {
      netCharts.clear();cache.delete('network');network.replaceChildren();
    }
    [data.samples,data.class_counts.normal,data.threat_predictions,data.alerts_requiring_attention].forEach((value,index)=>set(cardItems[index].querySelector('.stat-value'),number(value)));
    set(cardItems[0].querySelector('.stat-note'),number(data.completed_sessions)+' phiên hoàn tất');
    set(cardItems[3].querySelector('.stat-note'),number(data.active_alerts)+' Mở / Đang điều tra; gồm hoạt động mới sau review');
    cardItems[3].dataset.tone=data.alerts_requiring_attention?'bad':'';
    patch('quality',[data.low_confidence_samples,data.insufficient_samples,data.inference_ms_per_predicted_sample,data.packet_rate],quality,()=>el('div',{},
      `Độ tin cậy thấp: ${number(data.low_confidence_samples)} · Thiếu dữ liệu: ${number(data.insufficient_samples)} · Inference: ${number(data.inference_ms_per_predicted_sample)} ms/mẫu · Live: ${number(data.packet_rate)} gói/s · Score chưa hiệu chỉnh`));
    const points=data.timeline.slice(-300); lineWrap.hidden=!points.length;lineEmpty.hidden=!!points.length;
    if(!points.length) {
      charts.clear();cache.delete('timeline');cache.delete('classes');
    }
    if(points.length && changed('timeline', points)) {
      charts.create(canvas,'line',{labels:points.map(point=>date(point.timestamp,true)),datasets:[{label:'Số mẫu',data:points.map(point=>point.samples),fill:true,tension:.25,borderWidth:2,pointRadius:points.length<30?3:0,pointHoverRadius:5}]});
    }
    const total=Object.values(data.class_counts).reduce((sum,n)=>sum+n,0);
    donutWrap.hidden=!total;donutEmpty.hidden=!!total;set(totalText,number(total));
    for(const name of Object.keys(CLASS_NAMES))set(legendValues[name],number(data.class_counts[name]));
    if(total && changed('classes', data.class_counts)) {
      charts.create(donut,'doughnut',distributionData(data.class_counts));
    }
    const recentJobs = jobs.items.slice(0,5);
    patch('recent',recentJobs,recent,()=>table(['File nguồn','Trạng thái','Số mẫu','Thời gian',''],recentJobs.map(job=>[
      el('div',{class:'table-title'},icon('file'),el('div',{},el('a',{href:'#/analysis?job='+job.id,class:'filename',title:job.filename},job.name || job.filename),el('div',{class:'cell-secondary'},(job.analysis_mode || '—').toUpperCase()+' · '+job.mode.toUpperCase()))),
      status(job.status),number(job.samples),date(job.created_at,true),link('Chi tiết','analysis?job='+job.id,null,'small ghost')]),
      {title:'Chưa có phiên phân tích',description:'Bắt đầu bằng file AWID CSV hoặc capture mạng tương thích.'}));
    patch('operation',[health.model_loaded,app.socketState,data.live_monitoring,health.database.bytes],operation,()=>{
      const body=el('div');
      const liveNames={running:'Đang thu dữ liệu',blocked:'Cần kiểm tra thiết bị',idle:'Chưa có phiên',complete:'Đã kết thúc',failed:'Phiên lỗi',starting:'Đang chuẩn bị',stopping:'Đang dừng',verifying_network:'Đang xác minh gói mạng',verifying_80211:'Đang xác minh frame'};
      for(const [title,symbol,value] of [['AI Wi-Fi','chip',badge(health.model_loaded?'Đã nạp model':'Chưa sẵn sàng',health.model_loaded?'good':'warn')],['Luồng sự kiện','activity',badge(app.socketState==='connected'?'Đã kết nối':'Đang kết nối lại',app.socketState==='connected'?'good':'warn')],['Giám sát trực tiếp','radio',badge(liveNames[data.live_monitoring]||data.live_monitoring,data.live_monitoring==='running'?'good':'')]])body.append(el('div',{class:'status-row'},el('span',{},icon(symbol),title),value));
      body.append(el('div',{class:'storage-meter'},el('div',{class:'progress-label'},el('span',{},'Kho lịch sử'),el('span',{},`${bytes(health.database.bytes)} / ${bytes(health.database.budget_bytes)}`)),el('progress',{value:health.database.bytes,max:health.database.budget_bytes,'aria-label':'Dung lượng kho lịch sử'}),el('p',{class:'subtext'},'Thống kê không bao gồm phiên thất bại.')));return body;
    });
    patch('sources',data.alerts_by_mode,sources,()=>el('div',{},...Object.entries(data.alerts_by_mode||{}).map(([source,counts])=>el('span',{},`${source.toUpperCase()}: ${number(counts.open+counts.investigating)} đang mở `))));
    patch('alerts',alerts.items,alertsArea,()=>table(['Sự kiện','Nhóm','Mẫu','Ưu tiên','Nguồn','Bằng chứng'],alerts.items.map(value=>[
      el('a',{class:'text-button',href:'#/alerts?alert='+value.id},value.title),category(value),number(value.sample_count),priority(value.severity),mode(value.mode),validity(value.evidence_status)]),{title:'Chưa có sự kiện',description:'Không tạo cảnh báo khi chưa có bằng chứng đủ điều kiện.'}));
    patch('stream',data.current_stream,stream,()=>{
      const current=data.current_stream;if(!current)return document.createDocumentFragment();
      return el('div',{class:'section-gap'},panel('Phiên '+current.mode.toUpperCase()+' hiện tại','Kết quả đang chạy là tạm thời; tách biệt thống kê lịch sử',el('div',{class:'panel-body'},el('div',{class:'actions'},mode(current.mode),status(current.status),el('strong',{},'Packet rate: '+number(current.packet_rate)+' gói/s'),el('span',{class:'subtext'},'Đã xử lý: '+number(current.processed_samples))),current.last_prediction?el('div',{class:'actions section-gap'},category(current.last_prediction),score(current.last_prediction.prediction_score),status(current.last_prediction.status)):el('p',{class:'subtext'},'Chưa có dự đoán.'),link('Mở Live / Replay','live','radio','small ghost'))));
    });
  };
}
