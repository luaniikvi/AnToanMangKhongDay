import {el, pageHeader, button, link, panel, notice, empty, field, select, badge, status, table,
  number, bytes, date, sourceTime, percent, detail, pager, priority, dialog, closeDialog,
  SEVERITIES, shortId, loading} from '../ui.js';
import {Charts} from '../charts.js';

const tables = {
  packets: ['Gói tin', 'number timestamp src_ip src_port dst_ip dst_port protocol length flags interface'],
  flows: ['Luồng', 'flow_id src_ip src_port dst_ip dst_port protocol packets bytes duration state'],
  dns: ['DNS', 'number timestamp response domain query_type client server rcode response_ms answers'],
  arp: ['ARP', 'number timestamp src_ip sender_mac dst_ip target_mac opcode gratuitous interface'],
  devices: ['Thiết bị', 'device interface vlan packets bytes protocols peers queries baseline_bps latest_bps'],
  links: ['Liên kết', 'src_ip dst_ip src_mac dst_mac protocol packets bytes interface vlan basis'],
  events: ['Cảnh báo', 'timestamp title category severity source src_ip dst_ip flow_id'],
  incidents: ['Nhóm sự kiện', 'timestamp title severity sources src_ip dst_ip basis'],
  predictions: ['AI mạng', 'flow_id label score src_ip dst_ip version'],
};
const labels = {
  device:'Thiết bị',vlan:'VLAN',protocols:'Giao thức',peers:'Đầu xa',queries:'Truy vấn',
  baseline_bps:'Nền (bit/s)',latest_bps:'Gần nhất (bit/s)',src_mac:'MAC nguồn',dst_mac:'MAC đích',
  number: 'Gói', timestamp: 'Thời gian', src_ip: 'IP nguồn', dst_ip: 'IP đích', src_port: 'Cổng nguồn',
  dst_port: 'Cổng đích', length: 'Byte', packets: 'Gói', bytes: 'Dung lượng', protocol: 'Giao thức',
  interface: 'Thiết bị thu', flags: 'Cờ TCP', duration: 'Giây', state: 'Trạng thái', flow_id: 'Luồng',
  response: 'Chiều', domain: 'Tên miền', query_type: 'Loại', client: 'Máy trạm', server: 'Máy chủ',
  rcode: 'Mã phản hồi', response_ms: 'Độ trễ (ms)', answers: 'Địa chỉ trả về', opcode: 'Opcode',
  sender_mac: 'MAC gửi', target_mac: 'MAC đích', gratuitous: 'Tự thông báo', title: 'Dấu hiệu',
  category: 'Nhóm', severity: 'Ưu tiên', source: 'Nguồn', sources: 'Nguồn', basis: 'Cơ sở liên kết',
  label: 'Dự đoán', score: 'Điểm mô hình', version: 'Phiên bản', condition: 'Điều kiện',
  evidence: 'Bằng chứng', false_positives: 'Khả năng dương tính giả', recommendation: 'Khuyến nghị',
  confidence: 'Độ tin cậy', explanation: 'Đóng góp đặc trưng', threshold: 'Ngưỡng', window: 'Cửa sổ (s)',
};
const sources = {rule: 'Quy tắc', statistical: 'Thống kê', network_ai: 'AI mạng', wifi_ai: 'AI Wi-Fi'};
const modes = {network: 'TCP/IP', hybrid: 'Kết hợp', wireless: 'Wi-Fi', insufficient: 'Thiếu dữ liệu'};
const route = (job, tab, filters = {}) => 'network?' + new URLSearchParams({job, tab, ...filters});
const TAGS = ['TCP/IP', 'ARP', 'DNS', 'Wi-Fi'];
const label = value => value == null || value === '' ? '—' : typeof value === 'object' ? JSON.stringify(value, null, 2) : String(value);
const side = (name, value) => el('div', {}, el('span', {}, name), el('strong', {}, value));
const asDate = v => v ? new Date(v).getTime() / 1000 : null;

export function networkSummary(data, dns = false) {
  const d = data.dns || {};
  const parts = dns
    ? [['Truy vấn', number(d.queries)], ['Phản hồi', number(d.responses)], ['Đã ghép', number(d.matched)],
      ['Chưa có phản hồi', number(d.unanswered)], ['Thành công', percent(d.success_rate)], ['Thất bại', percent(d.failure_rate)],
      ['mDNS hỏi / đáp', number(d.mdns_queries) + ' / ' + number(d.mdns_responses)]]
    : [['Gói tin', number(data.packets)], ['Dung lượng', bytes(data.bytes)], ['Thiết bị gửi', number(data.devices)], ['Địa chỉ MAC',number(data.macs)],
      ['Luồng', number(data.flows)], ['Truy vấn DNS', number(d.queries)], ['Gói/s', number(data.packets_per_second)],
      ['Byte/s', number(data.bytes_per_second)]];
  return el('div', {class:'net-totals'}, parts.map(([k, v]) => side(k, v)));
}

function rankings(groups, job) {
  const title = select(groups.map(([key], i) => [i, key]));
  title.setAttribute('aria-label', 'Thống kê theo nhóm');
  const area = el('div', {class: 'net-bars'});
  function draw() {
    const [, values, unit = 'gói', denominator, ip] = groups[Number(title.value)];
    const rows = Object.entries(values || {}).sort((a,b) => b[1] - a[1]);
    const max = Math.max(1, ...rows.map(([,n]) => n));
    area.replaceChildren(...rows.map(([key, value]) => el('div', {class:'net-rank'},
      ip ? el('a', {class:'text-button', href:'#/' + route(job, 'packets', {ip:key})}, key) : el('span', {}, key),
      el('progress', {value, max, 'aria-label':key}),
      el('span', {}, unit === 'B' ? bytes(value) : number(value) + ' ' + unit, denominator ? ' (' + percent(value / denominator) + ')' : ''))));
    if (!rows.length) area.append(el('p', {class:'subtext'}, 'Chưa ghi nhận dữ liệu trong nhóm này.'));
  }
  title.addEventListener('change', draw);
  draw();
  return el('div', {class:'net-rank-wrap'}, title, area);
}

export function traffic(data, job, charts, dns = false) {
  const d = data.dns || {};
  const groups = dns ? [
    ['Tên miền', d.top_domains, 'lượt'], ['Máy chủ DNS', d.top_servers, 'lượt', null, true],
    ['Thiết bị truy vấn', d.top_clients, 'lượt', null, true], ['Mã phản hồi', d.rcodes, 'lượt', d.responses],
    ['Loại truy vấn', d.types, 'lượt', d.queries], ['Độ trễ (ms)', d.latency_ms, 'lượt'],
    ['Kết quả ghép cặp', {'Thành công':d.success, 'Thất bại':d.failure}, 'lượt', d.success + d.failure],
  ] : [
    ['Giao thức chính', data.protocols, 'gói', data.packets], ['Từng lớp (có thể trùng gói)', data.layers, 'gói', data.packets],
    ['Dung lượng theo lớp', data.layer_bytes, 'B'], ['IP nguồn', data.top_sources, 'B', null, true],
    ['IP đích', data.top_destinations, 'B', null, true], ['Thiết bị theo MAC', data.top_devices, 'B'],
    ['Cổng đích', data.top_ports], ['Bất thường TCP', data.tcp_errors], ['Hướng lưu lượng', data.direction_bytes, 'B'],
  ];
  const canvas = el('canvas', {role:'img', 'aria-label':dns ? 'Truy vấn theo thời gian' : 'Dung lượng theo thời gian'});
  const series = el('div', {class:'chart-wrap net-chart'}, canvas);
  const points = data.timeline || [];
  if (!points.length || (dns && !d.queries)) series.replaceChildren(el('p', {class:'subtext'}, 'Chưa có mẫu kèm thời gian.'));
  else requestAnimationFrame(() => {
    if (!canvas.isConnected) return;
    const entries = points.map(p => ({x:p.timestamp * 1000, y:dns ? p.queries : p.bytes}));
    const stamp = x => new Date(x).toLocaleTimeString('vi-VN');
    const single = entries.length === 1;
    const xAxis = single ? {ticks:{maxTicksLimit:1},grid:{display:false}} :
      {type:'linear',min:entries[0].x,max:entries.at(-1).x,ticks:{maxTicksLimit:5,callback:stamp},grid:{display:false}};
    charts.create(canvas, single?'bar':'line', {labels:single?[stamp(entries[0].x)]:undefined,
      datasets:[{label:dns ? 'Truy vấn' : 'Byte',data:single?[entries[0].y]:entries,
      backgroundColor:getComputedStyle(document.documentElement).getPropertyValue('--cyan').trim(),maxBarThickness:44,
      borderWidth:2, pointRadius:entries.length < 20 ? 3 : 1, fill:true, tension:0}]},
    {scales:{x:xAxis,
      y:{beginAtZero:true,ticks:{maxTicksLimit:5,precision:0}}},
      plugins:{legend:{display:false},tooltip:{callbacks:{title:items => date(single?entries[0].x:items[0]?.parsed.x)}}}});
  });
  return el('div', {class:'net-overview'},
    el('div', {}, el('h3', {}, (dns ? 'Truy vấn DNS' : 'Lưu lượng (byte)') + ' theo khoảng ' + number(data.bin_seconds) + ' giây'), series),
    rankings(groups, job));
}

export function alertSummary(data) {
  return TAGS.map(k => k + ' ' + number(data.alerts?.[k] ?? 0)).join(' / ');
}

function inspect(row, job, tab) {
  const body = el('div', {class:'net-inspect'});
  for (const key of ['condition','threshold','window','confidence','basis','evidence','false_positives','recommendation','explanation']) {
    if (row[key] != null) body.append(el('h3', {}, labels[key]), el('pre', {}, label(row[key])));
  }
  const important = Object.entries(row).filter(([k,v])=>labels[k] && v!=null && v!=='' &&
    !['condition','evidence','basis','recommendation','false_positives','explanation','threshold','window','confidence'].includes(k));
  if (important.length) body.append(el('div',{class:'detail-list'},...important.map(([k,v])=>
    detail(labels[k], k==='timestamp'?sourceTime(v):k==='response'?(v?'Phản hồi':'Truy vấn'):Array.isArray(v)?v.join(', '):label(v)))));
  body.append(el('details',{class:'section-gap'},el('summary',{},'Toàn bộ metadata'),el('pre', {}, label(row))));
  const actions = [];
  if (row.flow_id) for (const t of ['packets','flows','events','predictions']) {
    if (t !== tab) actions.push(link(tables[t][0], route(job,t,{flow_id:row.flow_id}), null, 'small'));
  }
  for (const ip of new Set([row.src_ip, row.dst_ip])) if (ip) actions.push(link(ip,route(job,'packets',{ip}),null,'small ghost'));
  const modal = dialog(row.title || tables[tab][0], sourceTime(row.timestamp), body, [...actions, button('Đóng',null,closeDialog,'small')]);
  modal.scrollTop=0;
}

function cell(row, key, job) {
  const value = row[key];
  if (value == null || value === '' || (Array.isArray(value) && !value.length)) return '—';
  if (key === 'response') return value ? 'Phản hồi' : 'Truy vấn';
  if (key === 'timestamp') return el('span', {class:'mono', title:label(value)}, sourceTime(value));
  if (key === 'severity') return priority(value);
  if (key === 'source') return sources[value] || value;
  if (key === 'sources') return value.map(v => sources[v] || v).join(', ');
  if (key === 'bytes') return bytes(value);
  if (['src_ip','dst_ip','client','server'].includes(key))
    return el('a', {class:'text-button mono', href:'#/' + route(job,'packets',{ip:value})}, value);
  if (key === 'flow_id') return el('a', {class:'text-button mono', href:'#/' + route(job,'packets',{flow_id:value})}, value);
  if (Array.isArray(value)) return value.join(', ');
  if (typeof value === 'number') return number(value);
  return label(value);
}

export function mount(app, root, ctx) {
  const initial = ctx.params, charts = new Charts();
  ctx.cleanup(() => charts.destroy());
  const tab = Object.hasOwn(tables, initial.get('tab')) ? initial.get('tab') : 'packets';
  const dns = tab === 'dns', event = tab === 'events', flow = tab === 'flows';
  const job = select([]), name = el('input', {type:'search',maxLength:128,placeholder:'Tên phiên hoặc file'});
  const overview = el('div'), body = el('div'), filters = el('form', {class:'filters net-filters'});
  const tabs = el('div',{class:'net-tabs'}), legend = el('div', {class:'subtext',role:'status'});
  const grouped = ['links','devices'].includes(tab);
  const order = select(grouped ? [['bytes','Dung lượng'],['packets','Số gói']] : [['timestamp','Thời gian'], ...(flow ? [['bytes','Dung lượng'],['packets','Số gói'],['duration','Thời lượng']] : [])]);
  const direction = select([['false','Tăng dần'],['true','Giảm dần']]);
  const q = el('input', {type:'search',maxLength:128,placeholder:'IP, MAC, tên miền, giao thức…'});
  const ip = el('input', {type:'search',maxLength:64,value:initial.get('ip') || ''});
  const flowId = el('input', {type:'search',maxLength:64,value:initial.get('flow_id') || ''});
  const severity = select([['','Mọi mức độ'],...Object.entries(SEVERITIES)]);
  const category = select([['','Mọi nhóm'],...TAGS.map(t=>[t,t])],initial.get('category'));
  const detector = select([['','Mọi nguồn'],...Object.entries(sources)]);
  const response = select([['','Hỏi và đáp'],['false','Truy vấn'],['true','Phản hồi']]);
  const from = el('input',{type:'datetime-local',step:1}), until = el('input',{type:'datetime-local',step:1});
  let session = initial.get('job') || '', sessionQuery = '', offset = 0, revision = 0, lastSummary = '', lastRows = '', params = {};
  const limit = Math.min(100, app.settings?.page_size || 50);
  const reload = () => { revision++; lastRows = ''; loading(body); app.refresh(); };
  const bind = () => {
    params = {q:q.value.trim(),ip:ip.value.trim(),flow_id:flowId.value.trim(),sort:order.value,desc:direction.value,
      ...(dns ? {response:response.value} : {}),
      ...(event ? {category:category.value,severity:severity.value,source:detector.value,
        since:asDate(from.value),until:asDate(until.value)} : {})};
    offset = 0;
  };
  bind();
  const nav = () => {
    const linked = {};
    if (params.ip) linked.ip = params.ip;
    if (params.flow_id) linked.flow_id = params.flow_id;
    tabs.replaceChildren(...Object.entries(tables).map(([t,[title]]) => el('a',
      {href:'#/' + route(session,t,linked),'aria-current':t===tab?'page':null}, title)));
  };
  const find = el('form',{class:'net-picker',onsubmit:e=>{
    e.preventDefault(); sessionQuery = name.value.trim(); session = ''; offset = 0; reload();
  }}, field('net-name','Tìm phiên',name), el('button',{class:'button',type:'submit'},'Tìm'),field('net-job','Phiên phân tích',job));
  job.addEventListener('change', () => { location.hash = '#/' + route(job.value,tab); });
  filters.append(field('net-q','Tìm trong toàn phiên',q),field('net-ip','Địa chỉ IP',ip),field('net-flow','Mã luồng',flowId));
  if (dns) filters.append(field('net-response','Bản tin',response));
  if (event) filters.append(field('net-source','Bộ phát hiện',detector),field('net-category','Nhóm',category),
    field('net-severity','Ưu tiên',severity),field('net-from','Từ giờ máy',from),field('net-to','Đến giờ máy',until));
  filters.append(field('net-sort','Sắp xếp',order), field('net-dir','Thứ tự',direction),
    el('button',{type:'submit',class:'button primary'},'Áp dụng'),
    button('Đặt lại',null,()=>{ for (const input of filters.querySelectorAll('input')) input.value='';
      for (const option of filters.querySelectorAll('select')) option.selectedIndex=0; bind(); reload(); },'ghost'));
  filters.addEventListener('submit',e=>{
    e.preventDefault();
    if (from.value && until.value && from.value > until.value) { legend.textContent='Thời gian bắt đầu phải trước thời gian kết thúc.'; return; }
    bind(); reload();
  });
  const content = el('div', {class:'panel net-panel'}, tabs, filters, el('div',{class:'net-legend'},legend),body);
  root.append(pageHeader('Phân tích mạng','Xem từng phiên theo thời gian ghi gói trên thiết bị thu.',[link('Phân tích file','analysis','scan')]),
    find,overview,content);
  loading(overview);
  return async () => {
    const version = revision;
    const jobs = await ctx.get('/api/analysis/jobs',{limit:200,session_list:true,q:sessionQuery});
    if (version !== revision) return;
    if (!session) {
      const pick = jobs.items.find(j=>['network','hybrid'].includes(j.analysis_mode))
        || jobs.items.find(j=>j.network_packets) || jobs.items[0];
      session = pick?.id || '';
    }
    const choices = jobs.items.map(j=>el('option',{value:j.id}, (j.name || j.filename) + ' / ' + shortId(j.id) + ' / ' + j.mode.toUpperCase()));
    if (session && !jobs.items.some(j=>j.id===session)) choices.unshift(el('option',{value:session},session));
    job.replaceChildren(...choices);
    job.value = session; job.disabled = !session;
    content.hidden = !session;
    if (!session) {
      lastSummary = ''; charts.clear();
      overview.replaceChildren(empty('Chưa có phiên phù hợp','Chọn PCAP hoặc PCAPNG có dữ liệu mạng, hoặc đổi từ khóa tìm kiếm.','layers'));
      return;
    }
    const url = '/api/jobs/' + encodeURIComponent(session) + '/network';
    const [snapshot, rows] = await Promise.all([ctx.get(url),ctx.get(url + '/' + tab,{...params,offset,limit})]);
    if (version !== revision) return;
    const data = snapshot.summary || {}, d = data.dns || {};
    const signature = JSON.stringify([session,snapshot.status,data]);
    if (signature !== lastSummary) {
      const selectedRank = overview.querySelector('.net-rank-wrap select')?.value;
      const auditOpen = overview.querySelector('details')?.open;
      charts.clear(); lastSummary = signature;
      const scope = el('div',{class:'actions'},status(snapshot.status),badge(modes[snapshot.mode] || snapshot.mode,'info'),
        link('Chi tiết phiên','analysis?job='+encodeURIComponent(session),null,'small ghost'));
      const main = el('div',{class:'panel-body'});
      if (data.packets) {
        main.append(networkSummary(data,dns),traffic(data,session,charts,dns));
        main.append(el('p',{class:'subtext'},dns
          ? 'Tỷ lệ trên phản hồi ghép cặp có mã. mDNS được đếm riêng. DoH và DoT mã hóa có thể không hiển thị truy vấn.'
          : ['IP nguồn ' + number(data.source_ips),'IP đích ' + number(data.destination_ips),'Trung bình ' + bytes(data.average_length),
            number(data.bits_per_second) + ' bit/s', 'Cảnh báo ' + alertSummary(data)].join(' / ')));
        if (data.cardinality_limited || data.topology_limited || d.cardinality_limited) main.append(notice('Đã đạt giới hạn theo dõi. Số địa chỉ hoặc danh sách xếp hạng có thể thiếu.', 'warn'));
        if (dns) main.append(link('Dấu hiệu bất thường DNS',route(session,'events',{category:'DNS'}),'alert','small ghost'));
      } else main.append(notice('Phiên này chưa có thống kê TCP/IP. CSV AWID và khung Wi-Fi mã hóa có thể thiếu lớp mạng.'));
      if (snapshot.error) main.prepend(notice(snapshot.error.message,'error'));
      if (data.ai && tab==='predictions') main.append(notice(data.ai.message,data.ai.ready?'':'warn'));
      if (snapshot.status !== 'complete') main.prepend(notice('Phiên chưa hoàn tất. Dữ liệu dưới đây chỉ là kết quả tạm.', 'warn'));
      const w = data.wireless;
      if (w && w.status !== 'not_applicable') {
        const scope = w.scope || {};
        const audit = el('details', {class:'section-gap',open:!data.packets || !!scope.device}, el('summary',{},'Bảo mật Wi-Fi và phạm vi giải mã'),
          el('div',{class:'net-totals'},side('Khung dữ liệu',number(w.data_frames)),side('Được bảo vệ',number(w.protected)),
            side('Đọc được',number(w.readable)),side('Chưa đọc được',number(w.unreadable)),side('Đã giải mã',number(w.decrypted)),
            side('Tỷ lệ trên khung bảo vệ',percent(w.success_rate))),
          el('p',{class:'subtext'},w.reason),scope.device ? detail('BSSID / thiết bị',scope.bssid + ' / ' + scope.device) : null);
        if (w.networks?.length) audit.append(table(['SSID','BSSID','Bảo mật','Cipher','AKM','PMF','Khuyến nghị'],
          w.networks.map(ap=>[ap.ssid||'Chưa rõ',ap.bssid,[ap.security,...(ap.authentication || [])].join(' '),ap.ciphers.join(', '),ap.akm.join(', '),ap.pmf,
            el('div',{class:'net-guidance'},ap.recommendations.join(' ') || '—')])));
        if (w.limited) audit.append(notice('Đã đạt giới hạn số BSSID theo dõi.', 'warn'));
        main.append(audit);
      }
      overview.replaceChildren(panel(dns ? 'Truy vấn và phản hồi' : 'Lưu lượng phiên',null,main,scope));
      const rank = overview.querySelector('.net-rank-wrap select');
      if (rank && selectedRank) { rank.value=selectedRank;rank.dispatchEvent(new Event('change')); }
      if (auditOpen != null && main.querySelector('details')) main.querySelector('details').open=auditOpen;
    }
    nav();
    if (offset && offset >= rows.total) { offset = 0; reload(); return; }
    const key = JSON.stringify([session,rows,offset]);
    if (key === lastRows) return;
    lastRows = key;
    const columns = tables[tab][1].split(' ');
    const subtitle = flow ? 'Mỗi hàng nối hai đầu IP theo gói đầu tiên quan sát được. Không suy ra liên kết vật lý.' :
      tab === 'links' ? 'Các cặp đầu cuối xuất hiện trong bản ghi. Không suy ra kết nối vật lý hoặc quyền sở hữu.' :
      tab === 'incidents' ? 'Sự kiện liên quan theo bằng chứng. Cần đối chiếu trước khi kết luận.' :
      tab === 'predictions' ? 'Chỉ có dự đoán khi mô hình mạng sẵn sàng và luồng đã đóng.' :
      event ? 'Chưa xác nhận tấn công. Chọn chi tiết để xem điều kiện, bằng chứng và khuyến nghị.' : '';
    legend.textContent = number(rows.total) + ' kết quả trong dữ liệu giữ lại. ' + subtitle;
    const grid = table(['',...columns.map(k=>labels[k])],rows.items.map(row=>[
      button('Chi tiết',null,()=>inspect(row,session,tab),'small ghost'), ...columns.map(k=>cell(row,k,session))]),
      {title:'Chưa có bản ghi phù hợp',description:'Kiểm tra bộ lọc, trạng thái phiên và phạm vi dữ liệu quan sát.'});
    body.replaceChildren(grid,pager({...rows,limit,offset},n=>{offset=n;reload();}));
  };
}
