import {post, ApiError} from '../api.js';
import {el, icon, pageHeader, button, link, panel, notice, badge, mode, status, detail, field, select, number, bytes, date, category, score, table, shortId, dialog, tableEditor, showError, toast} from '../ui.js';
import {records} from '../records.js';
import {Charts} from '../charts.js';

const stateNames = {idle:'Chưa có phiên', starting:'Đang chuẩn bị', verifying_network:'Đang xác minh gói mạng', verifying_80211:'Đang xác minh frame 802.11', running:'Đang giám sát', replaying:'Đang Replay', stopping:'Đang dừng', complete:'Hoàn tất', failed:'Thất bại', cancelled:'Đã hủy', blocked:'Chưa đủ điều kiện'};

export function mount(app, root, ctx) {
  let live = null, replay = null, capability = null, inventory = null, busy = false, selectedSource = null;
  let sourceVersion = '', detailOffset = 0, lastDetailJob = null;
  let networks = [], networkLoading = false, networkRequest = 0, targetRevision = 0, manualTarget = false, probeRevision = 0;
  ctx.cleanup(()=>{networkRequest++;probeRevision++;});
  const charts = new Charts(); ctx.cleanup(()=>charts.destroy());
  const errors = el('div', {role:'status'});
  const hardware = el('div'), liveState = el('div'), replayState = el('div'), results = el('div');
  const analysisMode = select([['auto','Wi-Fi, kết hợp khi đủ dữ liệu'], ['network','TCP/IP và DNS (Managed / Ethernet)'], ['wireless','Chỉ Wi-Fi 802.11']]);
  const managed = () => analysisMode.value === 'network';
  const blockers = () => (managed() ? capability?.network_blockers : capability?.blockers) || [];
  const interfaces = select([['','Chọn network interface…']]);
  const network = select([['','Đang đọc Wi-Fi đang kết nối…']]);
  const networkInfo = el('div', {role:'status', 'aria-live':'polite'});
  const bssid = el('input', {required:true, pattern:'(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}', placeholder:'aa:bb:cc:dd:ee:ff', maxLength:17});
  const frequency = el('input', {type:'number', min:2300, max:7125, step:1, placeholder:'Ví dụ 2412'});
  const duration = el('input', {type:'number', min:1, max:600, value:60, required:true});
  const monitor = el('input', {type:'checkbox', checked:true});
  const record = el('input', {type:'checkbox'}), authorized = el('input', {type:'checkbox'}), acknowledged = el('input', {type:'checkbox'});
  const networkRefresh = button('Đọc lại Wi-Fi','refresh',()=>action(async()=>{
    await readNetworks(true);
    if(selectConnectedInterface())await probeInterface();
  }),'small ghost');
  const start = el('button', {class:'button primary', type:'submit', disabled:true}, icon('radio'),'Bắt đầu giám sát');
  const stop = button('Dừng giám sát','stop',()=>action(async()=>{
    await post('/api/capture/stop',{session_id:live.session_id}); toast('Đã yêu cầu dừng. Chờ đóng tiến trình và khôi phục adapter.');
  }),'danger'); stop.disabled=true;
  function check(label, input) { return el('label',{class:'check-line'},input,el('span',{},label)); }
  const manualFields = el('details',{},el('summary',{},'BSSID và tần số — tùy chỉnh thủ công'),
    el('div',{class:'form-grid section-gap'},field('live-bssid','BSSID mạng được cấp phép',bssid,'Được tự điền khi chọn Wi-Fi ở trên. Chỉ sửa nếu bạn biết đúng BSSID cần giám sát.'),
      field('live-frequency','Tần số mong đợi (MHz, tùy chọn)',frequency,'Có thể để trống. Chỉ đối chiếu tần số thu được; không tự chuyển kênh.')));
  const form = el('form',{class:'form-stack'},
    field('live-mode','Chế độ phân tích',analysisMode),
    field('live-network','Wi-Fi cần giám sát',network,'Tự đọc mạng máy đang kết nối và điền BSSID. Không cần gõ mã hoặc chạy CMD.'),
    el('div',{class:'actions'},networkRefresh),networkInfo,
    field('live-interface','Thiết bị thu',interfaces,'Có thể chọn USB thu riêng, trong khi card khác vẫn kết nối mạng.'),
    field('live-duration','Thời lượng tối đa (giây)',duration,'60 giây = 1 phút. Có thể bấm Stop để dừng sớm.'),manualFields,
    check('Yêu cầu monitor mode từ Dumpcap',monitor),
    check('Lưu nguồn PCAP cho Replay (tối đa 64 MiB; tính trong quota capture 500 MiB)',record),
    check('Tôi được phép giám sát thụ động mạng đã chọn.',authorized),
    check('Tôi hiểu monitor mode có thể làm adapter mất kết nối Wi-Fi; đồng ý Start và khôi phục trạng thái khi dừng.',acknowledged),
    el('div',{class:'actions'},start,stop));
  const wirelessOnly = [network.parentElement,networkRefresh.parentElement,networkInfo,manualFields,monitor.parentElement,acknowledged.parentElement];
  analysisMode.addEventListener('change', () => {
    authorized.checked = acknowledged.checked = false;
    wirelessOnly.forEach(item=>{item.hidden=managed();});
    renderHardware(); syncButtons();
  });
  form.addEventListener('input', syncButtons);
  bssid.addEventListener('input',()=>{
    targetRevision++;manualTarget=true;network.value='';authorized.checked=false;
    networkInfo.replaceChildren(notice('Đang dùng BSSID nhập thủ công. Bạn cần được phép giám sát điểm phát này.'));
    syncButtons();
  });
  network.addEventListener('change',async()=>{
    manualTarget=false;targetRevision++;applyNetwork(networks.find(x=>networkKey(x)===network.value));
    if(selectConnectedInterface())await probeInterface();
  });
  form.addEventListener('submit',event=>{ event.preventDefault(); action(async()=>{
    await post('/api/capture/start',{interface_id:interfaces.value,analysis_mode:analysisMode.value,network_bssid:managed()?null:bssid.value,authorized:authorized.checked,
      monitor_mode_ack:!managed()&&acknowledged.checked,monitor_mode:!managed()&&monitor.checked,record_capture:record.checked,
      duration_seconds:Number(duration.value),frequency_mhz:!managed()&&frequency.value?Number(frequency.value):null});
    toast('Đã nhận yêu cầu giám sát. Chờ xác minh gói tin thực tế.');
  }); });
  interfaces.addEventListener('change',async()=>{
    authorized.checked=acknowledged.checked=false;await probeInterface();
  });
  function networkKey(item){return item.interface_guid+'|'+item.bssid;}
  function applyNetwork(item){
    const value=item?.bssid||'';
    if(bssid.value.toLowerCase()!==value){bssid.value=value;authorized.checked=false;frequency.value='';}
    networkInfo.replaceChildren(item?el('div',{class:'detail-list'},
      detail('Mạng đã chọn',item.ssid_encoding==='hex'?'SSID dạng byte: '+item.ssid:item.ssid),
      detail('BSSID tự điền',item.bssid)):
      notice('Chọn Wi-Fi trong danh sách để tự điền BSSID, hoặc mở phần nhập thủ công.','warn'));
    syncButtons();
  }
  function selectConnectedInterface(){
    if(interfaces.value||!inventory)return false;
    const item=networks.find(x=>networkKey(x)===network.value);
    const match=item&&inventory.items.find(x=>x.name.toLowerCase().includes('{'+item.interface_guid.toLowerCase()+'}'));
    if(!match)return false;
    interfaces.value=match.id;acknowledged.checked=false;return true;
  }
  async function readNetworks(force=false){
    const request=++networkRequest,revision=targetRevision;
    const old=networks.find(x=>networkKey(x)===network.value)?.interface_guid;
    networkLoading=true;syncButtons();
    try{
      const value=await ctx.get('/api/wifi/connection');
      if(request!==networkRequest)return;
      networks=value.items;
      network.replaceChildren(el('option',{value:''},networks.length?'Chọn Wi-Fi cần giám sát…':'Chưa có Wi-Fi để tự điền'),
        ...networks.map(x=>el('option',{value:networkKey(x)},(x.ssid_encoding==='hex'?'SSID dạng byte: '+x.ssid:x.ssid)+' · '+x.interface_description+' · '+x.bssid)));
      if(revision===targetRevision&&(!manualTarget||force)){
        manualTarget=false;targetRevision++;
        const selected=networks.find(x=>x.interface_guid===old)||(networks.length===1?networks[0]:null);
        network.value=selected?networkKey(selected):'';applyNetwork(selected);
      }else{
        network.value='';
      }
      if(!networks.length){
        if(!manualTarget)networkInfo.replaceChildren(notice(value.message,'warn',value.status));
        manualFields.open=true;
      }
    }catch(error){
      if(request!==networkRequest||error.name==='AbortError')return;
      if(revision===targetRevision&&!manualTarget){
        networks=[];network.replaceChildren(el('option',{value:''},'Chưa đọc được Wi-Fi'));
        applyNetwork(null);
        networkInfo.replaceChildren(notice('Chưa đọc được Wi-Fi: '+error.message+' Có thể thử lại hoặc nhập BSSID thủ công.','warn'));
      }
      manualFields.open=true;
    }finally{if(request===networkRequest){networkLoading=false;syncButtons();}}
  }
  async function probeInterface(){
    const request=++probeRevision,key=interfaces.value;
    capability=null;renderHardware();syncButtons();
    if(!key)return;
    try{
      const value=await ctx.get('/api/interfaces/'+key+'/capabilities');
      if(request===probeRevision&&interfaces.value===key){capability=value;renderHardware();syncButtons();}
    }catch(error){if(request===probeRevision&&error.name!=='AbortError')showError(errors,error);}
  }
  async function discover() {
    const previous=interfaces.value;
    const [listing]=await Promise.all([ctx.get('/api/interfaces',{refresh:true}),readNetworks()]);
    inventory=listing;
    interfaces.replaceChildren(el('option',{value:''},'Chọn network interface…'),...inventory.items.map(x=>el('option',{value:x.id},x.description)));
    interfaces.value=inventory.items.some(x=>x.id===previous)?previous:'';
    capability=null; renderHardware(); syncButtons();
    if(!previous)selectConnectedInterface();
    await probeInterface();
  }
  function renderHardware() {
    hardware.replaceChildren();
    if(!inventory){hardware.append(notice('Đang đọc interface và capture tools…'));return;}
    if(!inventory.items.length) hardware.append(notice(inventory.evidence?.error||'Không tìm thấy interface capture. Chưa có kết luận về khả năng card.','warn'));
    const driver=inventory.npcap;
    hardware.append(el('div',{class:'detail-list'},detail('Dumpcap',inventory.tools.dumpcap?'Đã tìm thấy':'Chưa tìm thấy'),
      detail('TShark',inventory.tools.tshark?'Đã tìm thấy':'Chưa tìm thấy'),
      detail('Npcap service',driver.applicable?(driver.service_running===true?'Đang chạy':driver.service_running===false?'Không chạy':'Chưa xác định'):'Không áp dụng trên nền tảng này'),
      detail('Raw 802.11 / Dot11Support',driver.dot11_support===true?'Đã bật':driver.dot11_support===false?'Đang tắt':'Chưa xác định')));
    if(capability){
      hardware.append(el('hr',{class:'panel-divider'}),el('div',{class:'detail-list'},
        detail('Monitor mode (báo cáo driver)',({supported:'Có hỗ trợ',unsupported_reported:'Hiện không báo hỗ trợ',unknown:'Chưa xác định'})[capability.monitor_mode]),
        detail('Chế độ hiện tại',capability.current_mode||'Chưa xác định'),
        detail('Link types ở chế độ hiện tại',capability.supported_link_types_current_mode.join(', ')||'Chưa xác định'),
        detail('Frame 802.11 thực thu','Chưa xác minh bằng chẩn đoán này')));
      for(const blocker of blockers())hardware.append(el('div',{class:'section-gap'},notice(blocker.message,'warn',blocker.code)));
      if(!managed()&&!blockers().length)hardware.append(el('div',{class:'section-gap'},notice('Thông tin khả năng chưa chứng minh thu được Wi-Fi. Cần Start và quan sát frame 802.11 thật.')));
      hardware.append(button('Xem bằng chứng chẩn đoán','info',()=>dialog('Chẩn đoán chỉ đọc','Không đổi adapter hay tự nâng quyền',el('pre',{class:'diagnostic-output'},JSON.stringify(capability,null,2))),'small ghost'));
    }
    if(!managed()&&driver.dot11_support===false)hardware.append(el('p',{class:'subtext section-gap'},'Cần người dùng cài/cấu hình lại Npcap với tùy chọn raw 802.11 bằng bước riêng được chấp thuận. Sau đó kiểm tra lại driver/card. Có thể dùng adapter phù hợp hoặc Linux tương thích; không bắt buộc máy ảo.'));
  }
  function syncButtons(){
    const active=live?.active||replay?.active;
    for(const input of [analysisMode,interfaces,bssid,frequency,duration,monitor,record,authorized,acknowledged,source,speed])input.disabled=busy||!!active;
    network.disabled=busy||!!active||networkLoading||!networks.length;
    networkRefresh.disabled=busy||!!active||networkLoading;
    bssid.disabled = frequency.disabled = managed() || busy || !!active;
    start.disabled=busy||!!active||!capability||blockers().length>0||!authorized.checked||!interfaces.value||
      (!managed()&&(networkLoading||!bssid.validity.valid||!acknowledged.checked));
    stop.disabled=busy||!live?.active||live.status==='stopping';
    replayStart.disabled=busy||!!active||!source.value;
    replayStop.disabled=busy||!replay?.active||replay.status==='stopping';
    sourceUpload.disabled=busy||!!active||!selectedSource||!!app.upload;
  }
  async function action(fn){
    if(busy)return;busy=true;syncButtons();errors.replaceChildren();
    try{await fn();await app.refresh();}catch(error){showError(errors,error);}finally{busy=false;syncButtons();}
  }
  const source=select([['','Chọn nguồn PCAP/PCAPNG đã lưu…']]);
  const speed=select([['0.25','0.25×'],['1','1× — nhịp gốc'],['2','2×'],['4','4×'],['8','8×'],['16','16×']],'1');
  const replayStart=el('button',{type:'submit',class:'button primary',disabled:true},icon('play'),'Start Replay');
  const replayStop=button('Stop Replay','stop',()=>action(async()=>{await post('/api/replay/stop',{session_id:replay.session_id});toast('Đã yêu cầu hủy Replay; kết quả chưa hoàn tất sẽ không vào lịch sử thành công.');}),'danger');
  replayStop.disabled=true;
  const replayForm=el('form',{class:'form-stack'},field('replay-source','Nguồn dữ liệu đã ghi',source),field('replay-speed','Tốc độ theo timestamp nguồn',speed),
    el('div',{class:'actions'},replayStart,replayStop));
  source.addEventListener('change',syncButtons);
  replayForm.addEventListener('submit',event=>{event.preventDefault();action(async()=>{await post('/api/replay/start',{source_id:source.value,speed:Number(speed.value),duration_seconds:600});toast('Đã nhận yêu cầu Replay. Đây không phải giám sát Live.');});});
  const input=el('input',{type:'file',accept:'.pcap,.pcapng',hidden:true,'aria-label':'Chọn nguồn Replay'});
  const chosen=el('span',{class:'subtext'},'Chưa chọn file');
  const sourceProgress=el('progress',{max:1,hidden:true,'aria-label':'Tiến độ tải nguồn Replay'});
  const sourceUpload=button('Lưu nguồn Replay','upload',()=>action(async()=>{
    sourceProgress.hidden=false;sourceProgress.value=0;
    try{const result=await app.uploadFile(selectedSource,value=>{if(value===null)sourceProgress.removeAttribute('value');else sourceProgress.value=value;},'/api/replay/sources');
      selectedSource=null;input.value='';chosen.textContent='Đã lưu '+result.filename;sourceVersion='';toast('Đã lưu nguồn. Mọi frame tiếp tục được kiểm tra khi Replay.');
    }finally{sourceProgress.hidden=true;}
  }),'small');sourceUpload.disabled=true;
  input.addEventListener('change',()=>{
    const file=input.files[0];selectedSource=null;
    if(file){if(!/\.(pcap|pcapng)$/i.test(file.name)||!file.size||file.size>64*1024*1024){showError(errors,new ApiError('Chọn PCAP/PCAPNG từ 1 byte tới 64 MiB.','file_type'));}else selectedSource=file;}
    chosen.textContent=selectedSource?selectedSource.name+' · '+bytes(selectedSource.size):'Chưa chọn file hợp lệ';syncButtons();
  });
  const sourceTable=el('div');
  const sources=tableEditor(ctx,'/api/replay/sources','nguồn Replay',()=>{sourceVersion='';app.refresh();});
  const uploadBox=el('div',{class:'form-stack section-gap'},notice('Upload file capture thực đã có hoặc chủ động bật lưu PCAP khi Live. Nguồn người dùng cung cấp không được xem là đã xác minh độc lập. Không có file mẫu được tạo sẵn.'),
    el('div',{class:'actions'},button('Chọn file capture','file',()=>input.click(),'small ghost'),input,sourceUpload),chosen,sourceProgress,sourceTable);
  const chartCanvas=el('canvas',{'aria-label':'Packet rate quan sát theo thời gian',role:'img'}),chartEmpty=el('p',{class:'subtext'},'Chưa có tốc độ gói từ phiên đang hoạt động.');
  const chartScope=badge('Chưa có phiên','info');
  const points=[];let rateKey='',chartSession='',chartMode='';
  root.append(pageHeader('Giám sát mạng','Giám sát thụ động được cấp phép và Replay theo dữ liệu nguồn.',[button('Nhận diện lại interface','refresh',()=>action(discover))]),errors,
    el('div',{class:'grid-even'},panel('Giám sát trực tiếp','Chỉ thu trên thiết bị được cấp phép. Monitor Mode có thể làm mất kết nối.',el('div',{class:'panel-body'},form)),
      panel('Thiết bị & khả năng thu thập','Chỉ đọc; raw link type và frame thực được xác minh riêng',el('div',{class:'panel-body'},hardware))),
    el('div',{class:'grid-even'},panel('Trạng thái Live','Tốc độ tính trên phạm vi đã chọn',el('div',{class:'panel-body'},liveState)),
      panel('Replay Mode','Phát lại file theo nhịp timestamp, luôn mang nhãn REPLAY',el('div',{class:'panel-body'},replayForm,uploadBox,replayState))),
    panel('Packet rate','Giá trị quan sát từ phiên Live/Replay, tối đa 300 điểm',el('div',{class:'panel-body'},chartScope,chartEmpty,el('div',{class:'chart-wrap section-gap'},chartCanvas))),
    el('div',{class:'section-gap'},results));
  function renderState(state,target){
    const tone=state.status==='failed'||state.status==='blocked'?'bad':state.active?'info':state.status==='complete'?'good':'';
    target.replaceChildren(el('div',{class:'actions section-gap'},mode(state.mode),badge(stateNames[state.status]||state.status,tone)),
      el('div',{class:'detail-list section-gap'},detail('Packet rate',state.packet_rate===null?'—':number(Number(state.packet_rate.toFixed(2)))+' gói/s'),
        detail(state.mode==='live'?'BSSID phiên':'File nguồn phiên',state.mode==='live'?state.options?.network_bssid||'—':state.source?.filename||'—'),
        detail('Mẫu đã xử lý',number(state.processed_samples)),detail(state.options?.analysis_mode==='network'?'TCP/IP Live':'802.11 Live',state.mode==='replay'?'Không áp dụng cho Replay':state.capture_verified?'Đã xác minh gói phù hợp':'Chưa xác minh'),
        detail('Gói rơi tại queue',number(state.dropped_packets)),detail('Gói rơi tại driver/kernel','Chưa đo được')));
    if(state.last_prediction)target.append(el('div',{class:'section-gap'},el('h3',{},'Dự đoán gần nhất'),el('div',{class:'actions section-gap'},category(state.last_prediction),score(state.last_prediction.prediction_score),status(state.last_prediction.status)),
      el('p',{class:'subtext section-gap'},'Score chưa hiệu chỉnh · '+(state.active?'Kết quả tạm của phiên đang chạy':'Kết quả phiên đã kết thúc'))));
    const captureError=state.capture_error||state.summary?.capture_error;
    if(captureError && captureError.code!==state.error?.code)target.append(el('div',{class:'section-gap'},notice('Lỗi khi thu gói: '+captureError.message,'error',captureError.code)));
    if(state.error)target.append(el('div',{class:'section-gap'},notice(state.error.message,'error',state.error.code)));
    if(state.queue)target.append(el('p',{class:'subtext section-gap'},'Queue: '+number(state.queue.items)+' / '+number(state.queue.item_limit)+' gói · '+bytes(state.queue.bytes)+' / '+bytes(state.queue.byte_limit)));
    if(state.latency){
      const measured=state.latency.persisted_result;
      target.append(el('div',{class:'detail-list section-gap'},detail('Độ trễ xử lý trung bình',number(measured.mean_ms)+' ms'),
        detail('P95 mẫu gần nhất',number(measured.recent_p95_ms)+' ms · '+number(measured.recent_samples)+' mẫu')),
        el('p',{class:'subtext section-gap'},state.mode==='live'?'Từ record hoàn chỉnh vào pipe đến lưu kết quả; chưa gồm driver/radio và cửa sổ gom cảnh báo.':'Từ lúc scheduler phát frame đến lưu kết quả; không phải độ trễ Live.'));
    }
    if(state.adapter_restoration){
      const descriptions={prior_mode_confirmed:'Đã xác nhận mode ban đầu',restored:'Đã khôi phục mode ban đầu',
        manual_restore_required:'Cần khôi phục thủ công',manual_verification_required:'Cần kiểm tra thủ công',
        not_activated:'Chưa khởi động capture; không đổi mode',not_requested:'Không yêu cầu đổi mode'};
      target.append(el('p',{class:'subtext section-gap'},'Khôi phục adapter: '+(descriptions[state.adapter_restoration.status]||state.adapter_restoration.status)));
    }
    if(state.session_id)target.append(link('Xem mạng và DNS','network?job='+state.session_id,'activity','small'),link('Xem phiên & lịch sử','analysis?job='+state.session_id,'history','small ghost'));
  }
  let discovered=false;
  return async()=>{
    const data=await Promise.all([ctx.get('/api/capture/status'),ctx.get('/api/replay/status'),ctx.get('/api/replay/sources',{limit:64})]);
    [live,replay]=data;
    root.dataset.captureActive = String(live.status === 'running' && live.capture_verified === true);
    if(!discovered){await discover();discovered=true;}
    renderState(live,liveState);renderState(replay,replayState);
    const version=JSON.stringify(data[2].items.map(x=>x.id));
    if(version!==sourceVersion){
      const old=source.value;source.replaceChildren(el('option',{value:''},'Chọn nguồn PCAP/PCAPNG đã lưu…'),...data[2].items.map(x=>el('option',{value:x.id},x.filename+' · '+bytes(x.bytes))));
      source.value=data[2].items.some(x=>x.id===old)?old:'';sourceVersion=version;
      sources(sourceTable,data[2],['Nguồn','Xuất xứ','Dung lượng'],
        data[2].items.map(x=>[x.filename,x.provenance==='application_live_capture'?'Ứng dụng thu Live':'File do người dùng cung cấp',bytes(x.bytes)]),
        {title:'Chưa có nguồn Replay',description:'Lưu capture đã có hoặc bật ghi nguồn khi Live.'});
    }
    syncButtons();
    const active=live.active?live:replay.active?replay:null;
    if(chartSession && ![live.session_id,replay.session_id].includes(chartSession)){
      points.length=0;charts.clear();chartSession=chartMode=rateKey='';chartEmpty.hidden=false;
      chartEmpty.textContent='Chưa có dữ liệu lưu lượng.';
    }
    if(active && chartSession!==active.session_id){points.length=0;charts.clear();chartSession=active.session_id;chartMode=active.mode;rateKey='';chartEmpty.hidden=false;chartEmpty.textContent='Đang chờ packet rate của phiên '+active.mode.toUpperCase()+'.';}
    chartScope.textContent=active?active.mode.toUpperCase()+' · '+shortId(active.session_id)+' · Đang hoạt động':chartSession?chartMode.toUpperCase()+' · '+shortId(chartSession)+' · Phiên đã kết thúc':'Chưa có phiên';
    if(active&&Number.isFinite(active.packet_rate)&&active.rate_sampled_at&&rateKey!==active.session_id+active.rate_sampled_at){
      rateKey=active.session_id+active.rate_sampled_at;points.push({time:active.rate_sampled_at,rate:active.packet_rate,mode:active.mode});if(points.length>300)points.shift();
      chartEmpty.hidden=true;charts.create(chartCanvas,'line',{labels:points.map(x=>date(x.time,true)),datasets:[{label:active.mode.toUpperCase()+' gói/s',data:points.map(x=>x.rate),borderColor:'#46d5ec',borderWidth:2,pointRadius:0,tension:.15}]});
    }
    const shown=active||(live.session_id&&(!replay.session_id||live.started_at>replay.started_at)?live:replay.session_id?replay:null);
    if(shown){
      if(lastDetailJob!==shown.session_id){detailOffset=0;lastDetailJob=shown.session_id;}
    if (shown.options?.analysis_mode === 'network' || shown.summary?.analysis_mode === 'network') {
      results.replaceChildren(panel('Dữ liệu mạng', 'Gói, luồng và các dấu hiệu quan sát được trong phiên.',
        el('div',{class:'panel-body'},link('Mở phiên mạng','network?job='+shown.session_id,'activity','primary'))));
      return;
    }
    const rows=await ctx.get('/api/detections',{job_id:shown.session_id,include_provisional:shown.active,limit:Math.min(100,app.settings?.page_size||50),offset:detailOffset});
      results.replaceChildren(panel('Kết quả '+shown.mode.toUpperCase(),shown.active?'Kết quả tạm; chỉ phiên hoàn tất mới vào lịch sử và được lập review alert.':'Chi tiết còn được giữ của phiên đã kết thúc.',records(rows,next=>{detailOffset=next;app.refresh();},()=>app.refresh(),true)));
      const events=await ctx.get('/api/alerts',{job_id:shown.session_id,limit:5});
      results.prepend(panel('Sự kiện '+shown.mode.toUpperCase(),'Theo phiên hiện tại; đang chạy là bằng chứng tạm',table(['Sự kiện','Mẫu','Ưu tiên','Bằng chứng'],events.items.map(event=>[
        el('a',{class:'text-button',href:'#/alerts?alert='+event.id},event.title),number(event.sample_count),badge(event.severity,event.severity==='high'?'bad':'warn'),
        badge(({valid:'Phiên hoàn tất',provisional:'Tạm thời',invalidated:'Mất hiệu lực'})[event.evidence_status])]),
        {title:'Chưa có sự kiện đủ điều kiện',description:'Dự đoán đơn lẻ hoặc thiếu độ tin cậy không tự tạo cảnh báo.'})));
      if(shown.active && shown.processed_samples>shown.retained_rows)results.append(notice('Đang giữ '+number(shown.retained_rows)+' / '+number(shown.processed_samples)+' chi tiết. Tổng đếm vẫn tiếp tục khi chạm giới hạn lưu.','warn'));
    }else results.replaceChildren(notice('Chưa có phiên Live hoặc Replay. Giao diện không tạo gói tin, số liệu hoặc kết quả AI mẫu.'));
  };
}
