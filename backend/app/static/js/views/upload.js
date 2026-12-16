import {post, patch, request, ApiError} from '../api.js';
import {el, icon, badge, table, number, field, button, link, select, bytes, percent, notice, showError, toast, dialog, closeDialog} from '../ui.js';

export function rename(job, app, ctx) {
  const name = el('input',{required:true,maxLength:100,value:job.name || job.filename});
  const form = el('form',{id:'rename-job'},field('new-name','Tên phiên',name));
  const errors = el('div');
  const save = el('button',{class:'button primary',type:'submit',form:form.id},'Lưu tên');
  form.addEventListener('submit',async e=>{
    e.preventDefault(); save.disabled = true;
    try {
      await patch('/api/analysis/jobs/' + job.id, {name:name.value.trim()},ctx.signal);
      closeDialog(); app.refresh();
    } catch (error) { showError(errors,error); } finally { save.disabled=false; }
  });
  dialog('Đổi tên phiên','Giữ nguyên tên file gốc.',el('div',{},form,errors),[button('Hủy',null,closeDialog),save]);
}

const unsupported = 'Định dạng không được hỗ trợ. Vui lòng chọn file CSV, PCAP hoặc PCAPNG.';
const previewPath = id => '/api/analysis/preview/' + id;
const count = value => value == null ? 'Chưa xác định' : number(value);
const isCSV = file => /\.csv$/i.test(file.name);
const isCapture = file => /\.pcap(ng)?$/i.test(file.name);

function featureDetails(preview) {
  const technical = value => el('span',{class:'mono'},value ?? '—');
  const rows = preview.features.map(feature => [
    technical(feature.name), el('div',{},technical(feature.awid_field),
      feature.tshark_field && feature.tshark_field !== feature.awid_field
        ? el('div',{class:'cell-secondary mono'},feature.tshark_field) : null),
    feature.meaning || 'Chưa xác định', technical(feature.source), percent(feature.coverage,2), feature.status
  ]);
  dialog('Chi tiết đặc trưng',preview.filename,
    el('div',{class:'feature-preview'},
      el('p',{class:'subtext'},'Theo thứ tự đầu vào LightGBM. Tỷ lệ có dữ liệu tính trên ' +
        count(preview.checked_samples) + ' mẫu Wi-Fi đã kiểm tra. Dấu — chỉ thông tin chưa xác định hoặc không áp dụng.'),
      table(['Đặc trưng','Trường AWID / TShark','Ý nghĩa','Cột nguồn','Có dữ liệu','Trạng thái'],rows)),
    [button('Đóng',null,closeDialog)]);
}

function previewRow(file, result) {
  const card = el('section',{class:'file-preview'},
    el('div',{class:'preview-title'},el('strong',{},file.name),badge(result.status,
      result.status === 'Tương thích' ? 'good' : result.can_start ? 'warn' : 'bad')),
    el('p',{class:'subtext'},[bytes(file.size),result.format].filter(Boolean).join(' · ')));
  if (result.reason) card.append(el('p',{class:'preview-reason'},result.reason));
  if (result.checked_rows != null || result.column_count != null || result.total_rows != null) {
    const unit = isCSV(file) ? 'dòng' : 'gói';
    const values = [
      ['Tổng số ' + unit, count(result.total_rows)],
      ...(isCSV(file) ? [['Số cột',count(result.column_count)]] : []),
      ['Nhãn gốc',result.has_labels == null ? 'Chưa xác định' : result.has_labels ? 'Có' : 'Không']
    ];
    if (result.mapped_count != null) values.push(
      ['Đã ánh xạ',number(result.mapped_count) + '/75'],
      ['Thiếu trường',count(result.missing_count)],
      ['Ô có giá trị',percent(result.coverage,2)],
      ['Mẫu thiếu dữ liệu',count(result.insufficient_samples)]);
    card.append(el('dl',{class:'preview-facts'},values.map(([label,value])=>
      el('div',{},el('dt',{},label),el('dd',{},value)))));
    if (result.checked_rows != null) card.append(
      el('p',{class:'subtext'},'Đã kiểm tra ' + number(result.checked_rows) + ' ' + unit +
        (result.checked_samples != null && result.checked_samples !== result.checked_rows
          ? ' (' + number(result.checked_samples) + ' mẫu Wi-Fi)' : '') +
        (result.complete_scan ? ' trên toàn file.' : ' đầu tiên.')));
  }
  for (const warning of result.warnings || []) card.append(el('p',{class:'preview-warning'},warning));
  const extras = [];
  if (result.link_types?.length) extras.push(el('details',{},el('summary',{},'Thông tin bản ghi'),
    el('p',{class:'mono'},'Link type '+result.link_types.join(', ')+' · TShark '+(result.tshark_version || '—'))));
  for (const [name, columns] of [['Trường thiếu',result.missing_features],['Cột bỏ qua',result.ignored_columns]]) {
    if (columns?.length) extras.push(el('details',{},el('summary',{},name + ' (' + number(columns.length) + ')'),
      el('p',{class:'mono'},columns.join(', '))));
  }
  if (extras.length) card.append(el('div',{class:'preview-columns'},extras));
  if (result.features?.length) card.append(button('Xem chi tiết đặc trưng','layers',()=>featureDetails(result),'small'));
  return card;
}

export function batchUpload(app, ctx, target, review, errors) {
  let batch = null, limits;
  const input = el('input',{id:'analysis-file',type:'file',accept:'.csv,.pcap,.pcapng',multiple:true,hidden:true});
  const dropzone = el('button',{class:'dropzone',type:'button',id:'file-dropzone',onclick:()=>input.click()},
    icon('upload'),el('strong',{},'Kéo thả file vào đây hoặc nhấn để chọn'),
    el('span',{},'Định dạng hỗ trợ: CSV, PCAP, PCAPNG'));
  const mode = select([['auto','Tự nhận diện'],['network','Chỉ phân tích mạng'],['wireless','Chỉ Wi-Fi (AWID 2)']]);
  const modeField = field('analysis-mode','Phân tích capture',mode,'Tự nhận diện kết hợp hai nhánh khi có đủ dữ liệu.');
  const previews = el('div',{id:'file-previews','aria-live':'polite',role:'region','aria-label':'Kết quả kiểm tra file'});
  const instruction = el('p',{class:'subtext preview-instructions'},
    'Chọn file để kiểm tra cấu trúc, nhãn và độ phủ đặc trưng. Bước này chưa chạy mô hình và chưa tạo phiên.');
  const limitText = el('p',{class:'subtext'});
  const progress = el('progress',{max:1,'aria-label':'Tiến độ kiểm tra và xử lý file'});
  const progressText = el('span',{class:'subtext',role:'status'});
  const abort = button('Hủy','close',cancel,'small ghost');
  const uploadProgress = el('div',{class:'progress-block',hidden:true},
    el('div',{class:'progress-label'},progressText,abort),progress);
  const submit = button('Bắt đầu phân tích','scan',start,'primary');
  const clear = button('Bỏ chọn',null,()=>choose([]),'small ghost');
  const retry = button('Kiểm tra lại','refresh',()=>choose(batch.files),'small ghost');
  const bssid=el('input',{maxLength:17,autoComplete:'off'}), device=el('input',{maxLength:17,autoComplete:'off'});
  const tk=el('input',{type:'password',maxLength:64,autocomplete:'new-password',spellcheck:false});
  const authorized=el('input',{type:'checkbox'});
  const decrypt=el('details',{class:'section-gap'},el('summary',{},'Dùng khóa phiên Wi-Fi đã được cấp phép'),
    el('div',{class:'form-stack section-gap'},notice('Chỉ áp dụng cho một capture Wi-Fi trên Linux. Nhập TK của phiên, không nhập mật khẩu. Ứng dụng chỉ phân tích metadata.'),
      field('tk-ap','BSSID',bssid),field('tk-device','MAC thiết bị',device),field('tk','Khóa TK dạng hex (32 hoặc 64 ký tự)',tk),
      el('label',{class:'check-line'},authorized,'Tôi được phép sử dụng khóa này cho phiên đã chọn.')));
  const forget=()=>{tk.value='';authorized.checked=false;};
  decrypt.addEventListener('toggle',()=>{if (!decrypt.open) forget();});
  function sync() {
    const busy = !!batch?.starting, checking = !!batch?.checking;
    const valid = !!batch && batch.items.length === batch.files.length && batch.items.every(item=>item.ready);
    abort.disabled = !!batch?.cancelled;
    uploadProgress.hidden = !busy && !checking;
    instruction.hidden = !!batch || errors.hasChildNodes();
    clear.hidden = !batch || checking || busy;
    retry.hidden = !batch || checking || busy || valid;
    dropzone.disabled = input.disabled = mode.disabled = busy;
    submit.disabled = busy || checking || !valid || app.health?.status === 'degraded';
    modeField.hidden = !batch?.files.some(isCapture);
    decrypt.hidden = batch?.files.length !== 1 || modeField.hidden || mode.value !== 'auto' || !valid;
    if (decrypt.hidden) {decrypt.open = false;forget();}
    for (const control of [bssid,device,tk,authorized]) control.disabled = busy;
  }

  // The server owns one bounded snapshot per file. A stale response cannot update a later selection.
  function release(item) {
    clearTimeout(item.timer);
    if (!item.id) return;
    request(previewPath(item.id),{method:'DELETE',keepalive:true}).catch(()=>{
      if (!ctx.signal.aborted) toast('Chưa xác nhận dọn file tạm. Bản xem trước sẽ tự hết hạn.','warn');
    });
    item.id = null;
  }
  function reset() {
    const previous = batch;
    batch = null;
    if (previous?.checking) app.upload?.abort();
    previous?.items.forEach(release);
    forget();
    previews.replaceChildren();
    sync();
  }
  ctx.cleanup(reset);

  function cancel() {
    if (!batch?.starting) { errors.replaceChildren(); reset(); return; }
    batch.cancelled = true;
    sync();
    progressText.textContent = 'Đang gửi yêu cầu hủy…';
    if (batch.job) cancelJob(batch.job);
  }
  async function cancelJob(id) {
    try { await post('/api/analysis/jobs/'+id+'/cancel'); app.refresh(); }
    catch (error) { showError(errors,error); }
  }

  function choose(items) {
    if (batch?.starting) return;
    const files = Array.from(items);
    input.value = '';
    errors.replaceChildren();
    reset();
    if (!files.length) return;
    batch = {files, items:[], checking:true};
    progress.removeAttribute('value');
    progressText.textContent = 'Đang lấy giới hạn dung lượng…';
    sync();
    if (limits) inspect(batch);
  }
  input.addEventListener('change',()=>choose(input.files));
  mode.addEventListener('change',()=>{ if (batch) choose(batch.files); });
  for (const event of ['dragenter','dragover']) dropzone.addEventListener(event,e=>{e.preventDefault();dropzone.classList.add('drag-over');});
  dropzone.addEventListener('dragleave',()=>dropzone.classList.remove('drag-over'));
  dropzone.addEventListener('drop',e=>{e.preventDefault();dropzone.classList.remove('drag-over');choose(e.dataTransfer.files);});

  async function inspect(current) {
    for (const [index,file] of current.files.entries()) {
      const item = {file};
      current.items.push(item);
      const prefix = (index+1)+'/'+current.files.length+' · '+file.name+' · ';
      const update = fraction => {
        if (batch !== current) return;
        if (fraction == null || fraction === 1) progress.removeAttribute('value'); else progress.value=fraction;
        progressText.textContent = prefix+(fraction===1 ? 'Đang kiểm tra dữ liệu…' : 'Đang tải ' + percent(fraction,0));
      };
      let result;
      try {
        if (!isCSV(file) && !isCapture(file)) throw new ApiError(unsupported,'file_type');
        if (!file.size) throw new ApiError('File trống. Chọn file chứa dữ liệu.','empty_file');
        const cap = isCSV(file) ? limits.csv_upload_bytes : limits.capture_upload_bytes;
        if (file.size > cap) throw new ApiError('File vượt giới hạn ' + bytes(cap) + '. Hãy chọn file nhỏ hơn.','upload_limit');
        item.id = crypto.randomUUID();
        update(0);
        result = await app.uploadFile(file,update,previewPath(item.id),isCSV(file) ? 'auto' : mode.value);
        if (batch !== current) return;
        item.ready = result.can_start;
        if (!item.ready) item.id = null; // A rejected upload has already been discarded.
        if (item.ready && result.expires_in) item.timer = setTimeout(()=>{
          if (batch !== current || current.starting) return;
          item.ready = false;
          release(item);
          errors.replaceChildren(notice('Bản xem trước đã hết hạn. Kiểm tra lại trước khi phân tích.','warn'));
          sync();
        },result.expires_in * 1000);
      } catch (error) {
        if (batch !== current) return;
        result = {status:error.status >= 500 || ['network_error','upload_timeout'].includes(error.code)
          ? 'Không đủ thông tin' : 'Không tương thích', reason:error.message};
      }
      if (!item.ready) release(item);
      const row = previewRow(file,result);
      if (!item.ready && current.files.length>1) row.append(button('Bỏ file này',null,
        ()=>choose(current.files.filter(candidate=>candidate!==file)),'small ghost'));
      previews.append(row);
    }
    current.checking = false;
    sync();
  }

  async function issueToken() {
    const validMac = v=>/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(v);
    if (!authorized.checked || !validMac(bssid.value.trim()) || !validMac(device.value.trim()) || !/^(?:[a-f0-9]{32}|[a-f0-9]{64})$/i.test(tk.value)) {
      forget();throw new ApiError('Kiểm tra xác nhận cấp phép, địa chỉ MAC và độ dài khóa TK.','validation_error');
    }
    const issued = post('/api/network/keys',{key_type:'tk',key:tk.value,authorized:true,bssid:bssid.value.trim(),device:device.value.trim()},ctx.signal);
    forget();
    try { return (await issued).token; }
    catch {throw new ApiError('Không thể tiếp nhận khóa phiên. Kiểm tra nền tảng và phạm vi đã chọn.','validation_error');}
  }

  async function start() {
    if (submit.disabled || !batch) return;
    const current = batch;
    current.starting = true;
    errors.replaceChildren();
    progress.removeAttribute('value');
    progressText.textContent = 'Đang xác minh bản xem trước…';
    sync();
    const total = current.items.length;
    let last;
    try {
      for (const [index,item] of current.items.entries()) {
        if (current.cancelled || current !== batch) return;
        const prefix = (index+1)+'/'+total+' · '+item.file.name+' · ';
        progressText.textContent = prefix+'Đang xác minh file…';
        progress.removeAttribute('value');
        try {
          // Ask the browser to revalidate its File snapshot without loading the file into memory.
          // The server independently verifies the hash of the frozen upload before handoff.
          try { await item.file.slice(-1).arrayBuffer(); }
          catch { throw new ApiError('File nguồn đã thay đổi hoặc không còn đọc được. Hãy chọn lại file.','input_changed'); }
          if (current.cancelled || current !== batch) return;
          const token = decrypt.open && !decrypt.hidden ? await issueToken() : null;
          if (current.cancelled || current !== batch) return;
          const result = await request(previewPath(item.id)+'/start',{
            method:'POST',headers:token ? {'X-Session-Token':token} : {},timeout:150000
          });
          clearTimeout(item.timer);
          item.id = null;
          last = result.id;
          if (current.cancelled) { await cancelJob(last); return; }
          if (current !== batch || total===1) return;
          current.job = last;
          errors.append(link(item.file.name,'analysis?job='+last,null,'small ghost'));
          let job;
          do {
            await new Promise(resolve=>setTimeout(resolve,650));
            if (current.cancelled || current !== batch) return;
            job = await ctx.get(result.job_url);
            const fraction = job.progress?.fraction;
            progressText.textContent = prefix+(job.status==='queued' ? 'Đang chờ' : 'Đang phân tích ' + percent(fraction,0));
            if (fraction != null) progress.value = fraction;
          } while (['queued','running'].includes(job.status));
          if (job.error) errors.append(notice(item.file.name+' — '+job.error.message,'error'));
        } catch (error) {
          if (ctx.signal.aborted) return;
          if (error.code === 'validation_error' && total===1 && !current.cancelled) {
            current.starting = false;
            showError(errors,error);
            sync();
            return;
          }
          errors.append(notice(error.message,'error',item.file.name));
        } finally { current.job = null; }
      }
    } finally {
      if (current === batch && current.starting) {
        reset();
        if (total===1 && last && !current.cancelled) location.hash='#/analysis?job='+last;
        else app.refresh();
      }
    }
  }

  target.classList.add('analysis-input');
  target.append(dropzone,input,limitText,modeField,decrypt);
  review.classList.add('analysis-review');
  review.append(instruction,uploadProgress,previews,errors,
    el('div',{class:'upload-actions'},el('div',{class:'actions'},clear,retry),submit));
  sync();
  return value => {
    const initial = !limits;
    limits=value;
    limitText.textContent='Mỗi file CSV tối đa '+bytes(limits.csv_upload_bytes)+'. PCAP và PCAPNG tối đa '+bytes(limits.capture_upload_bytes)+'.';
    sync();
    if (initial && batch?.checking) inspect(batch);
  };
}
