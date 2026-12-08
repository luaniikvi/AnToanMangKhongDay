import {patch} from '../api.js';
import {el, pageHeader, button, link, panel, field, select, notice, status, mode, category, score, table, pager, date, number, percent, iconButton, dialog, closeDialog, showError, toast, detail, badge} from '../ui.js';

const validity = value => badge(({provisional:'Bằng chứng tạm',valid:'Phiên hoàn tất',invalidated:'Mất hiệu lực'})[value] || value, value==='valid'?'good':'warn');
const priority = value => badge(({low:'Thấp',medium:'Trung bình',high:'Cao'})[value], ({low:'',medium:'warn',high:'bad'})[value]);

export function mount(app, root, ctx) {
  let params = {}; let offset = 0; let revision = 0; let initialOpened = false;
  const state = select([['','Tất cả trạng thái'],['open','Mở'],['investigating','Đang điều tra'],['resolved','Đã giải quyết']]);
  const severity = select([['','Tất cả mức ưu tiên'],['low','Thấp'],['medium','Trung bình'],['high','Cao']]);
  const group = select([['','Tất cả nhóm'],['1','Flooding'],['2','Impersonation'],['3','Injection']]);
  const source = select([['','Tất cả nguồn'],['offline','Offline'],['replay','Replay'],['live','Live']]);
  const origin = select([['','Tất cả cách tạo'],['automatic_policy','Policy tự tổng hợp'],['manual_review','Review thủ công']]);
  const evidence = select([['','Mọi trạng thái bằng chứng'],['provisional','Bằng chứng tạm'],['valid','Phiên hoàn tất'],['invalidated','Mất hiệu lực']]);
  const search = el('input',{type:'search',maxLength:128,placeholder:'Nhóm, tiêu đề, ghi chú, file hoặc ID'});
  const from = el('input',{type:'datetime-local'}), to = el('input',{type:'datetime-local'});
  const errors = el('div'); const dataArea = el('div');
  const form = el('form',{class:'filters'},field('alert-query','Tìm kiếm',search),field('alert-status','Trạng thái',state),
    field('alert-severity','Ưu tiên',severity),field('alert-category','Nhóm dự đoán',group),field('alert-mode','Nguồn',source),
    field('alert-origin','Cách tạo',origin),field('alert-evidence','Bằng chứng',evidence),
    field('alert-from','Cập nhật từ',from),field('alert-to','Cập nhật đến',to),
    el('button',{type:'submit',class:'button primary'},'Lọc cảnh báo'),
    button('Đặt lại',null,()=>{form.reset();params={};offset=0;revision++;errors.replaceChildren();app.refresh();},'ghost'));
  form.addEventListener('submit',event=>{
    event.preventDefault();errors.replaceChildren();
    if(from.value && to.value && new Date(from.value)>new Date(to.value)){errors.append(notice('Thời gian bắt đầu phải trước thời gian kết thúc.','error'));return;}
    params={status:state.value,severity:severity.value,class_id:group.value,mode:source.value,origin:origin.value,
      evidence_status:evidence.value,q:search.value,from_time:from.value?new Date(from.value).toISOString():'',to_time:to.value?new Date(to.value).toISOString():''};
    offset=0;revision++;app.refresh();
  });
  root.append(pageHeader('Cảnh báo an ninh','Tổng hợp dự đoán bất thường thành sự kiện có bằng chứng.',[link('Xem lịch sử','history','history')]),
    el('div',{class:'page-notice'},notice('Ưu tiên phục vụ xem xét, không xác nhận tấn công. Live, Replay và Offline tách riêng. Sự kiện đang chạy là tạm thời; lỗi/hủy phiên làm bằng chứng mất hiệu lực.')),
    panel('Danh sách cảnh báo','Tự tổng hợp có ngưỡng, chống trùng lặp và giữ trạng thái review',el('div',{},form,errors,dataArea)));

  async function openAlert(row) {
    let value;
    try { value=await ctx.get('/api/alerts/'+row.id); }
    catch(error){showError(errors,error);return;}
    const errorsBox=el('div');
    const note=el('textarea',{required:true,maxLength:1000,value:value.note});
    const options=[['open','Mở'],['investigating','Đang điều tra'],['resolved','Đã giải quyết']].filter(([name])=>value.status!=='resolved'||name!=='investigating');
    const nextState=select(options,value.status);
    const nextSeverity=select([['low','Thấp'],['medium','Trung bình'],['high','Cao']],value.severity);
    const usePolicy=el('input',{type:'checkbox'});
    usePolicy.addEventListener('change',()=>{nextSeverity.disabled=usePolicy.checked;});
    const policy=value.evidence.policy;
    const facts=el('div',{class:'detail-list'},detail('Số mẫu đủ điều kiện',number(value.sample_count)),
      detail('Dòng / frame nguồn',number(value.first_source_row)+' - '+number(value.last_source_row)),
      detail('Score trung bình chưa hiệu chỉnh',score(value.prediction_score)),
      detail('Ưu tiên từ policy',({low:'Thấp',medium:'Trung bình',high:'Cao'})[value.policy_severity]),
      detail('Cơ sở cửa sổ',({source_time:'Timestamp nguồn',source_rows:'Số dòng CSV',single_prediction:'Một dự đoán'})[value.basis]||value.basis),
      detail('Mẫu cao nhất trong cửa sổ',number(value.evidence.peak_window_count)),
      detail('Độ phủ trung bình đủ điều kiện',value.evidence.coverage_sum===undefined?'—':percent(value.evidence.coverage_sum/value.sample_count)),
      detail('Quan sát cuối',date(value.last_observed_at)),detail('Phiên nguồn',value.filename));
    if(policy)facts.append(detail('Ngưỡng policy',`${policy.minimum_samples} mẫu; score >= ${percent(policy.minimum_score)}; độ phủ >= ${percent(policy.minimum_coverage)}`),
      detail('Cửa sổ / khoảng tách sự kiện',value.basis==='source_rows'?`${policy.csv_row_window} / ${policy.csv_row_episode_gap} dòng`:`${policy.source_time_window_seconds} / ${policy.source_time_episode_gap_seconds} giây nguồn`));
    const body=el('form',{id:'alert-edit',class:'form-stack'},
      el('div',{class:'actions'},category(value),mode(value.mode),validity(value.evidence_status),badge(value.origin==='automatic_policy'?'AUTO POLICY':'MANUAL REVIEW')),
      value.new_activity_after_review?notice('Có thêm mẫu đủ điều kiện sau lần review. Trạng thái Đã giải quyết vẫn được giữ; cần xem xét hoạt động mới.','warn'):null,
      value.evidence_status==='invalidated'?notice('Bằng chứng mất hiệu lực: '+value.invalidation_reason+'. Không dùng sự kiện này như một phát hiện đã hoàn tất.','warn'):null,
      facts,link('Mở phiên và lịch sử','analysis?job='+value.job_id,'history','small ghost'),
      el('div',{class:'form-grid'},field('edit-state','Trạng thái xử lý',nextState,value.status==='resolved'?'Chuyển về Mở trước khi điều tra lại.':null),field('edit-severity','Ưu tiên xem xét',nextSeverity)),
      value.origin==='automatic_policy'?el('label',{class:'checkbox-row'},usePolicy,'Dùng lại ưu tiên của policy'):null,
      field('edit-note','Ghi chú xem xét',note),
      el('p',{class:'subtext'},'Lưu trạng thái xác nhận đã xem tối đa '+number(value.sample_count)+' mẫu đang hiển thị. Mẫu mới hơn vẫn được đánh dấu cần review.'),errorsBox);
    const advice=el('section',{class:'section-gap'},el('h3',{class:'section-title'},'Khuyến nghị phòng thủ'));
    for(const item of value.recommendations.actions)advice.append(el('p',{class:'subtext'},item));
    advice.append(el('p',{class:'subtext'},value.recommendations.scope));
    for(const item of value.recommendations.sources)advice.append(el('a',{class:'text-button',href:item.url,target:'_blank',rel:'noopener noreferrer'},item.title));
    const samples=value.evidence.samples || [];
    body.append(advice,panel('Bằng chứng mẫu','Snapshot giới hạn; không phải toàn bộ packet payload',table(['Dòng / frame','Score','Độ phủ','Thời gian xử lý'],samples.map(item=>[number(item.source_row),score(item.prediction_score),percent(item.feature_coverage),date(item.timestamp,true)]))),
      el('details',{class:'section-gap'},el('summary',{},'Bằng chứng JSON / provenance'),el('pre',{class:'diagnostic-output'},JSON.stringify(value.evidence,null,2))));
    const actions=value.actions || [];
    body.append(panel('Lịch sử xử lý','Giữ tối đa 20 thao tác gần nhất',table(['Thời gian','Thao tác','Trạng thái','Ghi chú'],actions.map(item=>[date(item.timestamp,true),item.action,(item.old_status||'')+' / '+(item.new_status||''),el('span',{class:'subtext'},item.note)]))));
    const save=el('button',{type:'submit',form:'alert-edit',class:'button primary'},'Lưu review');
    body.addEventListener('submit',async event=>{
      event.preventDefault();save.disabled=true;errorsBox.replaceChildren();
      const changes={status:nextState.value,note:note.value,reviewed_sample_count:value.sample_count};
      if(usePolicy.checked)changes.use_policy_severity=true;
      else if(nextSeverity.value!==value.severity)changes.severity=nextSeverity.value;
      try{await patch('/api/alerts/'+value.id,changes);closeDialog();toast('Đã lưu review và giữ bằng chứng của sự kiện.');app.refresh();}
      catch(error){showError(errorsBox,error);save.disabled=false;}
    });
    dialog(value.title,'Alert '+value.id.slice(0,8),body,[button('Đóng',null,closeDialog,'ghost'),save]);
  }
  return async()=>{
    const version=revision;
    const data=await ctx.get('/api/alerts',{...params,limit:Math.min(app.settings?.page_size||25,200),offset});
    if(version!==revision)return;
    const rows=data.items.map(row=>[el('div',{},el('strong',{class:'filename',title:row.title},row.title),
      el('div',{class:'cell-secondary'},'#'+row.id.slice(0,8)+' · '+(row.origin==='automatic_policy'?'Auto policy':'Manual review')),
      row.new_activity_after_review?badge('Có hoạt động sau review','warn'):null),category(row),number(row.sample_count),priority(row.severity),
      el('div',{},status(row.status),validity(row.evidence_status)),mode(row.mode),date(row.updated_at,true),iconButton('Mở cảnh báo '+row.id.slice(0,8),'eye',()=>openAlert(row))]);
    dataArea.replaceChildren(table(['Sự kiện','Nhóm dự đoán','Mẫu','Ưu tiên','Trạng thái / Bằng chứng','Nguồn','Cập nhật',''],rows,
      {title:'Chưa có cảnh báo phù hợp',description:'Sự kiện chỉ xuất hiện khi có dự đoán đủ điều kiện; không tạo cảnh báo mẫu.'}),pager(data,next=>{offset=next;revision++;app.refresh();}));
    const requested=ctx.params.get('alert');
    if(requested && !initialOpened){initialOpened=true;await openAlert({id:requested});}
  };
}
