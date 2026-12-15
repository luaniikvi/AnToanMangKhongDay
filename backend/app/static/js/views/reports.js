import {post} from '../api.js';
import {el,icon,pageHeader,button,panel,field,select,notice,number,bytes,date,shortId,status,mode,tableEditor,dialog,closeDialog,showError,toast} from '../ui.js';

const scopes={retained_detections:'Chi tiết dự đoán',threat_events:'Sự kiện & bằng chứng'};

export function mount(app,root,ctx) {
  let offset=0,revision=0,params={};const area=el('div');
  const editor=tableEditor(ctx,'/api/reports','báo cáo',()=>{offset=0;revision++;app.refresh();});
  const formatFilter=select([['','Mọi định dạng'],['csv','CSV'],['pdf','PDF'],['xlsx','XLSX']]);
  const scopeFilter=select([['', 'Mọi phạm vi'], ...Object.entries(scopes)]);
  const filters=el('form',{class:'filters'},field('reports-format','Định dạng',formatFilter),field('reports-scope','Phạm vi',scopeFilter),el('button',{type:'submit',class:'button primary'},'Lọc báo cáo'));
  filters.addEventListener('submit',event=>{event.preventDefault();params={format:formatFilter.value,scope:scopeFilter.value};offset=0;revision++;app.refresh();});
  root.append(pageHeader('Báo cáo','Xuất báo cáo phân tích PDF hoặc bảng dữ liệu CSV và Excel.',[button('Tạo báo cáo','report',createReport,'primary')]),
    el('div',{class:'page-notice'},notice('Báo cáo giữ mode, provenance và giới hạn phạm vi. Sự kiện là cụm dự đoán cần review, không xác nhận tấn công. Chỉ phiên hoàn tất mới được xuất.')),
    panel('Báo cáo đã lưu','File local, phân trang và giới hạn dung lượng',el('div',{},filters,area)));

  async function createReport() {
    const selectJob=select([['','Chọn phiên hoàn tất…']]);
    const format=select([['csv','CSV']]);
    const scope=select([['summary','Tóm tắt kết quả'],['retained_detections','Chi tiết dự đoán còn lưu'],['threat_events','Sự kiện & bằng chứng']]);
    const info=el('div');const errors=el('div');
    const form=el('form',{id:'report-create',class:'form-stack'},field('report-job','Phiên cần xuất',selectJob),
      el('div',{class:'form-grid'},field('report-format','Định dạng xuất',format),field('report-scope','Phạm vi dữ liệu',scope)),info,errors);
    const submit=el('button',{type:'submit',form:'report-create',class:'button primary',disabled:true},'Tạo CSV');
    dialog('Tạo báo cáo','PDF phân tích toàn phiên. CSV và Excel hỗ trợ tóm tắt hoặc chi tiết.',form,[button('Hủy',null,closeDialog,'ghost'),submit]);
    try {
      const [jobs,caps]=await Promise.all([ctx.get('/api/analysis/jobs',{status:'complete',limit:200}),ctx.get('/api/reports/capabilities')]);
      const mapping=new Map(jobs.items.map(value=>[value.id,value]));
      selectJob.append(...jobs.items.map(value=>el('option',{value:value.id},value.filename+' · '+value.mode.toUpperCase()+' · '+shortId(value.id))));
      if(caps.xlsx)format.append(el('option',{value:'xlsx'},'Excel (XLSX)'));
      if(caps.pdf)format.append(el('option',{value:'pdf'},'PDF - phân tích an toàn Wi-Fi'));
      const update=()=>{
        const job=mapping.get(selectJob.value);submit.disabled=!job;submit.textContent='Tạo '+format.value.toUpperCase();info.replaceChildren();
        scope.disabled=format.value==='pdf';if(format.value==='pdf')scope.value='threat_events';
        if(!jobs.items.length)info.append(notice('Chưa có phiên hoàn tất. Phân tích file hoặc hoàn tất Replay/Live trước.','warn'));
        if(job){
          info.append(el('div',{class:'actions'},mode(job.mode)),notice(`${number(job.retained_rows)} / ${number(job.summary.samples)} chi tiết dự đoán còn lưu. Tổng hợp sự kiện vẫn tính các mẫu đủ điều kiện vượt giới hạn chi tiết.`));
          if(scope.value==='retained_detections'&&job.retention.omitted_rows)info.append(notice('Bảng chi tiết chỉ bao gồm các mẫu còn lưu.','warn'));
        }
        if(format.value==='pdf')info.append(notice('PDF gồm thông tin nguồn, ưu tiên, bằng chứng mẫu và khuyến nghị; tối đa '+number(caps.pdf_event_limit)+' sự kiện. Dùng CSV hoặc Excel sự kiện để xuất toàn bộ sự kiện trong phạm vi.'));
        if(!caps.pdf)info.append(notice('PDF chưa sẵn sàng: '+caps.pdf_unavailable_reason+'. CSV vẫn hoạt động.','warn'));
      };
      for(const control of [selectJob,format,scope])control.addEventListener('change',update);
      update();
      form.addEventListener('submit',async event=>{
        event.preventDefault();if(!mapping.has(selectJob.value))return;
        submit.disabled=true;errors.replaceChildren();
        try{const result=await post('/api/reports',{job_id:selectJob.value,scope:scope.value==="summary"?"retained_detections":scope.value,layout:scope.value==="summary"?"summary":"technical",format:format.value});closeDialog();toast('Đã tạo báo cáo '+result.format.toUpperCase()+'.');offset=0;revision++;app.refresh();}
        catch(error){showError(errors,error);submit.disabled=false;}
      });
    }catch(error){showError(errors,error);}
  }

  return async()=>{
    const version=revision;
    const [reports,jobs]=await Promise.all([ctx.get('/api/reports',{...params,limit:app.settings?.page_size||25,offset}),ctx.get('/api/analysis/jobs',{limit:200})]);
    if(version!==revision)return;
    const jobsById=new Map(jobs.items.map(value=>[value.id,value]));
    const rows=reports.items.map(value=>{
      const type=value.format.toUpperCase();const metadata=value.metadata;
      const download=el('a',{class:'icon-button',href:'/api/reports/'+value.id+'/download',download:true,title:'Tải '+type+' '+shortId(value.id),'aria-label':'Tải '+type+' '+shortId(value.id)},icon('download'));
      if(value.status!=='ready'){download.removeAttribute('href');download.setAttribute('aria-disabled','true');}
      const included=metadata.scope_items_included??metadata.retained_rows,total=metadata.scope_items_total??metadata.retained_rows;
      const coverage=el('div',{},el('strong',{},number(included)+' / '+number(total)),el('div',{class:'cell-secondary'},scopes[value.scope]),
        el('div',{class:'cell-secondary'},metadata.all_scope_items_included===false?'Bản tóm tắt có giới hạn':'Đủ phạm vi đã chọn'));
      return [el('div',{class:'table-title'},icon('report'),el('div',{},el('strong',{},type+' · '+shortId(value.id)),el('div',{class:'cell-secondary'},date(value.created_at,true)))),
        el('div',{},el('a',{class:'filename',href:'#/analysis?job='+value.job_id,title:jobsById.get(value.job_id)?.filename||value.job_id},jobsById.get(value.job_id)?.filename||shortId(value.job_id)),mode(metadata.mode)),
        coverage,bytes(value.bytes),status(value.status),download];
    });
    editor(area,reports,['Báo cáo','Phiên nguồn','Số mục / Phạm vi','Dung lượng','Trạng thái','Thao tác'],rows,
      {title:'Chưa có báo cáo phù hợp',description:'Chọn Tạo báo cáo để xuất CSV hoặc PDF từ phiên hoàn tất.'},next=>{offset=next;revision++;app.refresh();});
  };
}
