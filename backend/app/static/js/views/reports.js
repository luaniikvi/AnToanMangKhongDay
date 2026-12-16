import {request} from '../api.js';
import {el,icon,pageHeader,button,panel,field,select,notice,number,bytes,date,shortId,status,mode,tableEditor,dialog,closeDialog,showError,toast} from '../ui.js';

const scopes={retained_detections:'Dữ liệu phân tích',threat_events:'Sự kiện và bằng chứng'};

export function mount(app,root,ctx) {
  let offset=0,revision=0,params={};const area=el('div');
  const editor=tableEditor(ctx,'/api/reports','báo cáo',()=>{offset=0;revision++;app.refresh();});
  const formatFilter=select([['','Mọi định dạng'],['csv','CSV'],['pdf','PDF'],['xlsx','XLSX']]);
  const scopeFilter=select([['', 'Mọi phạm vi'], ...Object.entries(scopes)]);
  const filters=el('form',{class:'filters'},field('reports-format','Định dạng',formatFilter),field('reports-scope','Phạm vi',scopeFilter),el('button',{type:'submit',class:'button primary'},'Lọc báo cáo'));
  filters.addEventListener('submit',event=>{event.preventDefault();params={format:formatFilter.value,scope:scopeFilter.value};offset=0;revision++;app.refresh();});
  root.append(pageHeader('Báo cáo','Xuất báo cáo phân tích PDF hoặc bảng dữ liệu CSV và Excel.',[button('Tạo báo cáo','report',createReport,'primary')]),
    el('div',{class:'page-notice'},notice('Chỉ xuất được phiên đã hoàn tất. Chọn CSV dữ liệu phân tích khi cần nạp lại 75 đặc trưng Wi-Fi.')),
    panel('Báo cáo đã lưu','Tải xuống hoặc xóa bản xuất trên máy này.',el('div',{},filters,area)));

  async function createReport() {
    const selectJob=select([['','Chọn phiên hoàn tất…']]);
    const format=select([['csv','CSV báo cáo'],['analysis','CSV dữ liệu phân tích']]);
    const scope=select([['summary','Tóm tắt kết quả'],['retained_detections','Chi tiết kỹ thuật và dữ liệu mạng'],['threat_events','Sự kiện & bằng chứng']]);
    const info=el('div',{class:'form-stack'});const errors=el('div');
    const form=el('form',{id:'report-create',class:'form-stack'},field('report-job','Phiên cần xuất',selectJob),
      el('div',{class:'form-grid'},field('report-format','Định dạng xuất',format),field('report-scope','Phạm vi dữ liệu',scope)),info,errors);
    const submit=el('button',{type:'submit',form:'report-create',class:'button primary',disabled:true},'Tạo CSV');
    dialog('Tạo báo cáo','PDF phân tích toàn phiên. CSV và Excel hỗ trợ tóm tắt hoặc chi tiết.',form,[button('Hủy',null,closeDialog,'ghost'),submit]);
    try {
      const [jobs,caps]=await Promise.all([ctx.get('/api/analysis/jobs',{status:'complete',session_list:true,limit:200}),ctx.get('/api/reports/capabilities')]);
      let job=null, saving=false;
      selectJob.append(...jobs.items.map(value=>el('option',{value:value.id},(value.name||value.filename)+' · '+value.mode.toUpperCase()+' · '+shortId(value.id))));
      if(caps.xlsx)format.append(el('option',{value:'xlsx'},'Excel (XLSX)'));
      if(caps.pdf)format.append(el('option',{value:'pdf'},'PDF phân tích đa tầng'));
      const update=()=>{
        submit.disabled=!job || saving;submit.textContent=format.value==='analysis'?'Tạo CSV dữ liệu':'Tạo '+format.value.toUpperCase();info.replaceChildren();
        scope.disabled=['pdf','analysis'].includes(format.value);
        scope.options[1].textContent=format.value==='analysis'?'75 đặc trưng AWID 2':'Chi tiết kỹ thuật và dữ liệu mạng';
        scope.options[2].textContent=format.value==='pdf'?'Phân tích an toàn mạng':'Sự kiện và bằng chứng';
        if(format.value==='pdf')scope.value='threat_events';
        if(format.value==='analysis'){
          scope.value='retained_detections';
          info.append(notice('CSV dữ liệu phân tích chứa 75 đặc trưng AWID 2 để nạp lại trong Phân tích file. Chỉ dành cho dữ liệu Wi-Fi tương thích.'));
        }
        if(!jobs.items.length)info.append(notice('Chưa có phiên hoàn tất. Phân tích file hoặc hoàn tất Replay/Live trước.','warn'));
        if(job){
          if (format.value==='analysis' && !jobs.items.find(item=>item.id===job.id)?.has_vectors && job.summary.analysis_mode!=='network') {
            info.append(notice('Phiên chưa lưu vector AWID 2. Phân tích lại tệp nguồn để tạo CSV dữ liệu.','warn'));
            submit.disabled=true;
          }
          if (format.value!=='analysis' && job.summary.analysis_mode!=='network') info.append(el('p',{class:'subtext'},`Còn lưu ${number(job.retained_rows)} / ${number(job.summary.wireless_samples ?? job.summary.samples)} dòng dữ liệu Wi-Fi.`));
          if (job.summary.network?.packets && format.value!=='analysis') info.append(notice('Đã lưu '+number(job.summary.network.retained?.packets)+' / '+number(job.summary.network.packets)+' gói mạng. Chọn chi tiết kỹ thuật để xuất gói, luồng và sự kiện mạng.'));
          if(format.value==='analysis' && job.summary.analysis_mode==='network'){
            info.append(notice('Phiên TCP/IP không có đặc trưng AWID 2. Chọn CSV báo cáo để xuất lưu lượng mạng.','warn'));submit.disabled=true;
          }
          if(format.value!=='analysis'&&scope.value==='retained_detections'&&job.retention.omitted_rows && job.summary.analysis_mode!=='network')info.append(notice('Bảng chi tiết chỉ bao gồm các mẫu còn lưu.','warn'));
        }
        if(format.value==='pdf')info.append(notice('PDF gồm thông tin nguồn, ưu tiên, bằng chứng mẫu và khuyến nghị; tối đa '+number(caps.pdf_event_limit)+' sự kiện. Dùng CSV hoặc Excel sự kiện để xuất toàn bộ sự kiện trong phạm vi.'));
        if(!caps.pdf)info.append(notice('PDF chưa sẵn sàng: '+caps.pdf_unavailable_reason+'. CSV vẫn hoạt động.','warn'));
      };
      selectJob.addEventListener('change',async()=>{
        const key=selectJob.value;
        job=null;errors.replaceChildren();update();
        if (!key) return;
        info.textContent='Đang kiểm tra dữ liệu còn lưu…';
        try {
          const response=await ctx.get('/api/analysis/jobs/'+encodeURIComponent(key));
          if (selectJob.value===key) { job=response; update(); }
        } catch (error) {
          if (selectJob.value===key) { info.replaceChildren();showError(errors,error); }
        }
      });
      for(const control of [format,scope])control.addEventListener('change',update);
      update();
      form.addEventListener('submit',async event=>{
        event.preventDefault();if(submit.disabled || job?.id!==selectJob.value)return;
        saving=true;submit.disabled=selectJob.disabled=format.disabled=scope.disabled=true;errors.replaceChildren();
        submit.textContent='Đang tạo…';
        const body={job_id:job.id,scope:scope.value==='summary'?'retained_detections':scope.value,
          layout:format.value==='analysis'?'analysis':scope.value==='summary'?'summary':'technical',
          format:format.value==='analysis'?'csv':format.value};
        try {
          const result=await request('/api/reports',{method:'POST',body,timeout:240000,signal:ctx.signal});
          if(form.isConnected)closeDialog();
          toast(format.value==='analysis'?'Đã tạo CSV dữ liệu phân tích.':'Đã tạo báo cáo '+result.format.toUpperCase()+'.');offset=0;revision++;app.refresh();
        } catch(error) {
          saving=false;selectJob.disabled=format.disabled=false;update();showError(errors,error);
        }
      });
    }catch(error){showError(errors,error);}
  }

  return async()=>{
    const version=revision;
    const [reports,jobs]=await Promise.all([ctx.get('/api/reports',{...params,limit:app.settings?.page_size||25,offset}),ctx.get('/api/analysis/jobs',{limit:200,session_list:true})]);
    if(version!==revision)return;
    const jobsById=new Map(jobs.items.map(value=>[value.id,value]));
    const rows=reports.items.map(value=>{
      const type=value.format.toUpperCase();const metadata=value.metadata;
      const download=el('a',{class:'icon-button',href:'/api/reports/'+value.id+'/download',download:true,title:'Tải '+type+' '+shortId(value.id),'aria-label':'Tải '+type+' '+shortId(value.id)},icon('download'));
      if(value.status!=='ready'){download.removeAttribute('href');download.setAttribute('aria-disabled','true');}
      const included=metadata.scope_items_included??metadata.retained_rows,total=metadata.scope_items_total??metadata.retained_rows;
      const coverage=el('div',{},el('strong',{},number(included)+' / '+number(total)),el('div',{class:'cell-secondary'},metadata.layout==='analysis'?'CSV dữ liệu phân tích':value.format==='csv'?'CSV báo cáo · '+(metadata.layout==='summary'?'Tóm tắt':'Chi tiết'):scopes[value.scope]),
        el('div',{class:'cell-secondary'},metadata.all_scope_items_included===false?'Bản tóm tắt có giới hạn':'Đủ phạm vi đã chọn'));
      return [el('div',{class:'table-title'},icon('report'),el('div',{},el('strong',{},type+' · '+shortId(value.id)),el('div',{class:'cell-secondary'},date(value.created_at,true)))),
        el('div',{},el('a',{class:'filename',href:'#/analysis?job='+value.job_id,title:jobsById.get(value.job_id)?.filename||value.job_id},jobsById.get(value.job_id)?.filename||shortId(value.job_id)),mode(metadata.mode)),
        coverage,bytes(value.bytes),status(value.status),download];
    });
    editor(area,reports,['Báo cáo','Phiên nguồn','Số mục / Phạm vi','Dung lượng','Trạng thái','Thao tác'],rows,
      {title:'Chưa có báo cáo phù hợp',description:'Chọn Tạo báo cáo để xuất CSV hoặc PDF từ phiên hoàn tất.'},next=>{offset=next;revision++;app.refresh();});
  };
}
