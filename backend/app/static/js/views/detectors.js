import {put} from '../api.js';
import {el, panel, field, showError, toast} from '../ui.js';

const names = {
  local_networks:'Mạng nội bộ (CIDR)',trusted_dns:'Máy chủ DNS tin cậy',gateways:'IP gateway',
  window:'Cửa sổ phân tích (s)',cooldown:'Chờ lặp cảnh báo (s)',flow_timeout:'Hết hạn luồng (s)',
  dns_timeout:'Chờ DNS (s)',max_flows:'Số luồng hoạt động tối đa',arp_changes:'Đổi MAC',
  arp_replies:'Phản hồi ARP',gratuitous_arp:'Gratuitous ARP',syn:'SYN',dns_unmatched:'DNS không khớp',
  dns_tunnel:'Truy vấn tên miền',ports:'Cổng khác nhau',icmp:'ICMP',udp:'UDP',dns_flood:'Tần suất DNS',
  rst:'RST',volume_bytes:'Lưu lượng (byte)',
};

export function detectorForm(data,ctx) {
  const form = el('form',{class:'panel-body form-stack'}), advanced=el('div',{class:'form-grid section-gap'});
  const save=el('button',{class:'button primary',type:'submit'},'Lưu quy tắc'), errors=el('div');
  const fields = [];
  for (const [key,value] of Object.entries({...data,...data.thresholds})) {
    const list = Array.isArray(value);
    if (!list && typeof value!=='number') continue;
    const input = list ? el('input',{value:value.join(', ')}) :
      el('input',{type:'number',step:'any',min:0,required:true,value});
    fields.push([key,input,list]);
    (list ? form : advanced).append(field('config-'+key,names[key]||key,input));
  }
  form.append(el('details',{},el('summary',{},'Giới hạn và ngưỡng phát hiện'),advanced),errors,
    el('div',{class:'form-actions'},save));
  form.addEventListener('submit',async e=>{
    e.preventDefault(); save.disabled=true; errors.replaceChildren();
    const body = {...data,thresholds:{...data.thresholds}};
    for (const [key,input,list] of fields) {
      const target=Object.hasOwn(body.thresholds,key)?body.thresholds:body;
      target[key] = list ? input.value.split(',').map(s=>s.trim()).filter(Boolean) : Number(input.value);
    }
    try { await put('/api/network/config',body,ctx.signal); toast('Đã lưu quy tắc cho các phiên mới.'); }
    catch (error) { showError(errors,error); } finally {save.disabled=false;}
  });
  return panel('Phạm vi mạng và quy tắc','Phân cách các địa chỉ bằng dấu phẩy. Để trống nếu chưa xác định phạm vi. Áp dụng cho phiên mới.',form);
}
