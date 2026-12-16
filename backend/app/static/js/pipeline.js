import {el, icon, badge} from './ui.js';

// The API exposes job status, not per-stage timestamps. Never invent finer progress.
export function pipeline() {
  const label = el('span');
  const names = [['file','Dữ liệu nguồn'],['layers','Trích xuất đặc trưng'],['chip','Nhận diện dữ liệu'],['scan','Phân tích'],['alert','Xem xét cảnh báo']];
  const stages = names.map(([symbol,name]) => el('li', {class:'pipeline-stage'}, icon(symbol), el('span',{},name)));
  const state = badge('Chưa chọn phiên');
  const node = el('section', {class:'pipeline','aria-label':'Quy trình phân tích AI'}, el('div',{class:'pipeline-status',role:'status'},state,label),
    el('ol',{class:'pipeline-track'},stages));
  function update(job) {
    const phase = !job ? 'idle' : job.status === 'running' ? 'processing' : job.status === 'queued' ? 'queued' : job.status === 'complete' ? 'completed' : 'error';
    node.dataset.state = phase;
    state.textContent = ({idle:'Chờ dữ liệu',queued:'Đang chờ',processing:'Đang xử lý',completed:'Hoàn tất',error:'Đã dừng'})[phase];
    label.textContent = ({idle:'Chọn file hoặc mở phiên đã lưu.',queued:'Backend đã nhận nguồn; đang chờ worker.',processing:'Backend đang phân tích; chưa có tiến độ riêng cho từng bước.',completed:'Đã có kết quả phân tích. Cảnh báo tùy thuộc dữ liệu và ngưỡng phát hiện.',error:job?.status === 'cancelled' ? 'Phiên đã hủy; xem thông tin phiên.' : 'Phiên gặp lỗi; xem chi tiết bên dưới.'})[phase];
    stages.forEach((stage,index)=>stage.classList.toggle('reached',!!job && (index===0 || (phase==='completed' && index<4))));
  }
  update(null); return {node,update};
}
