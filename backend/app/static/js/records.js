import {el, table, pager, category, score, status, mode, date, sourceTime, number, percent, iconButton, detectionDialog} from './ui.js';

export function records(data, onPage, onChange, source = false, showFeatureCount = false) {
  const rows = data.items.map(row => [el('span', {class: 'mono'}, '#' + number(row.source_row)),
    el('span', {class: 'nowrap'}, source ? sourceTime(row.source_timestamp) : date(row.timestamp, true)),
    el('div',{},category(row),row.alert_id?el('a',{class:'text-button cell-secondary',href:'#/alerts?alert='+row.alert_id},'Sự kiện '+row.alert_id.slice(0,8)):null), score(row.prediction_score),
    status(row.status), showFeatureCount
      ? el('span', {class:'nowrap', title:percent(row.feature_coverage)}, number(row.available_features) + '/75')
      : el('span', {title: `${row.available_features} đặc trưng quan sát được`}, percent(row.feature_coverage, 0)), mode(row.mode),
    iconButton('Xem dự đoán #' + row.id, 'eye', () => detectionDialog(row, onChange))]);
  return el('div', {}, table(['Dòng / frame', source ? 'Thời gian nguồn' : 'Thời gian xử lý', 'Phân loại', showFeatureCount ? 'Điểm mô hình' : 'Score', 'Chất lượng', showFeatureCount ? 'Có giá trị' : 'Độ phủ', 'Nguồn', ''], rows,
    {title: 'Chưa có kết quả phù hợp', description: 'Chỉ các chi tiết còn được lưu của phiên hoàn tất mới hiển thị ở đây.'}), pager(data, onPage));
}
