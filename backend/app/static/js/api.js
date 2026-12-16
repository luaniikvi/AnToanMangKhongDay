export class ApiError extends Error {
  constructor(message, code = 'network_error', status = 0, details = []) {
    super(message); Object.assign(this, {code, status, details});
  }
}

export function query(path, params) {
  const values = new URLSearchParams();
  for (const [key, value] of Object.entries(params || {})) {
    if (value !== null && value !== undefined && value !== '' && value !== false) values.set(key, String(value));
  }
  return path + (values.size ? '?' + values.toString() : '');
}

export async function request(path, {method = 'GET', body, signal, timeout = 10000, headers = {}, keepalive = false} = {}) {
  const controller = new AbortController();
  const stop = () => controller.abort();
  if (signal?.aborted) throw new DOMException('View closed', 'AbortError');
  signal?.addEventListener('abort', stop, {once: true});
  const timer = setTimeout(stop, timeout);
  try {
    const response = await fetch(path, {method, signal: controller.signal, credentials: 'same-origin', cache: 'no-store',
      keepalive, headers: body === undefined ? headers : {...headers, 'Content-Type': 'application/json'},
      body: body === undefined ? undefined : JSON.stringify(body)});
    const raw = await response.text();
    if (raw.length > 2 * 1024 * 1024) throw new ApiError('Phản hồi vượt giới hạn giao diện.', 'response_limit');
    let value;
    try { value = raw ? JSON.parse(raw) : {}; }
    catch { throw new ApiError('Backend trả phản hồi không hợp lệ.', 'response_format', response.status); }
    if (!response.ok) throw new ApiError(value.error?.message || value.detail || `HTTP ${response.status}`,
      value.error?.code || 'http_error', response.status, value.error?.details || []);
    return value;
  } catch (error) {
    if (signal?.aborted) throw new DOMException('View closed', 'AbortError');
    if (error.name === 'AbortError') throw new ApiError('Backend chưa phản hồi. Vui lòng thử tải lại.', 'request_timeout');
    if (error instanceof ApiError) throw error;
    throw new ApiError('Không thể kết nối backend trên máy này.', 'network_error');
  } finally {
    clearTimeout(timer); signal?.removeEventListener('abort', stop);
  }
}

export const get = (path, params, signal, timeout) => request(query(path, params), {signal, timeout});
export const post = (path, body, signal) => request(path, {method: 'POST', body, signal});
export const patch = (path, body, signal) => request(path, {method: 'PATCH', body, signal});
export const put = (path, body, signal) => request(path, {method: 'PUT', body, signal});
export const remove = path => request(path, {method: 'DELETE'});

const TITLES = {
  alert_quota:'Kho cảnh báo đã đạt giới hạn', alert_evidence_limit:'Bằng chứng vượt giới hạn lưu',
  review_evidence:'Số mẫu review không hợp lệ', pdf_unavailable:'Chưa thể xuất PDF', pdf_page_limit:'PDF vượt giới hạn số trang',
  stream_busy: 'Live/Replay hoặc tác vụ khác đang hoạt động', npcap_dot11_disabled: 'Npcap chưa bật raw 802.11',
  monitor_unsupported: 'Driver hiện không báo hỗ trợ monitor mode', capture_permissions: 'Chưa có quyền capture cần thiết',
  no_observed_traffic: 'Chưa quan sát được frame', wrong_channel: 'Tần số quan sát không khớp', recording_busy: 'Nguồn Replay đang được sử dụng',
  network_error: 'Mất kết nối backend', request_timeout: 'Chưa nhận được phản hồi',
  job_capacity: 'Hàng đợi phân tích đang đầy', settings_busy: 'Có tác vụ đang hoạt động',
  database_busy: 'Database đang bận', database_quota: 'Database đã chạm giới hạn',
  report_quota: 'Kho báo cáo đã đầy', upload_quota: 'Không đủ chỗ cho bản upload',
  wrong_link_type: 'Kiểu liên kết không tương thích với chế độ đã chọn', csv_schema: 'Không xác minh được cấu trúc CSV',
  field_mapping: 'Chưa xác minh được các trường trích xuất', missing_tshark: 'Chưa tìm thấy TShark',
  incompatible_values: 'Có giá trị đầu vào không hợp lệ', ambiguous_field: 'Frame có trường lặp không thể ánh xạ',
  phase_not_implemented: 'Chức năng chưa được triển khai', protected_history: 'Phiên còn dữ liệu được bảo vệ',
  alert_evidence: 'Dự đoán chưa đủ điều kiện lập review alert', not_found: 'Không tìm thấy dữ liệu',
  validation_error: 'Vui lòng kiểm tra dữ liệu nhập', report_in_use: 'Báo cáo đang được tải',
};
export const errorTitle = error => TITLES[error.code] || 'Không thể hoàn tất thao tác';
