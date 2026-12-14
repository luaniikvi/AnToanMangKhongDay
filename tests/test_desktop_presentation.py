"""Constructed UI contracts only: these dictionaries are not observed traffic."""

import pytest

from desktop.presentation import present_analysis, cell


@pytest.mark.parametrize('theme', ['light', 'dark'])
def test_text_and_selected_navigation_have_readable_color_contrast(theme):
    from desktop.app import LIGHT, DARK
    colors = LIGHT if theme == 'light' else DARK
    def luminance(color):
        rgb = [int(color[i:i+2], 16) / 255 for i in (1, 3, 5)]
        linear = [value / 12.92 if value <= .04045 else ((value + .055) / 1.055) ** 2.4 for value in rgb]
        return sum(value * weight for value, weight in zip(linear, (.2126, .7152, .0722)))
    for foreground, background in [('text', 'panel'), ('muted', 'panel'), ('muted', 'field'),
                                    ('accent', 'selected'), ('good', 'bg'), ('warn', 'panel'),
                                    ('bad', 'panel'), ('on_accent', 'primary')]:
        darker, lighter = sorted((luminance(colors[foreground]), luminance(colors[background])))
        assert (lighter + .05) / (darker + .05) >= 4.5, (theme, foreground, background)


def contract_job(status='complete', **summary):
    return {'id': 'CONTRACT-presentation', 'filename': 'CONTRACT-only.pcap', 'mode': 'offline',
            'status': status, 'summary': summary, 'progress': {}}


def test_completed_normal_result_explains_scope_and_next_action():
    view = present_analysis(contract_job(samples=16, predicted_samples=16, class_counts={'normal': 16}))
    assert view.phase == 'Hoàn tất' and view.progress == 100 and view.can_report
    assert view.metrics == (16, 16, 0, 0)
    assert 'chưa đủ để kết luận mạng an toàn' in ' '.join(view.notices)
    assert '16/16' in view.message and not view.label_check
    assert 'báo cáo' in view.guidance


@pytest.mark.parametrize('samples', [0, 12])
def test_no_classifiable_data_is_never_presented_as_a_normal_result(samples):
    view = present_analysis(contract_job(samples=samples, predicted_samples=0,
        insufficient_samples=samples, class_counts={'normal': 0}))
    assert 'Chưa đủ dữ liệu' in view.heading and view.tone == 'warn'
    assert view.metrics == (samples, 0, 0, samples)


def test_abnormal_prediction_is_a_review_request_not_a_verified_attack():
    view = present_analysis(contract_job(samples=1180, predicted_samples=1180,
        class_counts={'normal': 1179, 'flooding': 1}))
    assert view.metrics == (1180, 1179, 1, 0)
    assert 'gửi gói dồn dập (Flooding)' in view.heading and view.tone == 'warn'
    assert '1/1.180' in view.message and view.predicted_class == 1 and not view.label_check
    assert 'chưa phải xác nhận tấn công' in ' '.join(view.notices)


def test_low_confidence_normal_output_still_requires_quality_review():
    view = present_analysis(contract_job(samples=8, predicted_samples=8,
        class_counts={'normal': 8}, low_confidence_samples=8))
    assert view.tone == 'warn' and 'chất lượng' in view.heading
    assert '8 dòng có điểm thấp' in ' '.join(view.notices)


@pytest.mark.parametrize('status', ['running', 'failed', 'cancelled'])
def test_partial_results_never_appear_as_confirmed_class_counts(status):
    job = contract_job(status, samples=128, predicted_samples=128, class_counts={'normal': 128})
    job['progress'] = {'fraction': .4, 'processed_samples': 128}
    view = present_analysis(job)
    assert view.metrics == (128, None, None, None)
    assert view.progress == 40 and not view.can_report
    assert view.phase != 'Hoàn tất'


def test_undurable_completion_cannot_enable_reports_or_a_success_message():
    job = contract_job(samples=16, predicted_samples=16, class_counts={'normal': 16})
    job.update(results_provisional=True, terminal_status_durable=False)
    view = present_analysis(job)
    assert not view.can_report and view.tone == 'bad'
    assert 'Chưa có kết quả hoàn tất' == view.heading


def test_failed_frame_decoding_gives_a_useful_action_without_claiming_success():
    job = contract_job('failed', samples=0)
    job['error'] = {'code': 'not_80211', 'message': 'CONTRACT: unsupported frame'}
    view = present_analysis(job)
    assert view.tone == 'bad' and not view.can_report
    assert '802.11' in view.message and 'file' in view.guidance


def test_full_summary_and_missing_radio_limitations_survive_detail_retention():
    job = contract_job(samples=24000, predicted_samples=24000,
        class_counts={'normal': 24000}, compatibility={'capture': {'link_types': [105]}})
    job['retention'] = {'retained_rows': 20000, 'omitted_rows': 4000}
    view = present_analysis(job)
    assert view.metrics[0] == 24000
    assert any('4.000' in item for item in view.notices)
    assert any('thông tin đo sóng Wi-Fi' in item for item in view.notices)
    assert 'Radiotap' not in ' '.join(view.notices)


@pytest.mark.parametrize('suspicious', [False, True])
def test_single_observation_warning_is_plain_and_preserves_prediction_counts(suspicious):
    counts = {'normal': 0 if suspicious else 1, 'flooding': 1 if suspicious else 0}
    view = present_analysis(contract_job(samples=1, predicted_samples=1,
        input_kind='csv', class_counts=counts, input_information={'single_value_samples': 1}))
    assert view.tone == 'warn' and view.can_report
    assert view.metrics == (1, counts['normal'], counts['flooding'], 0)
    assert 'chỉ đọc được một thông tin' in ' '.join(view.notices)
    assert 'kiểm tra file đầu vào' in ' '.join(view.notices)
    assert all(term not in ' '.join((view.heading, view.message, *view.notices))
               for term in ('đặc trưng', '1/75', 'feature_coverage'))
    if not suspicious:
        assert view.heading == 'Thông tin đầu vào còn hạn chế'


def test_frame_specific_missing_fields_do_not_create_a_blanket_quality_warning():
    view = present_analysis(contract_job(samples=4, predicted_samples=4, class_counts={'normal': 4},
        input_information={'single_value_samples': 0, 'minimum_observed_values': 11,
                           'maximum_observed_values': 32}))
    assert view.tone == 'good'
    assert not any('chỉ đọc được một thông tin' in item for item in view.notices)


def test_prediction_quality_labels_are_readable_without_backend_status_codes():
    assert cell('status', 'predicted') == 'Đã phân loại'
    assert cell('status', 'low_confidence') == 'Cần kiểm tra thêm'
    assert cell('status', 'insufficient_data') == 'Chưa đủ thông tin'


def test_all_missed_rows_take_precedence_over_normal_predictions():
    # Presentation contract only, no inference or persisted records.
    matrix = [[0]*4 for _ in range(4)]
    matrix[1][0] = 3
    view = present_analysis(contract_job(samples=3, predicted_samples=3, class_counts={'normal': 3},
        metrics={'evaluated_rows':3, 'confusion_matrix_true_rows_predicted_columns':matrix}))
    assert view.tone == 'warn' and view.comparison == 'fn'
    assert 'bỏ sót 3 dòng' in view.heading and 'Flooding' in view.heading
    assert 'bình thường' in view.message and 'Dự đoán sai: 3' in view.label_check
    assert 'Độ chính xác trên file này: 0%' in view.label_check
    assert view.metrics == (3,3,0,0)


@pytest.mark.parametrize('idx,key,description', [
    (0,'normal','chưa thấy dấu hiệu bất thường'),
    (1,'flooding','gửi gói dồn dập'),
    (2,'impersonation','giả mạo danh tính'),
    (3,'injection','chèn gói tin'),
])
def test_matching_labels_keep_the_finding_in_the_headline(idx,key,description):
    matrix = [[0]*4 for _ in range(4)]
    matrix[idx][idx] = 7
    view = present_analysis(contract_job(samples=7, class_counts={key:7},
        metrics={'evaluated_rows':7, 'confusion_matrix_true_rows_predicted_columns':matrix}))
    assert description in view.heading and 'khớp' not in view.heading
    assert '7/7' in view.message
    assert view.label_check.splitlines() == [
        'Đánh giá kết quả dự đoán', 'Tổng số mẫu: 7', 'Dự đoán đúng: 7',
        'Dự đoán sai: 0', 'Độ chính xác trên file này: 100%',
    ]
    assert view.tone == ('warn' if idx else 'good')
    assert view.predicted_class == (idx or None)


def test_mixed_errors_report_only_evaluated_labels_and_preserve_all_predictions():
    matrix = [[1,1,0,0],[0,1,1,0],[0,0,0,0],[0,0,0,0]]
    view = present_analysis(contract_job(samples=5,class_counts={'normal':2,'flooding':2,'impersonation':1},
        metrics={'evaluated_rows':4,'confusion_matrix_true_rows_predicted_columns':matrix}))
    assert '3/5' in view.heading and 'Tổng số mẫu: 5' in view.label_check
    assert 'Số mẫu đủ điều kiện đánh giá: 4' in view.label_check
    assert 'Dự đoán đúng: 2' in view.label_check and 'Dự đoán sai: 2' in view.label_check
    assert 'Độ chính xác trên file này: 50%' in view.label_check
    assert 'Flooding' in view.message and 'Impersonation' in view.message
    assert 'báo nhầm 1' in view.label_check and 'nhầm loại tấn công ở 1' in view.label_check
    assert view.comparison=='wrong' and view.predicted_class is None


@pytest.mark.parametrize('correct,wrong,percent', [(2,1,'66,67%'),(1,99999,'< 0,01%'),(99999,1,'> 99,99%')])
def test_file_accuracy_rounding_does_not_hide_errors(correct,wrong,percent):
    matrix = [[0]*4 for _ in range(4)]
    matrix[0][:2] = [correct,wrong]
    view = present_analysis(contract_job(samples=correct+wrong,class_counts={'normal':correct,'flooding':wrong},
        metrics={'evaluated_rows':correct+wrong,'confusion_matrix_true_rows_predicted_columns':matrix}))
    assert f'Độ chính xác trên file này: {percent}' in view.label_check


def test_no_accuracy_when_all_labeled_rows_are_unclassified():
    view = present_analysis(contract_job(samples=1,predicted_samples=0,insufficient_samples=1,
        metrics={'evaluated_rows':0,'labeled_rows':1,'confusion_matrix_true_rows_predicted_columns':[[0]*4 for _ in range(4)]}))
    assert not view.label_check and not view.comparison


def test_plain_explanation_distinguishes_missing_truth_and_missing_prediction():
    from desktop.presentation import sample_summary
    assert 'thiếu dữ liệu' in sample_summary({})
    record = dict(predicted_label='flooding', class_id=1)
    assert 'không có nhãn' in sample_summary(record)
    assert 'báo nhầm' in sample_summary(dict(record, expected_class_id=0))
    assert 'cùng xếp' in sample_summary(dict(record, expected_class_id=1))
    assert 'nhầm nhóm' in sample_summary(dict(record, expected_class_id=2))
