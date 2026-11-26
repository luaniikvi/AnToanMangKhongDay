import os
from lightgbm import LGBMClassifier


def get_optimal_threads() -> int:
    """Chọn số luồng CPU tối ưu (giữ lại 2 luồng cho hệ thống tránh giật lag)."""
    cpu_count = os.cpu_count() or 6
    return max(1, cpu_count - 2) if cpu_count > 4 else cpu_count


# Trọng số lớp cân bằng nhẹ: tăng nhạy cho Flooding/Impersonation/Injection
# nhưng không đẩy quá gắt như 'balanced' để tránh báo nhầm Normal.
OPTIMAL_CLASS_WEIGHTS = {
    0: 1.0,   # normal
    1: 10.0,  # flooding
    2: 5.0,   # impersonation
    3: 4.5,   # injection
}


def CreateModel(n_estimators: int = 250, n_jobs: int | None = None) -> LGBMClassifier:
    """
    Tạo mô hình LightGBM tinh chỉnh cho CPU đa nhân (Ryzen 5 5600H) & 16GB RAM,
    tối ưu độ chính xác và Macro F1 trên bộ đặc trưng AWID.
    """
    threads = get_optimal_threads() if n_jobs is None else n_jobs
    return LGBMClassifier(
        objective="multiclass",
        num_class=4,
        n_estimators=n_estimators,          # Số vòng tăng cường mỗi phiên train
        max_depth=10,                       # Độ sâu tối đa cho phép học tương tác đa trường
        num_leaves=127,                     # Số nút lá tối đa mỗi cây
        learning_rate=0.05,                 # Tốc độ học ổn định
        subsample=0.8,                      # Lấy 80% mẫu ngẫu nhiên cho mỗi vòng
        subsample_freq=1,                   # Kích hoạt bagging mỗi vòng lặp
        colsample_bytree=0.8,               # Lấy 80% đặc trưng ngẫu nhiên cho mỗi cây
        max_bin=255,                        # Giới hạn bin giúp tiết kiệm RAM và tăng tốc histogram
        force_col_wise=True,                # Tối ưu bộ nhớ cho dữ liệu dạng bảng nhiều cột
        class_weight=OPTIMAL_CLASS_WEIGHTS, # Cân bằng trọng số vừa phải cho lớp tấn công
        random_state=42,
        n_jobs=threads,                     # Chạy đa luồng CPU nhưng vẫn chừa tài nguyên cho OS
        verbose=-1,                         # Tắt log mặc định để hiển thị thanh tiến trình đẹp hơn
    )
