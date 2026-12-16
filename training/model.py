"""LightGBM parameters, checkpoints and training reports. Never imported by the server."""

import json
import os
from datetime import datetime

import joblib
import lightgbm as lgb
import numpy as np

from file_manager import (
    CHECKPOINT_BOOSTER_PATH,
    FEATURES_PATH,
    META_PATH,
    MODEL_DIR,
    MODEL_PATH,
    TARGET_NAMES,
    load_training_meta,
)


def get_optimal_threads() -> int:
    """Chọn số luồng CPU tối ưu (giữ lại 2 luồng cho hệ thống tránh giật lag)."""
    cpu_count = os.cpu_count() or 6
    return max(1, cpu_count - 2) if cpu_count > 4 else cpu_count


# Trọng số lớp cân bằng nhẹ: tăng nhạy cho Flooding/Impersonation/Injection
# nhưng không đẩy quá gắt như 'balanced' để tránh báo nhầm Normal.
OPTIMAL_CLASS_WEIGHTS = {
    0: 1.0,  # normal
    1: 10.0,  # flooding
    2: 5.0,  # impersonation
    3: 4.5,  # injection
}


def create_model(n_estimators: int, n_jobs: int) -> lgb.LGBMClassifier:
    """
    Cấu hình LightGBM dùng chung cho mọi phiên huấn luyện AWID.
    """
    return lgb.LGBMClassifier(
        objective="multiclass",
        num_class=4,
        n_estimators=n_estimators,  # Số vòng tăng cường mỗi phiên train
        max_depth=10,  # Độ sâu tối đa cho phép học tương tác đa trường
        num_leaves=127,  # Số nút lá tối đa mỗi cây
        learning_rate=0.05,  # Tốc độ học ổn định
        subsample=0.8,  # Lấy 80% mẫu ngẫu nhiên cho mỗi vòng
        subsample_freq=1,  # Kích hoạt bagging mỗi vòng lặp
        colsample_bytree=0.8,  # Lấy 80% đặc trưng ngẫu nhiên cho mỗi cây
        max_bin=255,  # Giới hạn bin giúp tiết kiệm RAM và tăng tốc histogram
        force_col_wise=True,  # Tối ưu bộ nhớ cho dữ liệu dạng bảng nhiều cột
        class_weight=OPTIMAL_CLASS_WEIGHTS,  # Cân bằng trọng số vừa phải cho lớp tấn công
        random_state=42,
        n_jobs=n_jobs,  # Chạy đa luồng CPU nhưng vẫn chừa tài nguyên cho OS
        verbose=-1,  # Tắt log mặc định để hiển thị thanh tiến trình đẹp hơn
    )


def save_training_meta(meta: dict):
    os.makedirs(MODEL_DIR, exist_ok=True)
    with open(META_PATH, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)


def clear_saved_training_state():
    """Xóa model & checkpoint cũ khi người dùng chọn train lại từ đầu (--reset)."""
    removed = []
    for path in (MODEL_PATH, FEATURES_PATH, CHECKPOINT_BOOSTER_PATH, META_PATH):
        if os.path.exists(path):
            os.remove(path)
            removed.append(os.path.basename(path))
    if removed:
        print(f"[OK] Đã xóa trạng thái train cũ: {', '.join(removed)}")


def load_training_state(feature_names: list[str]):
    """
    Tìm model hoặc checkpoint gần nhất để tiếp tục training.
    Trả về: (init_model, prev_iterations, meta) hoặc (None, 0, {}) nếu chưa có.
    """
    meta = load_training_meta()

    if os.path.exists(FEATURES_PATH):
        try:
            saved_features = joblib.load(FEATURES_PATH)
            if list(saved_features) != list(feature_names):
                print("[!] Danh sách đặc trưng thay đổi so với model cũ. Sẽ train lại từ đầu.")
                return None, 0, {}
        except Exception:
            pass

    pkl_model = None
    pkl_iters = 0
    if os.path.exists(MODEL_PATH):
        try:
            pkl_model = joblib.load(MODEL_PATH)
            pkl_iters = int(getattr(pkl_model, "n_estimators_", 0) or pkl_model.booster_.current_iteration())
        except Exception as e:
            print(f"[!] Không thể đọc model đã lưu ({e}).")

    ckpt_booster = None
    ckpt_iters = 0
    if os.path.exists(CHECKPOINT_BOOSTER_PATH):
        try:
            ckpt_booster = lgb.Booster(model_file=CHECKPOINT_BOOSTER_PATH)
            ckpt_iters = int(ckpt_booster.current_iteration())
        except Exception as e:
            print(f"[!] Không thể đọc checkpoint tạm ({e}).")

    if ckpt_booster is not None and ckpt_iters > pkl_iters:
        return ckpt_booster, ckpt_iters, meta
    if pkl_model is not None and pkl_iters > 0:
        return pkl_model, pkl_iters, meta
    return None, 0, meta


def save_mid_training_checkpoint(booster: lgb.Booster, feature_names: list[str]):
    """Lưu nhanh Booster khi đang train dở hoặc khi người dùng bấm Ctrl+C."""
    os.makedirs(MODEL_DIR, exist_ok=True)
    booster.save_model(CHECKPOINT_BOOSTER_PATH)
    joblib.dump(list(feature_names), FEATURES_PATH)


def evaluate_and_save(model, X_test, y_test, feature_names, sessions_increment: int = 1):
    # Inference must not import the plotting/training-report stack at startup.
    import matplotlib.pyplot as plt
    import seaborn as sns
    from sklearn.metrics import (
        accuracy_score,
        classification_report,
        confusion_matrix,
        f1_score,
    )

    print("\n[*] Đang đánh giá mô hình trên tập Test độc lập...")
    y_pred = model.predict(X_test)

    acc = accuracy_score(y_test, y_pred)
    f1_macro = f1_score(y_test, y_pred, average="macro")

    total_iters = int(getattr(model, "n_estimators_", 0) or model.booster_.current_iteration())
    total_trees = int(model.booster_.num_trees())

    print("\n" + "=" * 65)
    print(f"TỔNG VÒNG HUẤN LUYỆN TÍCH LŨY   : {total_iters} vòng ({total_trees} cây)")
    print(f"ĐỘ CHÍNH XÁC TỔNG THỂ (Accuracy): {acc * 100:.2f}%")
    print(f"F1-SCORE TRUNG BÌNH (Macro F1)  : {f1_macro * 100:.2f}%")
    print("=" * 65)
    print("\nBÁO CÁO CHI TIẾT TỪNG LỚP TẤN CÔNG:")
    print(classification_report(y_test, y_pred, target_names=TARGET_NAMES, digits=4))

    os.makedirs(MODEL_DIR, exist_ok=True)

    # 1. Vẽ và lưu Ma trận nhầm lẫn (Confusion Matrix)
    cm = confusion_matrix(y_test, y_pred)
    plt.figure(figsize=(8, 6))
    sns.heatmap(
        cm,
        annot=True,
        fmt="d",
        cmap="Blues",
        xticklabels=TARGET_NAMES,
        yticklabels=TARGET_NAMES,
    )
    plt.title(f"Confusion Matrix - Wi-Fi IDS (LightGBM - {total_iters} rounds)")
    plt.xlabel("Nhãn Dự Đoán (Predicted)")
    plt.ylabel("Nhãn Thực Tế (Actual)")
    plt.tight_layout()
    cm_path = os.path.join(MODEL_DIR, "confusion_matrix.png")
    plt.savefig(cm_path, dpi=300)
    plt.close()
    print(f"[OK] Đã xuất biểu đồ Confusion Matrix tại: {cm_path}")

    # 2. Vẽ Top 15 đặc trưng quan trọng nhất (Feature Importance)
    importances = model.feature_importances_
    indices = np.argsort(importances)[::-1][:15]
    plt.figure(figsize=(10, 6))
    plt.title("Top 15 Đặc Trưng Quan Trọng Nhất Trong Phát Hiện Tấn Công Wi-Fi")
    plt.bar(range(len(indices)), importances[indices], align="center", color="teal")
    plt.xticks(range(len(indices)), [feature_names[i] for i in indices], rotation=45)
    plt.ylabel("Mức độ đóng góp (Split Importance)")
    plt.tight_layout()
    fi_path = os.path.join(MODEL_DIR, "feature_importance.png")
    plt.savefig(fi_path, dpi=300)
    plt.close()
    print(f"[OK] Đã xuất biểu đồ Feature Importance tại: {fi_path}")

    # 3. Lưu mô hình, danh sách cột đặc trưng và metadata lịch sử train
    joblib.dump(model, MODEL_PATH)
    joblib.dump(list(feature_names), FEATURES_PATH)

    if os.path.exists(CHECKPOINT_BOOSTER_PATH):
        os.remove(CHECKPOINT_BOOSTER_PATH)

    prev_meta = load_training_meta()
    meta = {
        "total_iterations": total_iters,
        "total_trees": total_trees,
        "sessions": int(prev_meta.get("sessions", 0)) + sessions_increment,
        "last_accuracy": round(float(acc), 6),
        "last_macro_f1": round(float(f1_macro), 6),
        "num_features": len(feature_names),
        "updated_at": datetime.now().isoformat(timespec="seconds"),
    }
    save_training_meta(meta)

    print(f"[OK] Đã lưu mô hình AI thành công tại: {MODEL_PATH}")
    print(f"[OK] Đã lưu thông tin phiên huấn luyện tại: {META_PATH}")
