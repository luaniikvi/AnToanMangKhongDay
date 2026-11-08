from lightgbm import LGBMClassifier


def CreateModel() -> LGBMClassifier:
    return LGBMClassifier(
            objective="multiclass",
            num_class=4,
            n_estimators=150,          # 150 cây quyết định
            max_depth=7,               # Khống chế độ sâu để chống học vẹt
            num_leaves=45,             # Số nút lá tối đa mỗi cây
            learning_rate=0.08,        # Tốc độ học
            subsample=0.8,             # Lấy 80% mẫu ngẫu nhiên cho mỗi cây
            colsample_bytree=0.8,      # Lấy 80% đặc trưng ngẫu nhiên cho mỗi cây
            class_weight="balanced",   # Cân bằng trọng số cho các lớp tấn công thiểu số
            random_state=42,
            n_jobs=-1,                 # Sử dụng tối đa luồng CPU
            verbose=50                 # In tiến trình mỗi 50 vòng lặp
        )