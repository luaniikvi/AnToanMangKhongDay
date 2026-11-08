import os
import zipfile
import tarfile
import requests
from tqdm import tqdm
import numpy as np
import pandas as pd
import joblib
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, f1_score

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
MODEL_DIR = os.path.join(BASE_DIR, "saved_models")

TRAIN_FILE = os.path.join(DATA_DIR, "AWID-CLS-R-Trn.csv")
TEST_FILE = os.path.join(DATA_DIR, "AWID-CLS-R-Tst.csv")

# Nếu nhóm upload file zip của AWID lên GitHub/HuggingFace/Drive trực tiếp,
# hãy dán URL tải thẳng vào đây để code tự động tải về giống PyTorch:
DATASET_MIRROR_URL = ""  # Ví dụ: "https://huggingface.co/datasets/.../resolve/main/AWID-CLS-R.zip"




def download_file(url: str, dest_path: str):
    """Tải file từ URL với thanh tiến trình tqdm."""
    response = requests.get(url, stream=True, timeout=30)
    response.raise_for_status()
    total_size = int(response.headers.get("content-length", 0))

    with open(dest_path, "wb") as file, tqdm(
        desc=f"Đang tải {os.path.basename(dest_path)}",
        total=total_size,
        unit="iB",
        unit_scale=True,
        unit_divisor=1024,
    ) as bar:
        for data in response.iter_content(chunk_size=1024 * 64):
            size = file.write(data)
            bar.update(size)


def extract_archive(archive_path: str, extract_to: str):
    """Giải nén file .zip hoặc .tar.gz."""
    print(f"Đang giải nén {archive_path}...")
    if archive_path.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zip_ref:
            zip_ref.extractall(extract_to)
    elif archive_path.endswith((".tar.gz", ".tgz")):
        with tarfile.open(archive_path, "r:gz") as tar_ref:
            tar_ref.extractall(extract_to)


def prepare_awid_dataset(download: bool = True):
    """
    Kiểm tra sự tồn tại của tập AWID-CLS-R.
    Nếu chưa có -> tự động tải từ mirror hoặc hướng dẫn đặt file thủ công.
    """
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(MODEL_DIR, exist_ok=True)

    if os.path.exists(TRAIN_FILE) and os.path.exists(TEST_FILE):
        print(f"[OK] Đã tìm thấy dữ liệu AWID tại thư mục '{DATA_DIR}'.")
        return True

    print(f"[!] Không tìm thấy '{TRAIN_FILE}' hoặc '{TEST_FILE}'.")

    if download and DATASET_MIRROR_URL:
        try:
            archive_file = os.path.join(DATA_DIR, "awid_dataset.zip")
            download_file(DATASET_MIRROR_URL, archive_file)
            extract_archive(archive_file, DATA_DIR)
            os.remove(archive_file)
            if os.path.exists(TRAIN_FILE) and os.path.exists(TEST_FILE):
                print("[OK] Tải và giải nén dữ liệu thành công!")
                return True
        except Exception as e:
            print(f"[LỖI] Không thể tự động tải từ mirror: {e}")

    # Hướng dẫn nếu chưa có link mirror hoặc tải thất bại
    print("\n" + "=" * 65)
    print("HƯỚNG DẪN CUNG CẤP DỮ LIỆU AWID:")
    print("1. Tải bộ dữ liệu 'AWID-CLS-R' từ trang chủ nghiên cứu AWID hoặc Kaggle.")
    print("2. Giải nén và đặt 2 file sau vào đúng thư mục './data/':")
    print(f"   - {os.path.relpath(TRAIN_FILE)}")
    print(f"   - {os.path.relpath(TEST_FILE)}")
    print("3. Chạy lại chương trình này.")
    print("=" * 65 + "\n")
    return False


def load_and_preprocess_data():
    print("\n Đang đọc dữ liệu Train và Test...")
    # AWID không có header và dùng '?' cho giá trị khuyết thiếu
    df_train = pd.read_csv(TRAIN_FILE, header=None, na_values="?", low_memory=False)
    df_test = pd.read_csv(TEST_FILE, header=None, na_values="?", low_memory=False)

    print(f"Kích thước tập Train gốc: {df_train.shape}")
    print(f"Kích thước tập Test gốc : {df_test.shape}")

    # Xáo trộn ngẫu nhiên (Shuffle) tập Train để tránh lệch phân phối theo lô
    print(" Đang xáo trộn (Shuffle) tập Train và làm sạch dữ liệu...")
    df_train = df_train.sample(frac=1, random_state=42).reset_index(drop=True)

    # Tách Features (X) và Label (y)
    X_train = df_train.iloc[:, :-1]
    y_train = df_train.iloc[:, -1].astype(str).str.strip()

    X_test = df_test.iloc[:, :-1]
    y_test = df_test.iloc[:, -1].astype(str).str.strip()

    del df_train, df_test  # Giải phóng RAM ngay lập tức

    # 1. Loại bỏ các cột có > 50% giá trị thiếu (NaN)
    threshold = 0.5 * len(X_train)
    valid_cols = X_train.columns[X_train.isnull().sum() < threshold]
    X_train = X_train[valid_cols].copy()
    X_test = X_test[valid_cols].copy()

    # 2. Điền giá trị thiếu còn lại bằng 0
    X_train.fillna(0, inplace=True)
    X_test.fillna(0, inplace=True)

    # 3. Chuyển đổi các cột mã Hex (vd: '0x001a') sang số nguyên, xóa các cột chuỗi tĩnh (MAC/SSID)
    cols_to_drop = []
    for col in X_train.columns:
        if X_train[col].dtype == "object":
            try:
                X_train[col] = X_train[col].apply(
                    lambda x: int(str(x), 16) if str(x).startswith("0x") else float(x)
                )
                X_test[col] = X_test[col].apply(
                    lambda x: int(str(x), 16) if str(x).startswith("0x") else float(x)
                )
            except (ValueError, TypeError):
                cols_to_drop.append(col)

    X_train.drop(columns=cols_to_drop, inplace=True)
    X_test.drop(columns=cols_to_drop, inplace=True)

    # 4. Loại bỏ các cột hằng số (chỉ có 1 giá trị duy nhất trên toàn bộ tập train)
    constant_cols = [col for col in X_train.columns if X_train[col].nunique() <= 1]
    X_train.drop(columns=constant_cols, inplace=True)
    X_test.drop(columns=constant_cols, inplace=True)

    # Đảm bảo tên cột là kiểu chuỗi (string) để tương thích hoàn toàn với LightGBM
    X_train.columns = [f"feat_{c}" for c in X_train.columns]
    X_test.columns = [f"feat_{c}" for c in X_test.columns]

    # 5. Mã hóa nhãn (Label Encoding)
    label_mapping = {
        "normal": 0,
        "flooding": 1,
        "impersonation": 2,
        "injection": 3,
    }
    y_train_encoded = y_train.map(label_mapping)
    y_test_encoded = y_test.map(label_mapping)

    # Loại bỏ các dòng có nhãn lạ (nếu có)
    valid_train_idx = y_train_encoded.notnull()
    X_train = X_train[valid_train_idx]
    y_train_encoded = y_train_encoded[valid_train_idx].astype(int)

    valid_test_idx = y_test_encoded.notnull()
    X_test = X_test[valid_test_idx]
    y_test_encoded = y_test_encoded[valid_test_idx].astype(int)

    print(f"Số đặc trưng giữ lại sau tiền xử lý: {X_train.shape[1]} features")
    return X_train, y_train_encoded, X_test, y_test_encoded, label_mapping

def evaluate_and_save(model, X_test, y_test, feature_names):
    print("\n Đang đánh giá mô hình trên tập Test độc lập...")
    y_pred = model.predict(X_test)

    target_names = ["Normal", "Flooding", "Impersonation", "Injection"]

    acc = accuracy_score(y_test, y_pred)
    f1_macro = f1_score(y_test, y_pred, average="macro")

    print("\n" + "=" * 60)
    print(f"ĐỘ CHÍNH XÁC TỔNG THỂ (Accuracy): {acc * 100:.2f}%")
    print(f"F1-SCORE TRUNG BÌNH (Macro F1)  : {f1_macro * 100:.2f}%")
    print("=" * 60)
    print("\nBÁO CÁO CHI TIẾT TỪNG LỚP TẤN CÔNG:")
    print(classification_report(y_test, y_pred, target_names=target_names, digits=4))

    # 1. Vẽ và lưu Ma trận nhầm lẫn (Confusion Matrix)
    cm = confusion_matrix(y_test, y_pred)
    plt.figure(figsize=(8, 6))
    sns.heatmap(
        cm,
        annot=True,
        fmt="d",
        cmap="Blues",
        xticklabels=target_names,
        yticklabels=target_names,
    )
    plt.title("Confusion Matrix - Wi-Fi Attack Detection (LightGBM)")
    plt.xlabel("Nhãn Dự Đoán (Predicted)")
    plt.ylabel("Nhãn Thực Tế (Actual)")
    plt.tight_layout()
    cm_path = os.path.join(MODEL_DIR, "confusion_matrix.png")
    plt.savefig(cm_path, dpi=300)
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
    print(f"[OK] Đã xuất biểu đồ Feature Importance tại: {fi_path}")

    # 3. Lưu mô hình và danh sách cột đặc trưng ra đĩa để làm Demo
    model_path = os.path.join(MODEL_DIR, "wifi_ids_lgbm.pkl")
    features_path = os.path.join(MODEL_DIR, "model_features.pkl")

    joblib.dump(model, model_path)
    joblib.dump(feature_names, features_path)
    print(f"[OK] Đã lưu mô hình AI thành công tại: {model_path}")
