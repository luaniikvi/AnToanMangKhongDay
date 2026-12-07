import gc
import json
import os
import tarfile
import zipfile
from datetime import datetime

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd
from tqdm import tqdm

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
MODEL_DIR = os.path.join(BASE_DIR, "saved_models")

TRAIN_FILE = os.path.join(DATA_DIR, "AWID-CLS-R-Trn.csv")
TEST_FILE = os.path.join(DATA_DIR, "AWID-CLS-R-Tst.csv")
DATASET_ARCHIVE = os.path.join(DATA_DIR, "DATASET.tar.gz")

CACHE_FILE = os.path.join(MODEL_DIR, "preprocessed_data.joblib")
CACHE_VERSION = 2  # Tăng version khi thay đổi logic chọn cột/tiền xử lý

# Các cột rò rỉ phiên đo hoặc gây học vẹt theo phiên:
# - 3: frame.time_epoch (timestamp tuyệt đối)
# - 4, 5: frame.time_delta / displayed (lệch phân phối theo tốc độ phiên đo)
# - 6: frame.time_relative (thời gian trôi từ đầu phiên capture)
# - 37: radiotap.mactime (bộ đếm đồng hồ phần cứng)
# - 74: wlan.duration (khác công cụ/cấu hình giữa Train & Test)
# - 81: wlan.seq (số thứ tự gói tin theo phiên)
# - 106: wlan.fixed.timestamp (TSF timer của AP)
# - 139, 141: wlan.wep.iv & wlan.wep.icv (giá trị ngẫu nhiên/CRC 24-32 bit dễ học vẹt)
SESSION_LEAKAGE_COLS = {3, 4, 5, 6, 37, 74, 81, 106, 139, 141}
MODEL_PATH = os.path.join(MODEL_DIR, "wifi_ids_lgbm.pkl")
FEATURES_PATH = os.path.join(MODEL_DIR, "model_features.pkl")
CHECKPOINT_BOOSTER_PATH = os.path.join(MODEL_DIR, "checkpoint_latest.txt")
META_PATH = os.path.join(MODEL_DIR, "training_meta.json")

LABEL_MAPPING = {
    "normal": 0,
    "flooding": 1,
    "impersonation": 2,
    "injection": 3,
}
ID_TO_LABEL = {v: k for k, v in LABEL_MAPPING.items()}
TARGET_NAMES = ["Normal", "Flooding", "Impersonation", "Injection"]

# Nếu nhóm upload file zip của AWID lên GitHub/HuggingFace/Drive trực tiếp,
# hãy dán URL tải thẳng vào đây để code tự động tải về giống PyTorch:
DATASET_MIRROR_URL = ""  # Ví dụ: "https://huggingface.co/datasets/.../resolve/main/AWID-CLS-R.zip"


def download_file(url: str, dest_path: str):
    """Tải file từ URL với thanh tiến trình tqdm."""
    import requests

    response = requests.get(url, stream=True, timeout=30)
    response.raise_for_status()
    total_size = int(response.headers.get("content-length", 0))

    with open(dest_path, "wb") as file, tqdm(
        desc=f"Đang tải {os.path.basename(dest_path)}",
        total=total_size,
        unit="iB",
        unit_scale=True,
        unit_divisor=1024,
        colour="cyan",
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


class _ProgressFileReader:
    """Wrapper đọc file nhị phân để cập nhật thanh tiến trình tqdm."""

    def __init__(self, raw_file, pbar: tqdm):
        self._raw = raw_file
        self._pbar = pbar

    def read(self, size: int = -1) -> bytes:
        data = self._raw.read(size)
        if data:
            self._pbar.update(len(data))
        return data

    def __getattr__(self, name):
        return getattr(self._raw, name)


def _extract_single_csv_from_targz(targz_path: str, dest_csv_path: str):
    """Giải nén file dữ liệu chính bên trong gói .tar.gz con thành file .csv."""
    import shutil

    with tarfile.open(targz_path, "r|gz") as tar_ref:
        for member in tar_ref:
            if not member.isfile():
                continue
            src_stream = tar_ref.extractfile(member)
            if src_stream is None:
                continue
            tmp_dest = dest_csv_path + ".tmp"
            with tqdm(
                total=member.size,
                desc=f"Giải nén {os.path.basename(dest_csv_path)}",
                unit="B",
                unit_scale=True,
                unit_divisor=1024,
                colour="green",
                bar_format="{desc}: {percentage:3.0f}%|{bar:26}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}]",
            ) as pbar, open(tmp_dest, "wb") as out_f:
                while True:
                    buf = src_stream.read(1024 * 1024)
                    if not buf:
                        break
                    out_f.write(buf)
                    pbar.update(len(buf))
            shutil.move(tmp_dest, dest_csv_path)
            return
    raise RuntimeError(f"Không tìm thấy file dữ liệu nào bên trong '{targz_path}'.")


def _extract_awid_cls_r_from_dataset_archive(archive_path: str) -> bool:
    """
    Quét data/DATASET.tar.gz (AWID 2) và chỉ trích xuất 2 gói Reduced classification:
    AWID-CLS-R-Trn.tar.gz và AWID-CLS-R-Tst.tar.gz (tránh giải nén bản Full quá nặng).
    """
    targets = {
        "AWID-CLS-R-Trn.tar.gz": (os.path.join(DATA_DIR, "AWID-CLS-R-Trn.tar.gz"), TRAIN_FILE),
        "AWID-CLS-R-Tst.tar.gz": (os.path.join(DATA_DIR, "AWID-CLS-R-Tst.tar.gz"), TEST_FILE),
    }
    extracted_nested: list[tuple[str, str]] = []
    needed_names = {
        name for name, (nested_path, csv_path) in targets.items()
        if not os.path.exists(csv_path) and not os.path.exists(nested_path)
    }

    if needed_names and os.path.exists(archive_path):
        total_bytes = os.path.getsize(archive_path)
        print(f"\n[*] Đang trích xuất tập AWID-CLS-R từ '{os.path.basename(archive_path)}' (bỏ qua bản Full)...")
        with open(archive_path, "rb") as raw_f, tqdm(
            total=total_bytes,
            desc="Đọc DATASET.tar.gz",
            unit="B",
            unit_scale=True,
            unit_divisor=1024,
            colour="cyan",
            bar_format="{desc}: {percentage:3.0f}%|{bar:26}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}]",
        ) as pbar:
            reader = _ProgressFileReader(raw_f, pbar)
            with tarfile.open(fileobj=reader, mode="r|gz") as tar_ref:
                for member in tar_ref:
                    base = os.path.basename(member.name)
                    if member.isfile() and base in needed_names:
                        nested_path, _ = targets[base]
                        src_stream = tar_ref.extractfile(member)
                        if src_stream is not None:
                            tmp_nested = nested_path + ".tmp"
                            with open(tmp_nested, "wb") as out_f:
                                while True:
                                    buf = src_stream.read(1024 * 1024)
                                    if not buf:
                                        break
                                    out_f.write(buf)
                            os.replace(tmp_nested, nested_path)
                            extracted_nested.append((base, nested_path))
                            needed_names.discard(base)
                            if not needed_names:
                                break

    for base, (nested_path, csv_path) in targets.items():
        if os.path.exists(csv_path):
            continue
        if os.path.exists(nested_path):
            _extract_single_csv_from_targz(nested_path, csv_path)
            if any(p == nested_path for _, p in extracted_nested):
                os.remove(nested_path)

    return os.path.exists(TRAIN_FILE) and os.path.exists(TEST_FILE)


def prepare_awid_dataset(download: bool = True):
    """
    Kiểm tra sự tồn tại của tập AWID-CLS-R.
    Nếu chưa có -> tự động trích xuất từ DATASET.tar.gz (AWID 2), tải từ mirror hoặc hướng dẫn thủ công.
    """
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(MODEL_DIR, exist_ok=True)

    if os.path.exists(TRAIN_FILE) and os.path.exists(TEST_FILE):
        print(f"[OK] Đã tìm thấy dữ liệu AWID tại thư mục '{DATA_DIR}'.")
        return True

    if os.path.exists(DATASET_ARCHIVE) or (
        os.path.exists(os.path.join(DATA_DIR, "AWID-CLS-R-Trn.tar.gz"))
        and os.path.exists(os.path.join(DATA_DIR, "AWID-CLS-R-Tst.tar.gz"))
    ):
        try:
            if _extract_awid_cls_r_from_dataset_archive(DATASET_ARCHIVE):
                print(f"[OK] Đã chuẩn bị xong dữ liệu AWID 2 (AWID-CLS-R) tại '{DATA_DIR}'!")
                return True
        except Exception as e:
            print(f"[LỖI] Không thể trích xuất từ '{DATASET_ARCHIVE}': {e}")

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

    print("\n" + "=" * 65)
    print("HƯỚNG DẪN CUNG CẤP DỮ LIỆU AWID:")
    print("1. Tải bộ dữ liệu 'AWID-CLS-R' từ trang chủ nghiên cứu AWID hoặc Kaggle.")
    print("2. Giải nén và đặt 2 file sau vào đúng thư mục './data/':")
    print(f"   - {os.path.relpath(TRAIN_FILE)}")
    print(f"   - {os.path.relpath(TEST_FILE)}")
    print("3. Chạy lại chương trình này.")
    print("=" * 65 + "\n")
    return False


def _parse_series_to_float32(series: pd.Series) -> tuple[pd.Series | None, bool]:
    """
    Chuyển nhanh một cột sang float32 (hỗ trợ cả mã Hex '0x...').
    Dùng mapping trên giá trị duy nhất để nhanh hơn .apply() hàng chục lần và tiết kiệm RAM.
    """
    if pd.api.types.is_numeric_dtype(series):
        return series.astype(np.float32), True

    uniques = series.dropna().unique()
    mapping: dict = {}
    for val in uniques:
        text = str(val).strip()
        try:
            if text.startswith(("0x", "0X")):
                mapping[val] = float(int(text, 16))
            else:
                mapping[val] = float(text)
        except (ValueError, TypeError):
            return None, False

    converted = series.map(mapping).astype(np.float32)
    return converted, True


def _get_files_fingerprint() -> dict:
    train_stat = os.stat(TRAIN_FILE)
    test_stat = os.stat(TEST_FILE)
    return {
        "train_size": train_stat.st_size,
        "train_mtime": train_stat.st_mtime,
        "test_size": test_stat.st_size,
        "test_mtime": test_stat.st_mtime,
    }


def _read_csv_in_chunks(
    filepath: str,
    desc: str,
    chunksize: int = 200_000,
    keep_cols: list | None = None,
    has_label: bool = True,
):
    """Đọc CSV theo từng khối nhỏ với thanh tiến trình theo dung lượng file."""
    file_size = os.path.getsize(filepath)
    with open(filepath, "rb") as f, tqdm(
        total=file_size,
        desc=desc,
        unit="B",
        unit_scale=True,
        unit_divisor=1024,
        colour="blue",
        bar_format="{desc}: {percentage:3.0f}%|{bar:26}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}]",
    ) as pbar:
        last_pos = 0
        reader = pd.read_csv(
            f,
            header=None,
            na_values="?",
            low_memory=False,
            chunksize=chunksize,
        )
        for chunk in reader:
            cur_pos = f.tell()
            if cur_pos > last_pos:
                pbar.update(min(cur_pos - last_pos, file_size - pbar.n))
                last_pos = cur_pos

            if has_label:
                y_chunk = chunk.iloc[:, -1].astype(str).str.strip()
                X_chunk = chunk.iloc[:, :-1] if keep_cols is None else chunk[keep_cols]
            else:
                y_chunk = None
                X_chunk = chunk if keep_cols is None else chunk[keep_cols]

            yield X_chunk, y_chunk

        if pbar.n < file_size:
            pbar.update(file_size - pbar.n)


def load_and_preprocess_data(use_cache: bool = True, chunksize: int = 200_000):
    """
    Đọc và tiền xử lý tập AWID theo từng khối (tối ưu cho RAM 16GB, ép kiểu float32)
    và lưu cache để các lần train tiếp theo tải lại chỉ trong vài giây.
    """
    os.makedirs(MODEL_DIR, exist_ok=True)
    fingerprint = _get_files_fingerprint()

    if use_cache and os.path.exists(CACHE_FILE):
        try:
            print("\n[*] Đang kiểm tra cache dữ liệu đã tiền xử lý...")
            cached = joblib.load(CACHE_FILE)
            if cached.get("cache_version") == CACHE_VERSION and cached.get("fingerprint") == fingerprint:
                print(
                    f"[OK] Tải nhanh từ cache ({cached['X_train'].shape[0]:,} train, "
                    f"{cached['X_test'].shape[0]:,} test, {cached['X_train'].shape[1]} features)."
                )
                return (
                    cached["X_train"],
                    cached["y_train"],
                    cached["X_test"],
                    cached["y_test"],
                    cached["label_mapping"],
                )
            print("[!] Dữ liệu hoặc bộ lọc đặc trưng đã cập nhật, tiến hành xử lý lại từ CSV...")
        except Exception as e:
            print(f"[!] Không đọc được cache ({e}), xử lý lại từ CSV...")

    print("\n[*] Đang đọc và tối ưu bộ nhớ dữ liệu Train & Test (float32, giữ NaN gốc cho LightGBM)...")
    train_chunks = []
    y_train_chunks = []
    non_null_counts = None
    total_train_rows = 0
    bad_cols: set = set(SESSION_LEAKAGE_COLS)
    all_feature_cols: list | None = None

    for X_chunk, y_chunk in _read_csv_in_chunks(
        TRAIN_FILE, desc="Đọc Train CSV", chunksize=chunksize, has_label=True
    ):
        if all_feature_cols is None:
            all_feature_cols = list(X_chunk.columns)
            non_null_counts = pd.Series(0, index=all_feature_cols, dtype=np.int64)

        total_train_rows += len(X_chunk)
        non_null_counts += X_chunk.notnull().sum()

        converted_dict = {}
        for col in all_feature_cols:
            if col in bad_cols:
                continue
            parsed, ok = _parse_series_to_float32(X_chunk[col])
            if not ok:
                bad_cols.add(col)
            else:
                converted_dict[col] = parsed

        train_chunks.append(pd.DataFrame(converted_dict, index=X_chunk.index))
        y_train_chunks.append(y_chunk)

    assert all_feature_cols is not None and non_null_counts is not None

    # 1. Giữ lại TẤT CẢ các cột số/hex có dữ liệu (kể cả khi NaN > 50% vì chứa các trường
    #    Management/WEP/Payload rất quan trọng), chỉ bỏ cột rỗng 100%, cột chuỗi và cột rò rỉ phiên.
    valid_cols = [
        col for col in all_feature_cols
        if col not in bad_cols and non_null_counts[col] > 0
    ]

    print(f"Kích thước tập Train gốc: ({total_train_rows:,}, {len(all_feature_cols) + 1})")

    # Ghép các chunk train đã ép float32 (giữ nguyên NaN để LightGBM xử lý tự nhiên)
    X_train_parts = [chunk[valid_cols].astype(np.float32) for chunk in train_chunks]
    del train_chunks
    gc.collect()

    X_train = pd.concat(X_train_parts, ignore_index=True)
    y_train = pd.concat(y_train_chunks, ignore_index=True)
    del X_train_parts, y_train_chunks
    gc.collect()

    # Đọc tập Test chỉ với các cột valid_cols để tiết kiệm RAM tối đa
    test_chunks = []
    y_test_chunks = []
    test_bad_cols: set = set()

    for X_chunk, y_chunk in _read_csv_in_chunks(
        TEST_FILE, desc="Đọc Test  CSV", chunksize=chunksize, keep_cols=valid_cols, has_label=True
    ):
        converted_dict = {}
        for col in valid_cols:
            if col in test_bad_cols:
                continue
            parsed, ok = _parse_series_to_float32(X_chunk[col])
            if not ok:
                test_bad_cols.add(col)
            else:
                converted_dict[col] = parsed
        test_chunks.append(pd.DataFrame(converted_dict, index=X_chunk.index))
        y_test_chunks.append(y_chunk)

    if test_bad_cols:
        valid_cols = [c for c in valid_cols if c not in test_bad_cols]
        X_train.drop(columns=list(test_bad_cols), inplace=True, errors="ignore")

    X_test_parts = [chunk[valid_cols].astype(np.float32) for chunk in test_chunks]
    del test_chunks
    gc.collect()

    X_test = pd.concat(X_test_parts, ignore_index=True)
    y_test = pd.concat(y_test_chunks, ignore_index=True)
    del X_test_parts, y_test_chunks
    gc.collect()

    print(f"Kích thước tập Test gốc : ({len(X_test):,}, {len(all_feature_cols) + 1})")

    # 2. Loại bỏ các cột hằng số trên tập train (bỏ qua NaN khi đếm giá trị duy nhất)
    constant_cols = [col for col in X_train.columns if X_train[col].nunique(dropna=True) <= 1]
    if constant_cols:
        X_train.drop(columns=constant_cols, inplace=True)
        X_test.drop(columns=constant_cols, inplace=True)

    # 3. Đảm bảo tên cột là kiểu chuỗi (feat_<index>)
    X_train.columns = [f"feat_{c}" for c in X_train.columns]
    X_test.columns = [f"feat_{c}" for c in X_test.columns]

    # 4. Mã hóa nhãn (Label Encoding)
    y_train_encoded = y_train.map(LABEL_MAPPING)
    y_test_encoded = y_test.map(LABEL_MAPPING)

    valid_train_idx = y_train_encoded.notnull().to_numpy()
    X_train = X_train.loc[valid_train_idx].reset_index(drop=True)
    y_train_encoded = y_train_encoded.loc[valid_train_idx].astype(np.int32).reset_index(drop=True)

    valid_test_idx = y_test_encoded.notnull().to_numpy()
    X_test = X_test.loc[valid_test_idx].reset_index(drop=True)
    y_test_encoded = y_test_encoded.loc[valid_test_idx].astype(np.int32).reset_index(drop=True)

    # 5. Xáo trộn tập Train bằng hoán vị chỉ mục (ít tốn RAM hơn sample DataFrame gốc)
    print("[*] Đang xáo trộn (Shuffle) tập Train...")
    rng = np.random.default_rng(42)
    perm = rng.permutation(len(X_train))
    X_train = X_train.iloc[perm].reset_index(drop=True)
    y_train_encoded = y_train_encoded.iloc[perm].reset_index(drop=True)
    gc.collect()

    print(f"[OK] Số đặc trưng giữ lại sau tiền xử lý: {X_train.shape[1]} features")

    if use_cache:
        print("[*] Đang lưu cache dữ liệu để các lần train sau khởi động tức thì...")
        joblib.dump(
            {
                "cache_version": CACHE_VERSION,
                "fingerprint": fingerprint,
                "X_train": X_train,
                "y_train": y_train_encoded,
                "X_test": X_test,
                "y_test": y_test_encoded,
                "label_mapping": LABEL_MAPPING,
            },
            CACHE_FILE,
            compress=1,
        )
        print(f"[OK] Đã lưu cache tại: {CACHE_FILE}")

    return X_train, y_train_encoded, X_test, y_test_encoded, LABEL_MAPPING


def load_training_meta() -> dict:
    if os.path.exists(META_PATH):
        try:
            with open(META_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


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


def load_model_for_inference():
    """Tải mô hình đã lưu để đánh giá hoặc dự đoán mà không cần train lại."""
    if not os.path.exists(MODEL_PATH) or not os.path.exists(FEATURES_PATH):
        raise FileNotFoundError(
            f"Chưa tìm thấy model đã lưu tại '{MODEL_PATH}'. Hãy chạy train trước ít nhất 1 lần."
        )
    model = joblib.load(MODEL_PATH)
    feature_names = joblib.load(FEATURES_PATH)
    meta = load_training_meta()
    return model, feature_names, meta


def preprocess_for_inference(df_raw: pd.DataFrame, feature_names: list[str]) -> pd.DataFrame:
    """Tiền xử lý dữ liệu CSV thô theo đúng danh sách đặc trưng của mô hình đã lưu."""
    col_indices = [int(name.split("_", 1)[1]) for name in feature_names]
    selected = df_raw.iloc[:, col_indices].copy()
    selected.columns = feature_names

    for col in feature_names:
        parsed, ok = _parse_series_to_float32(selected[col])
        if ok and parsed is not None:
            selected[col] = parsed.astype(np.float32)
        else:
            selected[col] = np.float32(np.nan)

    return selected


def evaluate_and_save(model, X_test, y_test, feature_names, sessions_increment: int = 1):
    # Inference must not import the plotting/training-report stack at startup.
    import matplotlib.pyplot as plt
    import seaborn as sns
    from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score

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
