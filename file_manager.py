"""AWID dataset I/O, shared numeric conversion and trusted model artifacts."""

import json
import os
import shutil
import tarfile
import zipfile

import joblib
import numpy as np
import pandas as pd
from tqdm import tqdm
from tqdm.utils import CallbackIOWrapper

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
TARGET_NAMES = [name.title() for name in LABEL_MAPPING]
CSV_CHUNK_ROWS = 200_000

# Optional direct ZIP mirror for the training CLI. No download by default.
DATASET_MIRROR_URL = os.environ.get("AWID_DATASET_MIRROR_URL", "")


def _download_dataset():
    """Download an optional mirror without retaining a second copy of the archive."""
    from tempfile import TemporaryFile
    from urllib.request import urlopen

    with TemporaryFile() as archive:
        with (
            urlopen(DATASET_MIRROR_URL, timeout=30) as response,
            tqdm.wrapattr(
                archive,
                "write",
                total=int(response.headers.get("content-length", 0)),
                desc="Đang tải awid_dataset.zip",
                colour="cyan",
            ) as output,
        ):
            shutil.copyfileobj(response, output, length=64 * 1024)
        archive.seek(0)
        with zipfile.ZipFile(archive) as dataset:
            dataset.extractall(DATA_DIR)


def _extract_single_csv_from_targz(targz_path: str, dest_csv_path: str):
    """Giải nén file dữ liệu chính bên trong gói .tar.gz con thành file .csv."""
    with tarfile.open(targz_path, "r|gz") as tar_ref:
        for member in tar_ref:
            if not member.isfile():
                continue
            src_stream = tar_ref.extractfile(member)
            if src_stream is None:
                continue
            tmp_dest = dest_csv_path + ".tmp"
            with (
                open(tmp_dest, "wb") as out_f,
                tqdm.wrapattr(
                    out_f,
                    "write",
                    total=member.size,
                    colour="green",
                    desc=f"Giải nén {os.path.basename(dest_csv_path)}",
                ) as output,
            ):
                shutil.copyfileobj(src_stream, output, length=1024 * 1024)
            os.replace(tmp_dest, dest_csv_path)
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
    extracted_nested = set()
    needed_names = {
        name
        for name, (nested_path, csv_path) in targets.items()
        if not os.path.exists(csv_path) and not os.path.exists(nested_path)
    }

    if needed_names and os.path.exists(archive_path):
        total_bytes = os.path.getsize(archive_path)
        print(
            f"\n[*] Đang trích xuất tập AWID-CLS-R từ '{os.path.basename(archive_path)}' (bỏ qua bản Full)..."
        )
        with (
            open(archive_path, "rb") as raw_f,
            tqdm(
                total=total_bytes,
                desc="Đọc DATASET.tar.gz",
                unit="B",
                unit_scale=True,
                unit_divisor=1024,
                colour="cyan",
                bar_format="{desc}: {percentage:3.0f}%|{bar:26}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}]",
            ) as pbar,
        ):
            reader = CallbackIOWrapper(pbar.update, raw_f, "read")
            with tarfile.open(fileobj=reader, mode="r|gz") as tar_ref:
                for member in tar_ref:
                    base = os.path.basename(member.name)
                    if member.isfile() and base in needed_names:
                        nested_path, _ = targets[base]
                        src_stream = tar_ref.extractfile(member)
                        if src_stream is not None:
                            tmp_nested = nested_path + ".tmp"
                            with open(tmp_nested, "wb") as out_f:
                                shutil.copyfileobj(src_stream, out_f, length=1024 * 1024)
                            os.replace(tmp_nested, nested_path)
                            extracted_nested.add(nested_path)
                            needed_names.discard(base)
                            if not needed_names:
                                break

    for nested_path, csv_path in targets.values():
        if os.path.exists(csv_path):
            continue
        if os.path.exists(nested_path):
            _extract_single_csv_from_targz(nested_path, csv_path)
            if nested_path in extracted_nested:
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
            _download_dataset()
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


def parse_float32(series: pd.Series) -> pd.Series | None:
    """
    Chuyển nhanh một cột sang float32 (hỗ trợ cả mã Hex '0x...').
    Dùng mapping trên giá trị duy nhất để nhanh hơn .apply() hàng chục lần và tiết kiệm RAM.
    """
    if pd.api.types.is_numeric_dtype(series):
        return series if series.dtype == np.float32 else series.astype(np.float32)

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
            return None

    return series.map(mapping).astype(np.float32)


def _get_files_fingerprint() -> dict:
    train_stat = os.stat(TRAIN_FILE)
    test_stat = os.stat(TEST_FILE)
    return {
        "train_size": train_stat.st_size,
        "train_mtime": train_stat.st_mtime,
        "test_size": test_stat.st_size,
        "test_mtime": test_stat.st_mtime,
    }


def read_csv_chunks(filepath: str, desc: str, chunksize: int = CSV_CHUNK_ROWS):
    """Stream the headerless AWID CSV used by the training and prediction CLI."""
    with (
        open(filepath, "rb") as source,
        tqdm(
            total=os.path.getsize(filepath),
            desc=desc,
            unit="B",
            unit_scale=True,
            unit_divisor=1024,
            colour="blue",
            bar_format="{desc}: {percentage:3.0f}%|{bar:26}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}]",
        ) as progress,
        pd.read_csv(source, header=None, na_values="?", low_memory=False, chunksize=chunksize) as reader,
    ):
        for chunk in reader:
            progress.update(source.tell() - progress.n)
            yield chunk


def _read_split(path: str, name: str, chunksize: int, columns: pd.Index | None = None):
    """A malformed column in any chunk excludes it from the entire split."""
    parts, labels = [], []
    training = columns is None
    rejected = set(SESSION_LEAKAGE_COLS)
    for chunk in read_csv_chunks(path, f"Đọc {name} CSV", chunksize):
        labels.append(chunk.iloc[:, -1].astype(str).str.strip())
        if columns is None:
            columns = chunk.columns[:-1]
        converted = {}
        for col in columns:
            if col in rejected:
                continue
            parsed = parse_float32(chunk[col])
            if parsed is None:
                rejected.add(col)
            elif not training or parsed.notna().any():
                # A sparse training field can first appear in a later chunk.
                converted[col] = parsed
        parts.append(pd.DataFrame(converted, index=chunk.index))
        width = chunk.shape[1]
        del chunk, converted

    # Restore the original order after joining chunks with different sparse columns.
    features = pd.concat(parts, ignore_index=True)
    del parts
    kept = [col for col in columns if col in features and col not in rejected]
    if training:
        kept = [col for col in kept if features[col].nunique(dropna=True) > 1]
    features = features[kept]
    print(f"Kích thước tập {name} gốc: ({len(features):,}, {width})")
    return features, pd.concat(labels, ignore_index=True)


def _encode_split(features, labels):
    encoded = labels.map(LABEL_MAPPING)
    valid = encoded.notna()
    if not valid.all():
        features = features.loc[valid].reset_index(drop=True)
        encoded = encoded.loc[valid].reset_index(drop=True)
    features.columns = [f"feat_{col}" for col in features.columns]
    return features, encoded.astype(np.int32)


def load_and_preprocess_data(use_cache: bool = True, chunksize: int = CSV_CHUNK_ROWS):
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
        # A stale cache can contain both full splits. Release it before parsing the new files.
        cached = None

    print("\n[*] Đang đọc và tối ưu bộ nhớ dữ liệu Train & Test (float32, giữ NaN gốc cho LightGBM)...")
    train, train_labels = _read_split(TRAIN_FILE, "Train", chunksize)
    test, test_labels = _read_split(TEST_FILE, "Test", chunksize, train.columns)
    X_train, y_train_encoded = _encode_split(train[test.columns], train_labels)
    X_test, y_test_encoded = _encode_split(test, test_labels)
    del train, test, train_labels, test_labels

    print("[*] Đang xáo trộn (Shuffle) tập Train...")
    rng = np.random.default_rng(42)
    perm = rng.permutation(len(X_train))
    X_train = X_train.iloc[perm].reset_index(drop=True)
    y_train_encoded = y_train_encoded.iloc[perm].reset_index(drop=True)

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
    converted = {}
    for name in feature_names:
        index = int(name.split("_", 1)[1])
        parsed = parse_float32(df_raw.iloc[:, index])
        # The original CLI substitutes NaN here. The API rejects malformed values.
        converted[name] = parsed if parsed is not None else np.float32(np.nan)
    return pd.DataFrame(converted, index=df_raw.index, dtype=np.float32)
