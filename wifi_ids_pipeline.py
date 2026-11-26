import os
import sys
import pandas as pd
from tqdm import tqdm

from model import CreateModel, get_optimal_threads
from file_manager import (
    ID_TO_LABEL,
    CHECKPOINT_BOOSTER_PATH,
    clear_saved_training_state,
    evaluate_and_save,
    load_and_preprocess_data,
    load_model_for_inference,
    load_training_state,
    prepare_awid_dataset,
    preprocess_for_inference,
    save_mid_training_checkpoint,
)


def train_wifi_ids_model(
    X_train,
    y_train,
    n_estimators: int = 250,
    resume: bool = True,
    checkpoint_interval: int = 25,
):
    """
    Huấn luyện LightGBM với thanh tiến trình %, hỗ trợ tiếp tục từ lần cuối
    và tự động lưu checkpoint nếu bị gián đoạn.
    """
    feature_names = list(X_train.columns)
    init_model = None
    prev_iters = 0
    meta = {}

    if resume:
        init_model, prev_iters, meta = load_training_state(feature_names)

    print("\n" + "=" * 65)
    print(f"CẤU HÌNH MÁY: CPU {get_optimal_threads()} luồng | Dữ liệu: {len(X_train):,} mẫu x {len(feature_names)} features")
    if init_model is not None and prev_iters > 0:
        sessions = meta.get("sessions", "?")
        last_acc = meta.get("last_accuracy")
        acc_info = f" | Accuracy lần trước: {last_acc * 100:.2f}%" if last_acc is not None else ""
        print(f"TIẾP TỤC TRAIN: Đã có {prev_iters} vòng (phiên #{sessions}{acc_info})")
        print(f"MỤC TIÊU LẦN NÀY: +{n_estimators} vòng -> Tổng {prev_iters + n_estimators} vòng")
        bar_desc = f"Train tiếp (+{n_estimators} vòng)"
    else:
        print(f"TRAIN MỚI TỪ ĐẦU: {n_estimators} vòng ({n_estimators * 4} cây)")
        bar_desc = f"Train mới ({n_estimators} vòng)"
    print("=" * 65)

    model = CreateModel(n_estimators=n_estimators)

    # Dùng một lát cắt nhỏ của tập train để hiển thị loss trực tiếp trên thanh tiến trình
    monitor_size = min(15_000, len(X_train))
    eval_X = X_train.iloc[:monitor_size]
    eval_y = y_train.iloc[:monitor_size]

    latest_booster_ref = {"booster": None, "done_in_session": 0}

    pbar = tqdm(
        total=n_estimators,
        desc=bar_desc,
        unit="vòng",
        colour="cyan",
        dynamic_ncols=True,
        bar_format="{desc}: {percentage:3.0f}%|{bar:28}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}, {rate_fmt}{postfix}]",
    )

    def progress_callback(env):
        latest_booster_ref["booster"] = env.model
        done_now = (env.iteration - env.begin_iteration) + 1
        latest_booster_ref["done_in_session"] = done_now

        total_acc_iters = env.iteration + 1
        postfix = {"tổng": f"{total_acc_iters}v"}
        if env.evaluation_result_list:
            loss_val = env.evaluation_result_list[0][2]
            postfix["loss"] = f"{loss_val:.4f}"

        pbar.set_postfix(postfix, refresh=False)
        pbar.update(1)

        if checkpoint_interval > 0 and done_now % checkpoint_interval == 0 and done_now < n_estimators:
            save_mid_training_checkpoint(env.model, feature_names)

    interrupted = False
    try:
        model.fit(
            X_train,
            y_train,
            init_model=init_model,
            eval_X=eval_X,
            eval_y=eval_y,
            callbacks=[progress_callback],
        )
    except KeyboardInterrupt:
        interrupted = True
        pbar.close()
        done_now = latest_booster_ref["done_in_session"]
        print(f"\n[!] Đã tạm dừng ở vòng {done_now}/{n_estimators} trong phiên này.")
        if latest_booster_ref["booster"] is not None and done_now > 0:
            save_mid_training_checkpoint(latest_booster_ref["booster"], feature_names)
            print(
                f"[OK] Đã lưu checkpoint tạm ({prev_iters + done_now} vòng tích lũy) tại: "
                f"{CHECKPOINT_BOOSTER_PATH}"
            )
            print("    Chạy lại `python main.py` để tiếp tục từ đúng điểm đã dừng.")
        return None, done_now, True
    finally:
        if not interrupted:
            pbar.close()

    return model, n_estimators, False


def run_eval_only(use_cache: bool = True):
    """Đánh giá lại mô hình đã lưu trên tập Test mà không cần train lại."""
    model, feature_names, meta = load_model_for_inference()
    print(
        f"\n[OK] Đã tải model đã lưu ({meta.get('total_iterations', '?')} vòng, "
        f"phiên #{meta.get('sessions', '?')}, cập nhật {meta.get('updated_at', '?')})."
    )
    if not prepare_awid_dataset(download=False):
        sys.exit(1)
    _, _, X_test, y_test, _ = load_and_preprocess_data(use_cache=use_cache)
    evaluate_and_save(model, X_test[feature_names], y_test, feature_names, sessions_increment=0)


def run_predict(csv_path: str, output_path: str | None = None, chunksize: int = 200_000):
    """Sử dụng model đã lưu để dự đoán trên file CSV mới mà không cần train lại."""
    if not os.path.exists(csv_path):
        print(f"[LỖI] Không tìm thấy file đầu vào: {csv_path}")
        sys.exit(1)

    model, feature_names, meta = load_model_for_inference()
    print(
        f"\n[OK] Đã tải model để dự đoán ({meta.get('total_iterations', '?')} vòng, "
        f"Accuracy đã ghi nhận: {meta.get('last_accuracy', 0) * 100:.2f}%)."
    )

    file_size = os.path.getsize(csv_path)
    all_preds = []
    all_confs = []

    with open(csv_path, "rb") as f, tqdm(
        total=file_size,
        desc="Đang dự đoán",
        unit="B",
        unit_scale=True,
        unit_divisor=1024,
        colour="green",
        bar_format="{desc}: {percentage:3.0f}%|{bar:26}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}]",
    ) as pbar:
        last_pos = 0
        for chunk in pd.read_csv(f, header=None, na_values="?", low_memory=False, chunksize=chunksize):
            cur_pos = f.tell()
            if cur_pos > last_pos:
                pbar.update(min(cur_pos - last_pos, file_size - pbar.n))
                last_pos = cur_pos

            X_proc = preprocess_for_inference(chunk, feature_names)
            probs = model.predict_proba(X_proc)
            pred_ids = probs.argmax(axis=1)
            confs = probs.max(axis=1)
            all_preds.extend(pred_ids.tolist())
            all_confs.extend(confs.tolist())

        if pbar.n < file_size:
            pbar.update(file_size - pbar.n)

    labels = [ID_TO_LABEL[i] for i in all_preds]
    summary = pd.Series(labels).value_counts()
    print("\n" + "=" * 55)
    print(f"KẾT QUẢ DỰ ĐOÁN ({len(labels):,} gói tin):")
    for label_name, count in summary.items():
        pct = count / len(labels) * 100
        print(f"  - {label_name:<15}: {count:>10,} ({pct:6.2f}%)")
    print("=" * 55)

    if output_path:
        out_df = pd.DataFrame({"predicted_label": labels, "confidence": all_confs})
        out_df.to_csv(output_path, index=False)
        print(f"[OK] Đã xuất kết quả dự đoán ra file: {output_path}")


def run(
    n_estimators: int = 250,
    resume: bool = True,
    reset: bool = False,
    use_cache: bool = True,
    eval_only: bool = False,
    predict_path: str | None = None,
    output_path: str | None = None,
):
    if predict_path:
        run_predict(predict_path, output_path=output_path)
        return

    if eval_only:
        run_eval_only(use_cache=use_cache)
        return

    if reset:
        clear_saved_training_state()
        resume = False

    is_ready = prepare_awid_dataset(download=True)
    if not is_ready:
        sys.exit(1)

    X_train, y_train, X_test, y_test, _ = load_and_preprocess_data(use_cache=use_cache)

    wifi_model, _, interrupted = train_wifi_ids_model(
        X_train,
        y_train,
        n_estimators=n_estimators,
        resume=resume,
    )
    if interrupted or wifi_model is None:
        return

    evaluate_and_save(wifi_model, X_test, y_test, list(X_train.columns))
