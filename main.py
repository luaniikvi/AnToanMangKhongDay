import argparse
import wifi_ids_pipeline as program


def parse_args():
    parser = argparse.ArgumentParser(
        description="Wi-Fi IDS (LightGBM) - Tối ưu cho Laptop (Ryzen 5 5600H / 16GB RAM) & hỗ trợ train tiếp."
    )
    parser.add_argument(
        "--rounds",
        type=int,
        default=250,
        help="Số vòng (n_estimators) huấn luyện thêm trong phiên này (mặc định: 250).",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Xóa model/checkpoint cũ để train lại từ đầu.",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Đọc và tiền xử lý lại trực tiếp từ file CSV thay vì dùng cache.",
    )
    parser.add_argument(
        "--eval-only",
        action="store_true",
        help="Chỉ tải model đã lưu để đánh giá trên tập Test (không train lại).",
    )
    parser.add_argument(
        "--predict",
        type=str,
        default=None,
        help="Đường dẫn file CSV cần dự đoán bằng model đã lưu (không train lại).",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Đường dẫn file CSV xuất kết quả khi dùng --predict.",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    program.run(
        n_estimators=args.rounds,
        resume=not args.reset,
        reset=args.reset,
        use_cache=not args.no_cache,
        eval_only=args.eval_only,
        predict_path=args.predict,
        output_path=args.output,
    )
