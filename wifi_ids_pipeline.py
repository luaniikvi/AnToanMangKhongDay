import sys
from model import CreateModel
from file_manager import prepare_awid_dataset, load_and_preprocess_data, evaluate_and_save

def train_wifi_ids_model(X_train, y_train):
    print("\n Đang huấn luyện mô hình LightGBM...")
    model = CreateModel()
    model.fit(X_train, y_train)
    return model



def run():
    is_ready = prepare_awid_dataset(download=True)
    if not is_ready:
        sys.exit(1)

    X_train, y_train, X_test, y_test, _ = load_and_preprocess_data()

    wifi_model = train_wifi_ids_model(X_train, y_train)
    evaluate_and_save(wifi_model, X_test, y_test, list(X_train.columns))


if __name__ == "__main__":
    run()