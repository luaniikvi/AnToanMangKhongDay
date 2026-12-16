#!/usr/bin/env bash
# Chạy demo: đặt kênh, bắt PCAP song song, phát khung, dọn dẹp.
# Dùng: sudo tools/demo_wifi.sh <iface-monitor> <bssid> <nhóm> [tham số tool...]
# Ví dụ: sudo tools/demo_wifi.sh wlan0 02:11:22:33:44:55 all --count 120 --rate 80
#
# KEEP_CHANNEL=1 để không đổi kênh card (dùng khi app đang thu Live và đã khóa tần số).
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "usage: $0 IFACE BSSID GROUP [tool args...]" >&2
  exit 2
fi

IFACE=$1 BSSID=$2 GROUP=$3
shift 3
CHANNEL=${CHANNEL:-6}
KEEP_CHANNEL=${KEEP_CHANNEL:-0}
LIVE=${LIVE:-0}
HERE=$(cd "$(dirname "$0")/.." && pwd)
CAPTURE=${CAPTURE:-$HERE/work/demo-wifi.pcap}

for bin in iw tshark python3; do
  command -v "$bin" >/dev/null || { echo "thiếu $bin" >&2; exit 1; }
done

iw dev "$IFACE" info >/dev/null 2>&1 || { echo "$IFACE không tồn tại" >&2; exit 1; }
if ! iw dev "$IFACE" info | grep -q 'type monitor'; then
  echo "$IFACE đang ở chế độ managed, không phát khung raw được." >&2
  echo "Chuyển sang monitor (AR9271 đổi tại chỗ, không tạo thêm wlanXmon):" >&2
  echo "  sudo ip link set $IFACE down" >&2
  echo "  sudo iw dev $IFACE set type monitor" >&2
  echo "  sudo ip link set $IFACE up" >&2
  echo "Trả lại managed sau khi demo:" >&2
  echo "  sudo ip link set $IFACE down && sudo iw dev $IFACE set type managed && sudo ip link set $IFACE up" >&2
  exit 1
fi

# dumpcap bỏ quyền root khi khởi chạy và không ghi được vào /home/<user> (mode 700).
# Vì vậy capture phải chạy bằng chính user gọi sudo, không phải root.
if [[ ${EUID:-0} -eq 0 ]]; then
  if [[ -z ${SUDO_USER:-} ]]; then
    echo "[!] đang là root nhưng không có SUDO_USER; capture sẽ không ghi được file." >&2
    echo "    chạy lại bằng: sudo $0 ... (không dùng 'sudo -i' rồi chạy trực tiếp)" >&2
    exit 1
  fi
  capture() { sudo -u "$SUDO_USER" "$@"; }
else
  capture() { "$@"; }
fi

mkdir -p "$(dirname "$CAPTURE")"

# App đang Live trên cùng card: đổi kênh sẽ làm session của app fail (wrong_channel).
DB=$HERE/runtime/sentinel.sqlite3
if command -v sqlite3 >/dev/null && [[ -f $DB ]]; then
  active=$(sqlite3 "$DB" "select count(*) from analysis_jobs where mode='live' and status='running';" 2>/dev/null || echo 0)
  if [[ ${active:-0} -gt 0 ]]; then
    echo "[!] App đang có $active phiên Live. Cùng một card không vừa phát vừa thu được:" >&2
    echo "    đổi kênh sẽ khiến app dừng với lỗi wrong_channel, và khung phát ra" >&2
    echo "    cũng không được chính card đó thu lại. Dùng card thứ hai, hoặc" >&2
    echo "    --write-pcap rồi phân tích ngoại tuyến." >&2
  fi
fi

# LIVE=1: app đang Thu trực tiếp trên chính card này. Đổi kênh ở đây là nguyên
# nhân app dừng với wrong_channel, và mở tshark thứ hai chỉ tranh khung với
# dumpcap của app. Bỏ qua cả hai, phát ngay bằng kênh card đang giữ.
if [[ $LIVE == 1 ]]; then
  echo "[i] LIVE=1: app đang tự thu; giữ nguyên kênh, không mở tshark." >&2
  exec python3 "$HERE/tools/wifi_attack_demo.py" "$GROUP" \
    --iface "$IFACE" --bssid "$BSSID" --channel "$CHANNEL" --live-monitor "$@"
fi

if [[ ${EUID:-0} -eq 0 ]]; then
  if [[ $KEEP_CHANNEL == 1 ]]; then
    echo "[i] KEEP_CHANNEL=1: giữ kênh hiện tại của $IFACE" >&2
  else
    iw dev "$IFACE" set channel "$CHANNEL" ||
      { echo "không đặt được kênh $CHANNEL" >&2; exit 1; }
  fi
else
  echo "[!] không phải root: không đổi được kênh và không phát được khung." >&2
fi

# setsid để kill được cả nhóm khi capture chạy qua sudo.
if command -v setsid >/dev/null; then
  capture setsid tshark -i "$IFACE" -w "$CAPTURE" -q -s 2048 -f "wlan host $BSSID" &
else
  capture tshark -i "$IFACE" -w "$CAPTURE" -q -s 2048 -f "wlan host $BSSID" &
fi
TSHARK_PID=$!
sleep 0.7

if ! kill -0 "$TSHARK_PID" 2>/dev/null; then
  echo "[!] tshark dừng ngay khi mở capture; xem thông báo lỗi phía trên." >&2
  exit 1
fi

cleanup() {
  kill -TERM -"$TSHARK_PID" 2>/dev/null || kill "$TSHARK_PID" 2>/dev/null || true
  wait "$TSHARK_PID" 2>/dev/null || true
  if [[ -s $CAPTURE ]]; then
    echo "[i] PCAP: $CAPTURE ($(du -h "$CAPTURE" | cut -f1))"
  else
    echo "[!] PCAP rỗng hoặc không tạo được: $CAPTURE" >&2
  fi
}
trap cleanup EXIT INT TERM

EXTRA=()
[[ $KEEP_CHANNEL == 1 ]] && EXTRA+=(--no-follow-channel)

python3 "$HERE/tools/wifi_attack_demo.py" "$GROUP" \
  --iface "$IFACE" --bssid "$BSSID" --channel "$CHANNEL" \
  "${EXTRA[@]+"${EXTRA[@]}"}" "$@"
