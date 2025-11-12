#!/bin/bash
set -euo pipefail

usage(){ echo "Uzycie: $0 LICZBA_CYKLI [--limit N] [--cidr 192.168.1.0/24]"; exit 1; }
command -v tmux >/dev/null || { echo "Blad: wymagany 'tmux'"; exit 1; }
[[ $# -lt 1 ]] && usage
[[ "$1" =~ ^[0-9]+$ && "$1" -gt 0 ]] || { echo "Blad: podaj liczbe cykli"; usage; }

CYCLE_COUNT=$1; shift
LIMIT=""; CIDR="192.168.1.0/24"; TEMP_MAX="85"
while [[ $# -gt 0 ]]; do case "$1" in
  --limit) LIMIT="$2"; shift 2;;
  --cidr)  CIDR="$2";  shift 2;;
  --temp-max) TEMP_MAX="$2"; shift 2;;
  *) usage;;
esac; done

TS0=$(date +%Y%m%d_%H%M%S)
OUTDIR="a1_${TS0}"; mkdir -p "$OUTDIR"
echo "${CYCLE_COUNT} cykli  |  CIDR: $CIDR  |  Wyniki: $OUTDIR"

get_dongle_id(){
  ssh -o ConnectTimeout=3 -o BatchMode=yes -o StrictHostKeyChecking=no comma@"$1" \
    'cat /data/params/d/DongleId 2>/dev/null || echo "UNKNOWN_'$1'"' </dev/null 2>/dev/null | head -1
}

find_konik_devices(){
  sudo nmap -sn -n "$CIDR" -oG - | awk '/Up$/{print $2}' | while read -r ip; do
    if ssh -o ConnectTimeout=2 -o BatchMode=yes -o StrictHostKeyChecking=no comma@"$ip" "hostname" </dev/null 2>/dev/null | grep -Eiq "comma|airgo"; then
      dongle_id=$(get_dongle_id "$ip")
      echo "$ip $dongle_id"
    fi
  done
}

# --- parser statusow: BIERZE OSTATNI ZESTAW z test_onroad.log ---
get_last_process_statuses() {
  local in="$1"
  local procs='camerad logcatd proclogd logmessaged micd timed dmonitoringmodeld encoderd loggerd modeld sensord ui soundd locationd calibrationd torqued controlsd deleter dmonitoringd qcomgpsd navd pandad paramsd plannerd radard thermald tombstoned statsd'
  local pat="$(echo "$procs" | sed 's/ /|/g')"
  local last_line
  last_line="$(LC_ALL=C tac -- "$in" | grep -aP -m1 '\x1b\[[0-9;]*3[12]m' || true)"
  [[ -z "$last_line" ]] && last_line="$(LC_ALL=C tac -- "$in" | grep -aEm1 "$pat" || true)"
  for p in $procs; do
    if [[ -n "$last_line" ]]; then
      if printf "%s" "$last_line" | LC_ALL=C grep -aP "\x1b\[[0-9;]*31m\s*${p}\s*\x1b\[[0-9;]*0m" -q; then
        echo "$p,FAIL"
      elif printf "%s" "$last_line" | LC_ALL=C grep -aP "\x1b\[[0-9;]*32m\s*${p}\s*\x1b\[[0-9;]*0m" -q; then
        echo "$p,OK"
      elif printf "%s" "$last_line" | grep -E "\b${p}\b" -q; then
        echo "$p,UNKNOWN"
      else
        echo "$p,MISSING"
      fi
    else
      echo "$p,MISSING"
    fi
  done
}

# --- helpery summary ---
collect_all_sensors() {
  find "$OUTDIR" -type f -name 'thermal.csv' -print0 | xargs -0 -r awk -F',' 'NR>1{print $2}' | sort -u
}
sanitize_col() {
  echo "$1" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9]+/_/g;s/^_+|_+$//g'
}

compute_device_stats() {
  local devdir="$1" did="$2"

  # sprawdz czy katalog urzadzenia istnieje
  if [[ ! -d "$devdir" ]]; then
    echo "__DEV_META__ did=$did ip= cycles=0 avgCPU=0 mxCPU=0 avgI=0 mxI=0 avgP=0 mxP=0 overall_avgT=0 overall_maxT=0"
    return 0
  fi

  # policz tylko cykle w katalogu tego konkretnego urzadzenia
  local cycles=0
  local cycle_dirs=()
  while IFS= read -r -d '' cycle_dir; do
    if [[ -s "$cycle_dir/test_onroad.log" ]]; then
      cycles=$((cycles + 1))
      cycle_dirs+=("$cycle_dir")
    fi
  done < <(find "$devdir" -maxdepth 1 -type d -name 'cycle_*' -print0)

  local last_ip; last_ip=$(head -n1 "$devdir/current_ip.txt" 2>/dev/null || echo "")

  
  # ---------- TEMPERATURE ----------
  declare -A sumT cntT maxT
  local totsum=0 totcnt=0 totmax=
  
  # przetwarzaj tylko pliki thermal.csv z cykli tego urzadzenia
  for cycle_dir in "${cycle_dirs[@]}"; do
    local thermal_file="$cycle_dir/thermal.csv"
    [[ -f "$thermal_file" ]] || continue
    
    
    {
      read _header || true  # pomin naglowek
      while IFS=, read -r ts sensor temp; do
        [[ -z "$sensor" || -z "$temp" ]] && continue
        temp=${temp%$'\r'}
        sumT["$sensor"]=$(awk -v a="${sumT[$sensor]:-0}" -v b="$temp" 'BEGIN{printf "%.6f", a+b}')
        cntT["$sensor"]=$(( ${cntT[$sensor]:-0} + 1 ))
        if [[ -z "${maxT[$sensor]:-}" ]] || awk -v a="${maxT[$sensor]}" -v b="$temp" 'BEGIN{exit !(b>a)}'; then
          maxT["$sensor"]="$temp"
        fi
        totsum=$(awk -v a="$totsum" -v b="$temp" 'BEGIN{printf "%.6f", a+b}')
        totcnt=$((totcnt+1))
        if [[ -z "$totmax" ]] || awk -v a="$totmax" -v b="$temp" 'BEGIN{exit !(b>a)}'; then
          totmax="$temp"
        fi
      done
    } < "$thermal_file"
  done

  local overall_avgT="0"; [[ "$totcnt" -gt 0 ]] && overall_avgT=$(awk -v s="$totsum" -v c="$totcnt" 'BEGIN{printf "%.3f", s/c}')
  local overall_maxT="${totmax:-0}"

  # ---------- CPU ----------
  local sumCPU=0 cntCPU=0 maxCPU=
  
  # przetwarzaj tylko pliki cpu.txt z cykli tego urzadzenia
  for cycle_dir in "${cycle_dirs[@]}"; do
    local cpu_file="$cycle_dir/cpu.txt"
    [[ -f "$cpu_file" ]] || continue
    
    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      # cpu.txt: ts,<linia z top>
      local cpuline="${line#*,}"
      # wyciagnij liczbe przed 'id' -> uzycie = 100 - idle
      local idle
      idle=$(sed -nE 's/.* ([0-9.]+)[[:space:]]*id(,|[^[:alnum:]].*)?/\1/p' <<<"$cpuline")
      [[ -z "$idle" ]] && continue
      local use; use=$(awk -v i="$idle" 'BEGIN{u=100-i; if(u<0)u=0; if(u>100)u=100; printf "%.3f", u}')
      sumCPU=$(awk -v a="$sumCPU" -v b="$use" 'BEGIN{printf "%.6f", a+b}')
      cntCPU=$((cntCPU+1))
      if [[ -z "$maxCPU" ]] || awk -v a="$maxCPU" -v b="$use" 'BEGIN{exit !(b>a)}'; then maxCPU="$use"; fi
    done < "$cpu_file"
  done

  local avgCPU="0"; [[ "$cntCPU" -gt 0 ]] && avgCPU=$(awk -v s="$sumCPU" -v c="$cntCPU" 'BEGIN{printf "%.2f", s/c}')
  local mxCPU="${maxCPU:-0}"

  # ---------- POWER ----------
  local sumI=0 sumP=0 cntP=0 maxI= maxP=
  
  # przetwarzaj tylko pliki power.log z cykli tego urzadzenia
  for cycle_dir in "${cycle_dirs[@]}"; do
    local power_file="$cycle_dir/power.log"
    [[ -f "$power_file" ]] || continue
    
    while IFS= read -r line; do
      # power.log: ts V=<v> V I=<i> A P=<p> W
      local i p
      i=$(sed -nE 's/.* I=([0-9.]+) .*/\1/p' <<<"$line")
      p=$(sed -nE 's/.* P=([0-9.]+) .*/\1/p' <<<"$line")
      [[ -z "$i" || -z "$p" ]] && continue
      sumI=$(awk -v a="$sumI" -v b="$i" 'BEGIN{printf "%.6f", a+b}')
      sumP=$(awk -v a="$sumP" -v b="$p" 'BEGIN{printf "%.6f", a+b}')
      cntP=$((cntP+1))
      if [[ -z "$maxI" ]] || awk -v a="$maxI" -v b="$i" 'BEGIN{exit !(b>a)}'; then maxI="$i"; fi
      if [[ -z "$maxP" ]] || awk -v a="$maxP" -v b="$p" 'BEGIN{exit !(b>a)}'; then maxP="$p"; fi
    done < "$power_file"
  done

  local avgI="0" avgP="0"
  [[ "$cntP" -gt 0 ]] && {
    avgI=$(awk -v s="$sumI" -v c="$cntP" 'BEGIN{printf "%.3f", s/c}')
    avgP=$(awk -v s="$sumP" -v c="$cntP" 'BEGIN{printf "%.2f", s/c}')
  }
  local mxI="${maxI:-0}" mxP="${maxP:-0}"

  # ---------- PROCESY: ostatni log z tego urzadzenia ----------
  declare -A PROC_STATUS
  if [[ ${#cycle_dirs[@]} -gt 0 ]]; then
    # weź najnowszy log z cykli tego urzadzenia
    local last_log=""
    local newest_time=0
    for cycle_dir in "${cycle_dirs[@]}"; do
      local log_file="$cycle_dir/test_onroad.log"
      if [[ -f "$log_file" ]]; then
        local file_time=$(stat -c %Y "$log_file" 2>/dev/null || echo 0)
        if [[ $file_time -gt $newest_time ]]; then
          newest_time=$file_time
          last_log="$log_file"
        fi
      fi
    done
    
    if [[ -n "$last_log" ]]; then
      while IFS=, read -r proc st; do PROC_STATUS["$proc"]="$st"; done < <(get_last_process_statuses "$last_log")
    fi
  fi

  # wynik dla write_global_summary()
  echo "__DEV_META__ did=$did ip=$last_ip cycles=$cycles avgCPU=$avgCPU mxCPU=$mxCPU avgI=$avgI mxI=$mxI avgP=$avgP mxP=$mxP overall_avgT=$overall_avgT overall_maxT=$overall_maxT"

  for s in "${!sumT[@]}"; do
    local avg; avg=$(awk -v s="${sumT[$s]}" -v c="${cntT[$s]}" 'BEGIN{printf "%.3f", (c>0)?s/c:0}')
    echo "__SENSOR__ name=$s avg=$avg max=${maxT[$s]}"
  done
  for p in camerad logcatd proclogd logmessaged micd timed dmonitoringmodeld encoderd loggerd modeld sensord ui soundd locationd calibrationd torqued controlsd deleter dmonitoringd qcomgpsd navd pandad paramsd plannerd radard thermald tombstoned statsd; do
    echo "__PROC__ name=$p status=${PROC_STATUS[$p]:-MISSING}"
  done
}

write_global_summary() {
  local out="$OUTDIR/SUMMARY_ALL.csv"
  mapfile -t ALL_SENSORS < <(collect_all_sensors)
  declare -A SNAME; for s in "${ALL_SENSORS[@]}"; do SNAME["$s"]="$(sanitize_col "$s")"; done
  local -a ALERTS=()

  find "$OUTDIR" -type d | sort >&2
  find "$OUTDIR" -name "test_onroad.log" -ls >&2

  # NOWY naglowek "pionowego" CSV
  # value1/value2: dla sensorow => avg/max; dla procesow => status w value1; dla meta => wartosc w value1
  echo "dongle_id,section,name,value1,value2" > "$out"

  for ip in "${!DEVICES[@]}"; do
    local did="${DEVICES[$ip]}"; local devdir="$OUTDIR/$did"
    
    [[ -d "$devdir" ]] || {
      continue
    }

    declare -A row PROC ROW_AVG ROW_MAX
    while read -r kind rest; do
      case "$kind" in
        __DEV_META__) eval "$rest"
          row[dongle_id]="$did"; row[last_ip]="$ip"; row[cycles_completed]="$cycles"
          row[avg_cpu]="$avgCPU"; row[max_cpu]="$mxCPU"
          row[avg_current_A]="$avgI"; row[max_current_A]="$mxI"
          row[avg_power_W]="$avgP"; row[max_power_W]="$mxP"
          row[overall_avg_tempC]="$overall_avgT"; row[overall_max_tempC]="$overall_maxT"
          ;;
        __SENSOR__) eval "$rest"; sc="${SNAME[$name]}"; ROW_AVG["$sc"]="$avg"; ROW_MAX["$sc"]="$max" ;;
        __PROC__)   eval "$rest"; PROC["$name"]="$status" ;;
      esac
    done < <(compute_device_stats "$devdir" "$did")

    # --- ALERTY: FAIL procesow ---
    for p in camerad logcatd proclogd logmessaged micd timed dmonitoringmodeld encoderd loggerd modeld sensord ui soundd locationd calibrationd torqued controlsd deleter dmonitoringd qcomgpsd navd pandad paramsd plannerd radard thermald tombstoned statsd; do
      if [[ "${PROC[$p]:-MISSING}" == "FAIL" ]]; then
        ALERTS+=("\"$ip\" ($did) has failed $p!")
      fi
    done

    # --- ALERTY: temperatura ponad prog ---
    for s in "${ALL_SENSORS[@]}"; do
      sc="${SNAME[$s]}"; maxv="${ROW_MAX[$sc]:-0}"
      if awk -v m="$maxv" -v lim="$TEMP_MAX" 'BEGIN{exit !(m>lim)}'; then
        ALERTS+=("\"$ip\" ($did) has over-temp on ${s}: ${maxv}C (> ${TEMP_MAX}C)!")
      fi
    done

    # === ZAPIS WIERSZY ===
    {
      # wyciągnij oryginalny dongle_id (bez sufiksu IP) do wyświetlania
      display_id="$did"
      if [[ "$did" =~ ^(.+)_[0-9_]+$ ]]; then
        display_id="${BASH_REMATCH[1]}"
      fi
      
      # META (po jednej pozycji na metryke)
      echo "$display_id,meta,last_ip,${row[last_ip]},"
      echo "$display_id,meta,cycles_completed,${row[cycles_completed]},"
      echo "$display_id,meta,avg_cpu,${row[avg_cpu]},"
      echo "$display_id,meta,max_cpu,${row[max_cpu]},"
      echo "$display_id,meta,avg_current_A,${row[avg_current_A]},"
      echo "$display_id,meta,max_current_A,${row[max_current_A]},"
      echo "$display_id,meta,avg_power_W,${row[avg_power_W]},"
      echo "$display_id,meta,max_power_W,${row[max_power_W]},"
      echo "$display_id,meta,overall_avg_tempC,${row[overall_avg_tempC]},"
      echo "$display_id,meta,overall_max_tempC,${row[overall_max_tempC]},"

      # SENSORS (jeden wiersz na sensor: avg & max)
      for s in "${ALL_SENSORS[@]}"; do
        sc="${SNAME[$s]}"
        echo "$display_id,sensor,$s,${ROW_AVG[$sc]:-0},${ROW_MAX[$sc]:-0}"
      done

      # PROCESY (jeden wiersz na proces: status w value1)
      for p in camerad logcatd proclogd logmessaged micd timed dmonitoringmodeld encoderd loggerd modeld sensord ui soundd locationd calibrationd torqued controlsd deleter dmonitoringd qcomgpsd navd pandad paramsd plannerd radard thermald tombstoned statsd; do
        echo "$display_id,proc,$p,${PROC[$p]:-MISSING},"
      done
    } >> "$out"
  done

  echo "Podsumowanie zapisane: $out"
  if ((${#ALERTS[@]}>0)); then
    echo "ALERTY:"
    for a in "${ALERTS[@]}"; do echo "$a"; done
  fi
}

# === 1) DEPLOY: wgraj DOKŁADNIE TEN SAM kod na urządzenie przez SSH i uruchom ===
deploy_ok_screen() {
  local ip="$1"
  ssh -o ConnectTimeout=5 -o StrictHostKeyChecking=no comma@"$ip" "bash -s" <<'EOSSH'
cat > /data/openpilot/ok_screen.py <<'PY'
from PyQt5 import QtWidgets, QtGui, QtCore
import sys, os, signal, threading, socket, pathlib

PARAM1 = "/data/params/d/DongleId"
PARAM2 = "/persist/comma/dongle_id"  # fallback

def read_dongle():
  for p in (PARAM1, PARAM2):
    try:
      s = pathlib.Path(p).read_text().strip()
      if s:
        return s
    except Exception:
      pass
  return "(no dongle id)"

class OkWindow(QtWidgets.QWidget):
  def __init__(self, base_msg="OK"):
    super().__init__()
    self.setWindowFlags(QtCore.Qt.FramelessWindowHint | QtCore.Qt.WindowStaysOnTopHint)
    self.showFullScreen()
    self.setStyleSheet("background:black;")
    # duży „Test FAILED”
    self.lbl1 = QtWidgets.QLabel(base_msg, self)
    self.lbl1.setAlignment(QtCore.Qt.AlignCenter)
    f1 = QtGui.QFont(); f1.setPointSize(120); f1.setBold(True)
    self.lbl1.setFont(f1); self.lbl1.setStyleSheet("color:red;")
    # mniejszy DongleId
    self.lbl2 = QtWidgets.QLabel(f"Dongle: {read_dongle()}", self)
    self.lbl2.setAlignment(QtCore.Qt.AlignCenter)
    f2 = QtGui.QFont(); f2.setPointSize(28)
    self.lbl2.setFont(f2); self.lbl2.setStyleSheet("color:#CCCCCC;")
    lay = QtWidgets.QVBoxLayout(self)
    lay.addStretch(1); lay.addWidget(self.lbl1); lay.addWidget(self.lbl2); lay.addStretch(2)
    # timer odświeża DongleId co 5 s (gdybyś go zmienił/resetował)
    self.t = QtCore.QTimer(self); self.t.timeout.connect(self.refresh); self.t.start(5000)

  def refresh(self):
    self.lbl2.setText(f"Dongle: {read_dongle()}")

  def set_msg(self, txt):
    self.lbl1.setText(txt)

def udp_listener(win, port=9020):
  s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  s.bind(("0.0.0.0", port))
  while True:
    data,_ = s.recvfrom(2048)
    txt = (data.decode("utf-8","ignore").strip() or "OK")[:200]
    QtCore.QMetaObject.invokeMethod(win, lambda: win.set_msg(txt), QtCore.Qt.QueuedConnection)

def main():
  base = "OK"
  if len(sys.argv) > 1:
    base = " ".join(sys.argv[1:])
  app = QtWidgets.QApplication(sys.argv)
  win = OkWindow(base)
  # UDP w tle do zmiany napisu
  th = threading.Thread(target=udp_listener, args=(win,9020), daemon=True)
  th.start()
  # czysty exit po SIGTERM
  signal.signal(signal.SIGTERM, lambda *a: app.quit())
  sys.exit(app.exec_())

if __name__ == "__main__":
  main()
PY
chmod +x /data/openpilot/ok_screen.py
cd /data/openpilot
nohup python3 ok_screen.py >/dev/null 2>&1 &
EOSSH
}

# === 2) SENDER: wyślij status OK/ERROR przez UDP tak jak oczekuje ok_screen.py ===
send_ok_screen_udp() {
  local ip="$1" msg="$2"
  python3 - "$ip" "$msg" <<'PY'
import socket, sys
ip  = sys.argv[1]
msg = sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(msg.encode('utf-8'), (ip, 9020))
PY
}

# === 3) LOGIKA: decyzja OK/ERROR na bazie compute_device_stats i TEMP_MAX ===
notify_devices_post_summary() {
  for ip in "${!DEVICES[@]}"; do
    local did="${DEVICES[$ip]}"
    local dev_dir="$OUTDIR/$did"

    # zbierz meta dla urządzenia
    local line
    line="$(compute_device_stats "$dev_dir" "$did" | grep '^__DEV_META__' | tail -n1 || true)"

    local cycles="0" overall_maxT="0"
    [[ "$line" =~ cycles=([0-9]+) ]]         && cycles="${BASH_REMATCH[1]}"
    [[ "$line" =~ overall_maxT=([0-9.]+) ]]  && overall_maxT="${BASH_REMATCH[1]}"

    local status="ERROR"
    if [[ "$cycles" == "$CYCLE_COUNT" ]]; then
      awk -v t="$overall_maxT" -v lim="$TEMP_MAX" 'BEGIN{exit !(t<=lim)}'
      if [[ $? -eq 0 ]]; then status="OK"; fi
    fi

    # 3a) upewnij się, że ok_screen.py jest wgrany i uruchomiony — DOKŁADNIE Twoim blokiem
    deploy_ok_screen "$ip" || true

    # 3b) wyślij status
    send_ok_screen_udp "$ip" "$status"
    echo "Wyslano do $did ($ip): $status"
  done
}

# --- funkcja do resetowania dongle ---
reset_dongle_connection() {
  echo "Resetowanie jungli..."
  if sudo sh -c 'echo -n "0000:00:14.0" > /sys/bus/pci/drivers/xhci_hcd/unbind' 2>/dev/null; then
    echo "USB unbind - OK"
  else
    echo "Nie udalo sie unbind USB"
  fi
  
  sleep 10
  
  if sudo sh -c 'echo -n "0000:00:14.0" > /sys/bus/pci/drivers/xhci_hcd/bind' 2>/dev/null; then
    echo "USB bind - OK"
  else
    echo "Nie udalo sie bind USB"
  fi
  
  echo "jungla resetowana"
}

# --- funkcja do uruchomienia jednego testu ---
run_single_test() {
  local ip="$1"
  local did="$2" 
  local cycle_num="$3"
  local total_cycles="$4"
  
  local TS=$(date +%Y%m%d_%H%M%S)
  local SESSION="konik_${did//[^a-zA-Z0-9]/_}_c${cycle_num}"
  local DEV_DIR="$OUTDIR/$did"
  local CYCLE_DIR="$DEV_DIR/cycle_${cycle_num}_${TS}"
  
  local TIMEOUT_SECS=420
  local START_EPOCH=$(date +%s)
  mkdir -p "$CYCLE_DIR"
  
  # sprawdz czy katalog zostal utworzony
  if [[ ! -d "$CYCLE_DIR" ]]; then
    echo "BLAD: Nie udalo sie utworzyc katalogu $CYCLE_DIR" >&2
    return 1
  fi
  
  ls -la "$DEV_DIR" >&2

  local RUNID="RUNID_${TS}_${cycle_num}_${RANDOM}"
  echo "Urzadzenie $did (cykl $cycle_num/$total_cycles): $ip"

  # sprawdz czy urzadzenie jest dostepne
  if ! ssh -o ConnectTimeout=3 -o StrictHostKeyChecking=no comma@"$ip" 'echo OK' </dev/null 2>/dev/null | grep -q OK; then
    echo "$ip ($did) - niedostepny, pomijam"
    return 1
  fi

  # utworz sesje tmux
  tmux has-session -t "$SESSION" 2>/dev/null && tmux kill-session -t "$SESSION"
  local WIN_ID=$(tmux new-session -d -s "$SESSION" -n "test" -P -F '#{window_id}' "bash")
  tmux setw -t "$WIN_ID" automatic-rename off

  : > "$CYCLE_DIR/pane.log"
  tmux pipe-pane -o -t "$WIN_ID" "cat >> '$CYCLE_DIR/pane.log'"

  tmux send-keys -t "$WIN_ID" "echo '== Cykl $cycle_num dla $ip ($did) =='" C-m
  tmux send-keys -t "$WIN_ID" "echo '$RUNID'" C-m
  tmux send-keys -t "$WIN_ID" "./tester/start_test.sh '$ip'" C-m

  echo "Test uruchomiony, sesja tmux: $SESSION"
  echo "Podglad: tmux attach -t $SESSION"

  # KOLEKTORY - uruchom w tle
  (
    echo "ts,sensor,tempC" > "$CYCLE_DIR/thermal.csv"
    echo "ts,cpu_line"    > "$CYCLE_DIR/cpu.txt"  
    echo "ts,mem_line"    > "$CYCLE_DIR/ram.txt"
    while :; do
      ts=$(date +%s)
      ssh -o ConnectTimeout=3 -o StrictHostKeyChecking=no comma@"$ip" 'top -bn1 | head -1; free -m | grep Mem' 2>/dev/null | {
        read cpu_line && echo "$ts,$cpu_line" >> "$CYCLE_DIR/cpu.txt" || true
        read mem_line && echo "$ts,$mem_line" >> "$CYCLE_DIR/ram.txt" || true
      }
      ssh -o ConnectTimeout=3 -o StrictHostKeyChecking=no comma@"$ip" \
        'for z in /sys/class/thermal/thermal_zone*; do s=$(cat $z/type 2>/dev/null); t=$(cat $z/temp 2>/dev/null); [ -n "$s" ] && [ -n "$t" ] && echo "$s,$t"; done' \
        2>/dev/null | while IFS=',' read -r s t; do
          echo "$ts,$s,$(echo "scale=3;$t/1000" | bc)" >> "$CYCLE_DIR/thermal.csv"
        done 2>/dev/null || true
      [[ -s "$CYCLE_DIR/test_onroad.log" ]] && break
      if (( $(date +%s) - START_EPOCH >= TIMEOUT_SECS )); then break; fi
      sleep 60
    done
  ) &

  (
    echo "ts V= Vunit I= Iunit P= Punit" > "$CYCLE_DIR/power.log"
    while :; do
      ts=$(date +%s)
      ssh -o ConnectTimeout=3 -o StrictHostKeyChecking=no comma@"$ip" \
        'V=$(cat /sys/class/power_supply/battery/voltage_now 2>/dev/null); I=$(cat /sys/class/power_supply/battery/current_now 2>/dev/null); [ -z "$V" ] && V=0; [ -z "$I" ] && I=0; echo "V=$(echo "scale=3;$V/1000000" | bc) V I=$(echo "scale=3;$I/1000000" | bc) A P=$(echo "scale=2;($V*$I)/1000000000000" | bc) W"' \
        2>/dev/null | { read line && echo "$ts $line" >> "$CYCLE_DIR/power.log" || true; }
      [[ -s "$CYCLE_DIR/test_onroad.log" ]] && break
      if (( $(date +%s) - START_EPOCH >= TIMEOUT_SECS )); then break; fi
      sleep 1
    done
  ) &

  # watcher: czeka na 'connection closed', reboot, scp loga
  (
    echo "[post:$did:$cycle_num] czekam na zakonczenie..."
    runid_seen=false
    while :; do
      RAW=$(tmux capture-pane -p -S -1000 -t "$WIN_ID" 2>/dev/null || true)
      CLEAN=$(printf "%s" "$RAW" | sed -r 's/\x1B\[[0-9;?]*[A-Za-z]//g')
      [[ "$runid_seen" == false ]] && printf "%s" "$CLEAN" | grep -Fq "$RUNID" && runid_seen=true
      if [[ "$runid_seen" == true ]] && printf "%s" "$CLEAN" | grep -Eiq 'connection.*closed|closed by remote host|session closed|logout'; then
        echo "[post:$did:$cycle_num] Test zakonczony!"
        break
      fi
      sleep 2
    done
    echo "[post:$did:$cycle_num] czekam 60s..."
    sleep 60
    echo "[post:$did:$cycle_num] czekam na SSH..."
    for i in {1..60}; do
      ssh -o ConnectTimeout=3 -o StrictHostKeyChecking=no comma@"$ip" 'echo OK' </dev/null 2>/dev/null | grep -q OK && { 
        echo "[post:$did:$cycle_num] SSH OK"
        break
      }
      sleep 5
    done
    echo "[post:$did:$cycle_num] pobieram log..."
    for i in {1..20}; do
      if scp -q -o ConnectTimeout=10 -o StrictHostKeyChecking=no comma@"$ip":/data/test_onroad.log "$CYCLE_DIR/test_onroad.log" 2>/dev/null; then
        echo "[post:$did:$cycle_num] Log pobrano do: $CYCLE_DIR/test_onroad.log"
        break
      fi
      sleep 10
    done
    # zakoncz sesje tmux po pobraniu logow
    tmux kill-session -t "$SESSION" 2>/dev/null || true
  ) &

  # czekaj az test sie zakonczy (pojawi sie plik test_onroad.log)
  echo "Oczekiwanie na zakonczenie testu..."
while ! [[ -s "$CYCLE_DIR/test_onroad.log" ]]; do
  if (( $(date +%s) - START_EPOCH >= TIMEOUT_SECS )); then
    echo "[main:$did:$cycle_num] TIMEOUT ${TIMEOUT_SECS}s. Proba pobrania logu i zamkniecia sesji..."
    scp -q -o ConnectTimeout=10 -o StrictHostKeyChecking=no comma@"$ip":/data/openpilot/selfdrive/test/test_onroad.log "$CYCLE_DIR/test_onroad.log" 2>/dev/null || true
    tmux kill-session -t "$SESSION" 2>/dev/null || true
    break
  fi
  sleep 5
done
  
  echo "Test zakonczony dla $did (cykl $cycle_num/$total_cycles)"
  echo ""
  return 0
}

# --- urzadzenia ---
echo "Szukam urzadzen..."
declare -A DEVICES
declare -A DEVICE_IPS
while read -r ip dongle_id; do
  if [[ -n "$ip" && -n "$dongle_id" ]]; then
    # Zawsze używaj unikalnego identyfikatora łącząc dongle_id z IP
    unique_id="${dongle_id}_${ip//\./_}"
    DEVICES["$ip"]="$unique_id"
    DEVICE_IPS["$unique_id"]="$ip"
  fi
done < <(find_konik_devices)
[[ ${#DEVICES[@]} -eq 0 ]] && { echo "Nie znaleziono urzadzen"; exit 1; }

if [[ -n "$LIMIT" ]]; then
  declare -A LIMITED; c=0
  for ip in "${!DEVICES[@]}"; do [[ $c -ge $LIMIT ]] && break; LIMITED["$ip"]="${DEVICES[$ip]}"; ((c++)); done
  DEVICES=(); for ip in "${!LIMITED[@]}"; do DEVICES["$ip"]="${LIMITED[$ip]}"; done
fi

echo "Znalezione urzadzenia: ${#DEVICES[@]}"
for ip in "${!DEVICES[@]}"; do
  unique_id="${DEVICES[$ip]}"
  echo "  $ip -> $unique_id"
  mkdir -p "$OUTDIR/$unique_id"
  echo "$ip" > "$OUTDIR/$unique_id/current_ip.txt"
done

# --- GLOWNA PETLA: SEKWENCYJNIE urzadzenie po urzadzeniu, kazde robi wszystkie swoje cykle ---
device_num=1
total_devices=${#DEVICES[@]}

for ip in "${!DEVICES[@]}"; do
  did="${DEVICES[$ip]}"
  
  echo ""
  echo "=== URZADZENIE $device_num/$total_devices: $did ($ip) ==="
  
  # dla tego urzadzenia wykonaj wszystkie cykle sekwencyjnie
  for ((cycle_num=1; cycle_num<=CYCLE_COUNT; cycle_num++)); do
    echo ""
    echo "Cykl $cycle_num/$CYCLE_COUNT dla urzadzenia $did"
    
    if ! run_single_test "$ip" "$did" "$cycle_num" "$CYCLE_COUNT"; then
      echo "Nie udalo sie uruchomic testu dla $did (cykl $cycle_num)"
      # mozemy zdecydowac czy kontynuowac z nastepnym cyklem czy przejsc do nastepnego urzadzenia
      # obecnie kontynuujemy z nastepnym cyklem
      continue
    fi
    
    # RESET DONGLE PO KAZDYM CYKLU
    echo ""
    echo "=== RESET DONGLE PO CYKLU $cycle_num ==="
    reset_dongle_connection
    echo ""
    
    # czekaj 5 sekund przed nastepnym cyklem
    if [[ $cycle_num -lt $CYCLE_COUNT ]]; then
      echo "Czekam 5s przed nastepnym cyklem..."
      sleep 5
    fi
  done
  
  echo "Ukonczono wszystkie cykle dla urzadzenia $did"
  ((device_num++))
done

# --- PODSUMOWANIE tylko jesli wykonano WSZYSTKIE cykle dla WSZYSTKICH urzadzen ---
echo ""
echo "Sprawdzam kompletnosc testow..."
all_complete=true
for ip in "${!DEVICES[@]}"; do
  did="${DEVICES[$ip]}"
  devdir="$OUTDIR/$did"
  
  # policz faktyczne ukonczone cykle dla tego urzadzenia
  done_cnt=0
  if [[ -d "$devdir" ]]; then
    while IFS= read -r -d '' cycle_dir; do
      if [[ -s "$cycle_dir/test_onroad.log" ]]; then
        done_cnt=$((done_cnt + 1))
      fi
    done < <(find "$devdir" -maxdepth 1 -type d -name 'cycle_*' -print0)
  fi
  
  if [[ "$done_cnt" -lt "$CYCLE_COUNT" ]]; then
    echo "$did ma tylko $done_cnt/$CYCLE_COUNT zakonczonych cykli."
    all_complete=false
  else
    echo "$did: $done_cnt/$CYCLE_COUNT cykli zakonczonych"
  fi
done

if [[ "$all_complete" == true ]]; then
  echo ""
  echo "GENEROWANIE PODSUMOWANIA"
  write_global_summary
  echo "GOTOWE!"
    notify_devices_post_summary
else
  echo ""
  echo "Nie wszystkie testy zostaly ukonczone - pomijam generowanie podsumowania"
fi
