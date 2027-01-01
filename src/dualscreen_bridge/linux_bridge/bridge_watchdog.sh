#!/bin/sh
# CarPlayBox_xxxx (Masno HW3 V4.0.4_0913) Fail-Safe Dual-Screen Watchdog Wrapper
# 1. Guarantees /tmp/UpdateServer (http://192.168.2.1 OTA rollback) is started BEFORE CarPlayProxy.orig
# 2. Supports /mnt/UDISK/disable_altscreen_bridge or /tmp/disable_altscreen_bridge bypass
# 3. Auto-disables LD_PRELOAD and falls back to untouched stock CarPlayProxy.orig after 2 fast crashes (<15s)

APP_DIR="/mnt/app"
ORIG_BIN="/mnt/app/bin/CarPlayProxy.orig"
BRIDGE_SO="/mnt/app/lib/libaltscreen_bridge.so"
UPD_SRC="/mnt/app/bin/UpdateServer"
LOG_FILE="/tmp/altscreen_watchdog.log"
BRIDGE_LOG="/tmp/altscreen_bridge.log"
DISABLE_TMP="/tmp/disable_altscreen_bridge"
DISABLE_USB="/mnt/UDISK/disable_altscreen_bridge"

get_uptime_s() {
    if read _up _rest < /proc/uptime 2>/dev/null && [ -n "${_up}" ]; then
        echo "${_up%%.*}"
    else
        cut -d. -f1 /proc/uptime 2>/dev/null || echo "$1"
    fi
}

# Move working directory off /mnt/app immediately so UpdateServer can cleanly `umount /mnt/app` during OTA/rollback
cd /tmp 2>/dev/null || cd /
export LD_LIBRARY_PATH="${APP_DIR}/lib:${LD_LIBRARY_PATH}"

# Exit cleanly on SIGTERM/SIGINT or active UpdateServer OTA session so we never block `umount /mnt/app`
trap 'exit 0' TERM INT HUP

# Expose live bridge/watchdog telemetry at http://192.168.2.1/altscreen_bridge.txt and inside /tmp/logs
# so UpdateServer `/getlogs` (tar -cvf ... -C /tmp/logs .) automatically bundles bridge logs & car_info_last.bplist
mkdir -p /tmp/boxupdate /tmp/logs /mnt/UDISK/logs 2>/dev/null
: >> "${LOG_FILE}" 2>/dev/null
: >> "${BRIDGE_LOG}" 2>/dev/null
ln -f "${LOG_FILE}" /tmp/boxupdate/altscreen_watchdog.txt 2>/dev/null || ln -sf "${LOG_FILE}" /tmp/boxupdate/altscreen_watchdog.txt 2>/dev/null
ln -f "${BRIDGE_LOG}" /tmp/boxupdate/altscreen_bridge.txt 2>/dev/null || ln -sf "${BRIDGE_LOG}" /tmp/boxupdate/altscreen_bridge.txt 2>/dev/null
ln -f "${LOG_FILE}" /tmp/logs/altscreen_watchdog.log 2>/dev/null || ln -sf "${LOG_FILE}" /tmp/logs/altscreen_watchdog.log 2>/dev/null
ln -f "${BRIDGE_LOG}" /tmp/logs/altscreen_bridge.log 2>/dev/null || ln -sf "${BRIDGE_LOG}" /tmp/logs/altscreen_bridge.log 2>/dev/null
for _bp in car_info_last.bplist wireless_displays_last.bplist wireless_info_tier0.bplist wireless_info_tier1.bplist; do
    if [ -f "/mnt/UDISK/logs/${_bp}" ]; then
        cp -f "/mnt/UDISK/logs/${_bp}" "/tmp/logs/${_bp}" 2>/dev/null
    fi
done

# Pre-start UpdateServer with exact stock -root /tmp/boxupdate/ flags so http://192.168.2.1 recovery is always online
if [ -x "${UPD_SRC}" ]; then
    if ! pidof UpdateServer >/dev/null 2>&1; then
        cp -rf "${APP_DIR}/web/"* /tmp/boxupdate/ 2>/dev/null
        cp -f "${UPD_SRC}" /tmp/UpdateServer 2>/dev/null
        chmod +x /tmp/UpdateServer 2>/dev/null
        /tmp/UpdateServer -root /tmp/boxupdate/ -index_files index_cptowlcp.html >/dev/null 2>&1 &
    fi
fi

if [ -f "${DISABLE_USB}" ] || [ -f "${DISABLE_TMP}" ] || [ ! -r "${BRIDGE_SO}" ]; then
    echo "[watchdog] bypass active; exec stock CarPlayProxy.orig" >> "${LOG_FILE}"
    unset LD_PRELOAD
    exec "${ORIG_BIN}" "$@"
fi

FAIL_COUNT=0
while [ "${FAIL_COUNT}" -lt 2 ]; do
    if [ -d "/tmp/appupdate" ]; then
        echo "[watchdog] OTA /tmp/appupdate active; exiting for clean umount /mnt/app" >> "${LOG_FILE}"
        exit 0
    fi
    START_TS=$(get_uptime_s 0)
    echo "[watchdog] launching CarPlayProxy.orig with LD_PRELOAD=${BRIDGE_SO} at uptime=${START_TS}s" >> "${LOG_FILE}"
    LD_PRELOAD="${BRIDGE_SO}" "${ORIG_BIN}" "$@"
    RC=$?
    if [ -d "/tmp/appupdate" ] || [ "${RC}" -eq 143 ] || [ "${RC}" -eq 137 ] || [ "${RC}" -eq 0 ]; then
        echo "[watchdog] clean/OTA exit rc=${RC}; stopping watchdog" >> "${LOG_FILE}"
        exit 0
    fi
    END_TS=$(get_uptime_s 100)
    ELAPSED=$((END_TS - START_TS))
    echo "[watchdog] CarPlayProxy.orig exited rc=${RC} elapsed=${ELAPSED}s" >> "${LOG_FILE}"
    if [ "${ELAPSED}" -ge 15 ]; then
        FAIL_COUNT=0
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
    sleep 1
done

echo "[watchdog] 2 fast crashes detected; latching stock fallback" >> "${LOG_FILE}"
touch "${DISABLE_TMP}" 2>/dev/null
unset LD_PRELOAD
exec "${ORIG_BIN}" "$@"
