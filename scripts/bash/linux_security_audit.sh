#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly PROJECT_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
readonly TESTRESULT_DIR="${PROJECT_ROOT}/testresult"
readonly TESTDATA_DIR="${PROJECT_ROOT}/testdata"
readonly LOG_FILE="${TESTRESULT_DIR}/bash_resultat.log"

WARNINGS=0
HIGH_FINDINGS=0

mkdir -p -- "${TESTRESULT_DIR}"
: > "${LOG_FILE}"
exec > >(tee -a "${LOG_FILE}") 2>&1

timestamp() {
    date +"%Y-%m-%d %H:%M:%S%z"
}

log() {
    local level="$1"
    shift
    printf '%s [%s] %s\n' "$(timestamp)" "${level}" "$*"
}

add_warning() {
    WARNINGS=$((WARNINGS + 1))
    log "WARN" "$*"
}

add_high_finding() {
    HIGH_FINDINGS=$((HIGH_FINDINGS + 1))
    log "HIGH" "$*"
}

on_error() {
    local exit_code=$?
    local line_no="${1:-unknown}"
    log "ERROR" "Oväntat fel på rad ${line_no}. Exitkod: ${exit_code}"
    exit 1
}

trap 'on_error "$LINENO"' ERR

command_exists() {
    command -v "$1" >/dev/null 2>&1
}

permission_has_group_or_world_write() {
    local mode="$1"
    local mode_decimal=$((8#${mode}))
    (( (mode_decimal & 0022) != 0 ))
}

permission_more_open_than() {
    local actual="$1"
    local expected="$2"
    (( 8#${actual} > 8#${expected} ))
}

relative_path() {
    local path="$1"
    printf '%s' "${path#"${PROJECT_ROOT}/"}"
}

check_sensitive_file() {
    local file_path="$1"
    local expected_mode="$2"
    local description="$3"

    log "INFO" "Kontrollerar ${description}: ${file_path}"

    if [[ ! -e "${file_path}" ]]; then
        add_warning "${file_path} finns inte i denna miljö. Kontrollen markeras som ej tillämplig."
        return
    fi

    if [[ ! -f "${file_path}" ]]; then
        add_warning "${file_path} är inte en vanlig fil. Kontrollera manuellt."
        return
    fi

    if ! command_exists stat; then
        add_warning "Kommandot stat saknas. Kan inte kontrollera rättigheter för ${file_path}."
        return
    fi

    local mode owner group
    read -r mode owner group < <(stat -c '%a %U %G' -- "${file_path}")

    log "INFO" "Metadata för ${file_path}: mode=${mode}, owner=${owner}, group=${group}, rekommenderad max=${expected_mode}"

    if permission_more_open_than "${mode}" "${expected_mode}"; then
        add_high_finding "${file_path} har mer öppna rättigheter (${mode}) än rekommenderat (${expected_mode})."
    else
        log "OK" "${file_path} har acceptabla rättigheter (${mode})."
    fi

    if permission_has_group_or_world_write "${mode}"; then
        add_high_finding "${file_path} är skrivbar för grupp eller andra. Detta bör granskas omedelbart."
    fi

    if [[ "${owner}" != "root" ]]; then
        add_warning "${file_path} ägs av ${owner}, inte root. Kontrollera om detta är avsiktligt."
    fi
}

check_log_directory() {
    local directory="$1"
    local purpose="$2"

    log "INFO" "Kontrollerar loggkatalog för ${purpose}: ${directory}"

    if [[ -d "${directory}" ]]; then
        log "OK" "Loggkatalog finns: ${directory}"
    else
        add_warning "Loggkatalog saknas eller är inte åtkomlig: ${directory}"
    fi
}

check_world_writable_test_files() {
    log "INFO" "Söker efter world-writable filer i testkatalogen: ${TESTDATA_DIR}"

    if [[ ! -d "${TESTDATA_DIR}" ]]; then
        add_warning "Testkatalogen ${TESTDATA_DIR} saknas."
        return
    fi

    if ! command_exists find; then
        add_warning "Kommandot find saknas. Kan inte söka efter world-writable filer."
        return
    fi

    local found=0
    while IFS= read -r -d '' file_path; do
        found=1
        add_high_finding "World-writable fil hittad i testdata: $(relative_path "${file_path}")"
    done < <(find "${TESTDATA_DIR}" -type f -perm -0002 -print0 2>/dev/null)

    if [[ "${found}" -eq 0 ]]; then
        log "OK" "Inga world-writable filer hittades i testdata."
    fi
}

check_path_safety() {
    log "INFO" "Kontrollerar om PATH innehåller tomma element eller aktuell katalog."

    local path_entry
    local risky=0
    IFS=':' read -r -a path_entries <<< "${PATH:-}"

    for path_entry in "${path_entries[@]}"; do
        if [[ -z "${path_entry}" || "${path_entry}" == "." ]]; then
            risky=1
            add_high_finding "PATH innehåller ett riskabelt element ('${path_entry:-tomt}'). Det kan möjliggöra oavsiktlig kommandoexekvering."
        fi
    done

    if [[ "${risky}" -eq 0 ]]; then
        log "OK" "PATH innehåller inga uppenbart riskabla tomma element eller '.'"
    fi
}

main() {
    log "INFO" "Startar Linux Security Audit i audit/check mode."
    log "INFO" "Projektrot: ${PROJECT_ROOT}"
    log "INFO" "Loggfil: ${LOG_FILE}"

    check_sensitive_file "/etc/passwd" "644" "användarregister"
    check_sensitive_file "/etc/shadow" "640" "lösenordshashar"
    check_sensitive_file "/etc/sudoers" "440" "sudo-konfiguration"

    check_log_directory "/var/log" "generell systemloggning"
    check_log_directory "/var/log/audit" "Linux auditd"
    check_log_directory "/var/log/journal" "systemd journal"

    check_world_writable_test_files
    check_path_safety

    log "INFO" "Sammanfattning: high_findings=${HIGH_FINDINGS}, warnings=${WARNINGS}"

    if [[ "${HIGH_FINDINGS}" -gt 0 ]]; then
        log "WARN" "Audit klar med högriskfynd. Exitkod 2 används för att signalera behov av åtgärd."
        exit 2
    fi

    log "OK" "Audit klar utan högriskfynd. Exitkod 0."
}

main "$@"
