#!/usr/bin/env bash
# wipe-disk.sh — erase a WHOLE block device with the method that actually
# works for its media type (design §9). Meant for rescue systems of rented
# servers before handing them back. Run as root.
#
#   wipe-disk.sh /dev/sdX              # show device facts and the planned method (default)
#   wipe-disk.sh --execute /dev/sdX    # do it (asks you to type the device serial)
#   wipe-disk.sh --execute --method overwrite /dev/sdX   # force a method
#
# Methods:
#   nvme-sanitize   NVMe Sanitize (crypto erase if supported, else block erase)
#   nvme-format     NVMe Format with Secure Erase Settings (if sanitize unsupported)
#   ata-erase       ATA Security Erase (SATA SSD/HDD; covers remapped sectors)
#   discard         blkdiscard --secure, else blkdiscard (SSD / thin-provisioned virtual disks)
#   overwrite       one pass of zeros over the whole device (HDD; NIST 800-88 "Clear")
#
# Nothing is written without --execute AND the typed serial number.
#
# STATUS: the planning/refusal logic is tested; the erase commands have NOT
# been run against real hardware by the authors yet. Try --execute on a
# disposable disk first. Parsing of `nvme sanitize-log` differs between
# nvme-cli versions — watch the output.
set -euo pipefail

EXECUTE=0
FORCE_METHOD=""
DEV=""

die() { echo "error: $*" >&2; exit 1; }
info() { printf '  %-14s %s\n' "$1" "$2"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --execute) EXECUTE=1 ;;
        --method) shift; FORCE_METHOD="${1:-}" ;;
        -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
        /dev/*) DEV="$1" ;;
        *) die "unknown argument: $1" ;;
    esac
    shift
done

[ -n "$DEV" ] || die "usage: $0 [--execute] [--method M] /dev/DEVICE"
[ "$(id -u)" -eq 0 ] || die "must run as root"
[ -b "$DEV" ] || die "$DEV is not a block device"
command -v lsblk >/dev/null || die "lsblk not found"

DEV=$(readlink -f "$DEV")
NAME=$(basename "$DEV")
TYPE=$(lsblk -dno TYPE "$DEV")
[ "$TYPE" = "disk" ] || die "$DEV is a '$TYPE', not a whole disk (give the disk, not a partition)"

# --- Refuse devices in use -------------------------------------------------
if lsblk -nro MOUNTPOINTS "$DEV" 2>/dev/null | grep -q .; then
    die "$DEV (or a partition) is mounted:
$(lsblk -o NAME,MOUNTPOINTS "$DEV")"
fi
if grep -q "^$DEV" /proc/swaps || lsblk -nro NAME "$DEV" | sed 's|^|/dev/|' | grep -qxFf - <(awk 'NR>1{print $1}' /proc/swaps); then
    die "$DEV (or a partition) is used as swap"
fi
for p in /sys/block/"$NAME"/holders/* /sys/block/"$NAME"/"$NAME"*/holders/*; do
    [ -e "$p" ] && die "$DEV is held by $(basename "$p") (LVM/RAID/dm-crypt) — deactivate it first"
done

# --- Device facts ------------------------------------------------------------
SIZE=$(lsblk -dnbo SIZE "$DEV")
ROTA=$(lsblk -dno ROTA "$DEV" | tr -d ' ')
TRAN=$(lsblk -dno TRAN "$DEV" | tr -d ' ')
MODEL=$(lsblk -dno MODEL "$DEV" | sed 's/ *$//')
SERIAL=$(lsblk -dno SERIAL "$DEV" | tr -d ' ')
DISCARD=$(lsblk -dnbo DISC-MAX "$DEV" | tr -d ' ')
VIRTUAL=0
case "$MODEL" in *QEMU*|*VMware*|*Virtual*|*VBOX*|*PERC*|*LSI*|*MegaRAID*|*"Logical Volume"*|*BlockVolume*) VIRTUAL=1 ;; esac
[ -z "$TRAN" ] && [ "${NAME#vd}" != "$NAME" ] && VIRTUAL=1

echo "Device:"
info "path" "$DEV"
info "model" "${MODEL:-unknown}"
info "serial" "${SERIAL:-unknown}"
info "size" "$(numfmt --to=iec "$SIZE" 2>/dev/null || echo "$SIZE bytes")"
info "transport" "${TRAN:-none}"
info "rotational" "$([ "$ROTA" = 1 ] && echo yes || echo no)"
info "discard" "$([ "${DISCARD:-0}" != 0 ] && echo supported || echo no)"
[ "$VIRTUAL" = 1 ] && info "note" "looks virtual / behind a RAID controller: physical media not reachable"

# --- Choose a method -----------------------------------------------------------
ata_erase_ok() {
    command -v hdparm >/dev/null || return 1
    local id; id=$(hdparm -I "$DEV" 2>/dev/null) || return 1
    grep -q "supported: enhanced erase\|^\s*supported$" <<<"$(grep -A8 '^Security:' <<<"$id")" || return 1
    grep -A8 '^Security:' <<<"$id" | grep -q "not.*frozen" || { echo "  (ATA security is FROZEN — suspend/resume the machine (echo mem > /sys/power/state) to unfreeze)"; return 1; }
    grep -A8 '^Security:' <<<"$id" | grep -q "not.*locked" || return 1
}

nvme_sanicap() {
    command -v nvme >/dev/null || { echo 0; return; }
    nvme id-ctrl "$DEV" 2>/dev/null | awk '/^sanicap/{print $3; exit}' || echo 0
}

METHOD="$FORCE_METHOD"
if [ -z "$METHOD" ]; then
    if [ "${TRAN}" = "nvme" ] || [ "${NAME#nvme}" != "$NAME" ]; then
        cap=$(nvme_sanicap)
        if [ $((cap & 0x3)) -ne 0 ] 2>/dev/null; then METHOD=nvme-sanitize; else METHOD=nvme-format; fi
    elif [ "$VIRTUAL" = 1 ]; then
        if [ "${DISCARD:-0}" != 0 ]; then METHOD=discard; else METHOD=overwrite; fi
    elif ata_erase_ok; then
        METHOD=ata-erase
    elif [ "$ROTA" = 0 ] && [ "${DISCARD:-0}" != 0 ]; then
        METHOD=discard
    else
        METHOD=overwrite
    fi
fi

echo
echo "Planned method: $METHOD"
case "$METHOD" in
    nvme-sanitize) echo "  nvme sanitize (crypto erase if supported, else block erase); the controller erases all NAND incl. spare area." ;;
    nvme-format)   echo "  nvme format --ses=1 (user data erase); weaker than sanitize, but covers the namespace." ;;
    ata-erase)     echo "  ATA Security Erase (enhanced if supported): the drive erases itself incl. remapped sectors." ;;
    discard)       echo "  blkdiscard --secure (else plain blkdiscard): SSD/virtual disk drops all blocks." ;;
    overwrite)     echo "  one pass of zeros over all $(numfmt --to=iec "$SIZE" 2>/dev/null || echo "$SIZE bytes"); remapped sectors are NOT reached." ;;
    *) die "unknown method: $METHOD" ;;
esac
[ "$VIRTUAL" = 1 ] && echo "  WARNING: on virtual/RAID storage the provider's backing store may keep copies; rely on their deprovisioning policy too."

if [ "$EXECUTE" != 1 ]; then
    echo
    echo "Plan only. Re-run with --execute to erase $DEV."
    exit 0
fi

# --- Confirm ----------------------------------------------------------------------
echo
want="${SERIAL:-$NAME}"
read -r -p "ALL DATA ON $DEV WILL BE DESTROYED. Type the serial number ($([ -n "$SERIAL" ] && echo serial || echo "device name '$NAME'")) to continue: " typed
[ "$typed" = "$want" ] || die "confirmation did not match — nothing was done"

# --- Execute ------------------------------------------------------------------------
case "$METHOD" in
    nvme-sanitize)
        cap=$(nvme_sanicap)
        if [ $((cap & 0x1)) -ne 0 ]; then act=4; else act=2; fi  # 4 = crypto erase, 2 = block erase
        nvme sanitize "$DEV" --sanact="$act"
        echo "Waiting for sanitize to complete…"
        while :; do
            st=$(nvme sanitize-log "$DEV" 2>/dev/null | awk -F: '/SPROG|Sanitize Progress/{gsub(/ /,"",$2); print $2; exit}')
            [ "${st:-65535}" = 65535 ] && break
            sleep 5
        done ;;
    nvme-format)
        nvme format "$DEV" --ses=1 --force ;;
    ata-erase)
        pw=rmshred-wipe
        hdparm --user-master u --security-set-pass "$pw" "$DEV"
        if hdparm -I "$DEV" | grep -q "supported: enhanced erase"; then
            hdparm --user-master u --security-erase-enhanced "$pw" "$DEV"
        else
            hdparm --user-master u --security-erase "$pw" "$DEV"
        fi ;;
    discard)
        blkdiscard --secure "$DEV" 2>/dev/null || blkdiscard "$DEV" ;;
    overwrite)
        dd if=/dev/zero of="$DEV" bs=4M oflag=direct status=progress conv=fsync || [ $? -eq 1 ]  # dd exits 1 at end of device
        ;;
esac
sync

# --- Verify (sample reads) -----------------------------------------------------------
echo "Verifying 64 random 1 MiB samples…"
nonzero=0
blocks=$((SIZE / 1048576))
for _ in $(seq 1 64); do
    off=$(( (RANDOM * 32768 + RANDOM) % (blocks > 0 ? blocks : 1) ))
    if dd if="$DEV" bs=1M skip="$off" count=1 iflag=direct 2>/dev/null | tr -d '\0' | head -c1 | grep -q .; then
        nonzero=$((nonzero + 1))
    fi
done
case "$METHOD" in
    nvme-sanitize|ata-erase)
        echo "  $nonzero/64 samples non-zero (expected for crypto/vendor erase: reads may return random data)." ;;
    *)
        if [ "$nonzero" -eq 0 ]; then echo "  all samples read as zero."; else echo "  WARNING: $nonzero/64 samples are not zero."; exit 2; fi ;;
esac
echo "Done: $DEV erased with $METHOD."
