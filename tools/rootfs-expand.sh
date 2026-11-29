#!/bin/sh /etc/rc.common
# Opt-in, native x86 ext4 image only. Never move or shrink partitions.
START=99

safe_table() {
    # Input is parted machine-readable output in bytes. Reject malformed tables,
    # unexpected table types, any later partition, or any root shrink.
    awk -F: -v start="$1" -v size="$2" -v total="$3" '
    NR==2 {
        if ($6!="gpt" && $6!="msdos") bad=1
        bytes=$2; sub(/B$/, "", bytes)
        if (bytes !~ /^[0-9]+$/ || bytes+0!=total) bad=1
        header=1
    }
    $1 ~ /^[0-9]+$/ {
        a=$2; b=$3; sub(/B$/, "", a); sub(/B$/, "", b)
        if(a !~ /^[0-9]+$/ || b !~ /^[0-9]+$/ || b+0<a+0 || b+0>=total) bad=1
        if($1=="2"){roots++; if(a+0!=start || b+1<start+size) bad=1}
        else if(b+0>=start) bad=1
    }
    END {exit !(header && roots==1 && !bad)}'
}

expand_root() {
    local mm fs node part disk sys p start size total end other_start other_size table
    [ "$(uname -m)" = x86_64 ] || return 1
    mm=$(awk '$5 == "/" {print $3; exit}' /proc/self/mountinfo)
    fs=$(awk '$5 == "/" {for(i=6;i<=NF;i++)if($i=="-"){print $(i+1);exit}}' /proc/self/mountinfo)
    [ "$fs" = ext4 ] && [ -n "$mm" ] || return 1
    node=$(readlink -f "/sys/dev/block/$mm") || return 1
    [ -r "$node/partition" ] && [ "$(cat "$node/partition")" = 2 ] || return 1
    part="/dev/${node##*/}"
    sys=$(dirname "$node")
    disk="/dev/${sys##*/}"
    case "${disk##*/}" in sd[a-z]*|vd[a-z]*|nvme[0-9]*n[0-9]*|mmcblk[0-9]*) ;; *) return 1;; esac
    [ -b "$part" ] && [ -b "$disk" ] || return 1
    [ "$(cat "$sys/ro")" = 0 ] && [ "$(cat "$node/ro")" = 0 ] || return 1
    start=$(cat "$node/start"); size=$(cat "$node/size"); total=$(cat "$sys/size")
    case "$start:$size:$total" in *[!0-9:]*) return 1;; esac
    [ "$start" -gt 0 ] && [ "$size" -gt 0 ] || return 1
    end=$((start+size))
    [ "$total" -ge "$end" ] || return 1
    # Only a final root partition may grow; reject any later or overlapping partition.
    for p in "$sys"/*; do
        [ -f "$p/partition" ] || continue
        [ "$p" = "$node" ] && continue
        other_start=$(cat "$p/start"); other_size=$(cat "$p/size")
        case "$other_start:$other_size" in *[!0-9:]*) return 1;; esac
        [ "$((other_start+other_size))" -le "$start" ] || return 1
    done
    for p in parted partx resize2fs; do command -v "$p" >/dev/null || return 1; done
    # Leave normal GPT end metadata to parted. Skip partition editing if already full.
    if [ "$((total-end))" -gt 16384 ]; then
        # --fix handles a relocated GPT backup header after writing a small image to a larger disk.
        # Verify the on-disk start and end before touching the partition, including after a prior boot.
        table=$(parted -m -s -f "$disk" unit B print) || return 1
        printf '%s\n' "$table" | safe_table "$((start*512))" "$((size*512))" "$((total*512))" || return 1
        parted -s -f "$disk" resizepart 2 100% || return 1
        partx -u --nr 2 "$disk" >/dev/null 2>&1 || true
        [ "$(cat "$node/start")" = "$start" ] || return 1
        [ "$(cat "$node/size")" -gt "$size" ] || {
            logger -t rustwrt-rootfs "Partition updated; reboot required before filesystem expansion"
            return 2
        }
    fi
    # ext4 supports online growth; never attempt offline checks on the mounted root.
    resize2fs "$part" || return 1
    return 0
}

start() {
    [ -e /etc/.rustwrt-rootfs-expanded ] && return 0
    # No other root layout (including squashfs/overlay, dm or loop) is modified.
    if ! mkdir /tmp/rustwrt-rootfs-expand.lock 2>/dev/null; then return 0; fi
    expand_root
    local status=$?
    rmdir /tmp/rustwrt-rootfs-expand.lock
    if [ "$status" = 0 ]; then
        touch /etc/.rustwrt-rootfs-expanded
        logger -t rustwrt-rootfs "Root filesystem expansion complete"
    elif [ "$status" = 1 ]; then
        logger -t rustwrt-rootfs "Expansion skipped or failed; unsupported layout or tool error"
    fi
    return 0
}
