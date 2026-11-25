#!/bin/bash
# The live view resizes the screen to fit the viewer's device, so a phone leaves
# it phone-sized. Once nobody has been watching for a while, put it back to the
# normal size so pages lay out for a desktop again.
W="${SCREEN_WIDTH:-1280}"
H="${SCREEN_HEIGHT:-800}"
idle=0
while sleep 20; do
    # established connections to the live view's port (6080 = 0x17C0)
    if awk 'NR > 1 && $2 ~ /:17C0$/ && $4 == "01" { found = 1 } END { exit !found }' /proc/net/tcp /proc/net/tcp6 2>/dev/null; then
        idle=0
        continue
    fi
    idle=$((idle + 20))
    [ "$idle" -lt 60 ] && continue
    current=$(xrandr 2>/dev/null | sed -n 's/.*current \([0-9]*\) x \([0-9]*\).*/\1x\2/p')
    if [ -n "$current" ] && [ "$current" != "${W}x${H}" ]; then
        xrandr --fb "${W}x${H}" >/dev/null 2>&1 || xrandr -s "${W}x${H}" >/dev/null 2>&1 || true
    fi
done
