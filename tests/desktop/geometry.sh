#!/bin/bash
# geometry.sh CAPTION: the client area of the window CAPTION on the screen, "x y" (AT-SPI gives Qt's coordinates
# relative to the window on Wayland). A KWin script prints it to the journal.
set -euo pipefail
tag=pnv-geometry-$$-$RANDOM
js=$(mktemp --suffix=.js)
cat > "$js" <<JS
for (const w of workspace.windowList())
    if (w.caption === "$1") print("$tag " + Math.round(w.clientGeometry.x) + " " + Math.round(w.clientGeometry.y));
JS
id=$(busctl --user call org.kde.KWin /Scripting org.kde.kwin.Scripting loadScript ss "$js" "$tag" | cut -d' ' -f2)
busctl --user call org.kde.KWin "/Scripting/Script$id" org.kde.kwin.Script run >/dev/null
busctl --user call org.kde.KWin /Scripting org.kde.kwin.Scripting unloadScript s "$tag" >/dev/null || true
rm -f "$js"
for _ in $(seq 20); do
  line=$(journalctl --user -b -o cat --since=-30s | grep -m1 "$tag" || true)
  [ -n "$line" ] && { echo "${line#*$tag }"; exit 0; }
  sleep 0.1
done
exit 1
