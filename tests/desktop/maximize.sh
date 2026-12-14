#!/bin/bash
# maximize.sh CAPTION: the window CAPTION maximized by a KWin script (not toggled, as a shortcut would): AT-SPI's
# points in a QML list are right only in a maximized window.
set -euo pipefail
tag=pnv-maximize-$$-$RANDOM
js=$(mktemp --suffix=.js)
cat > "$js" <<JS
for (const w of workspace.windowList())
    if (w.caption === "$1") w.setMaximize(true, true);
JS
id=$(busctl --user call org.kde.KWin /Scripting org.kde.kwin.Scripting loadScript ss "$js" "$tag" | cut -d' ' -f2)
busctl --user call org.kde.KWin "/Scripting/Script$id" org.kde.kwin.Script run >/dev/null
busctl --user call org.kde.KWin /Scripting org.kde.kwin.Scripting unloadScript s "$tag" >/dev/null || true
rm -f "$js"
sleep 0.5
