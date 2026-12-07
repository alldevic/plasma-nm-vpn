"""where.py APP WINDOW NAME [ROLE]: the screen point at the middle of the showing accessible NAME (of ROLE, e.g.
"list item") in the window WINDOW of APP, as "x y" for a QEMU click; "above" or "below" when it exists but lies
outside the window's view or a scroll area's, "none" when it does not exist (yet: a list creates its delegates near
the view)."""
import os
import subprocess
import sys

import pyatspi


def walk(a, pred, out):
    if a is None:
        return out
    if pred(a):
        out.append(a)
    for c in a:
        walk(c, pred, out)
    return out


app_name, window, name = sys.argv[1:4]
role = sys.argv[4] if len(sys.argv) > 4 else None
app = next(a for a in pyatspi.Registry.getDesktop(0) if a.name == app_name)
frame = next(f for f in walk(app, lambda a: a.name == window and a.getRole() in (pyatspi.ROLE_FRAME, pyatspi.ROLE_DIALOG,
                                                                                    pyatspi.ROLE_WINDOW), []))
found = walk(frame, lambda a: a.name == name and (role is None or a.getRoleName() == role), [])
if not found:
    sys.exit(print("none"))
fx, fy, fw, fh = frame.queryComponent().getExtents(pyatspi.WINDOW_COORDS)
x, y, w, h = found[0].queryComponent().getExtents(pyatspi.WINDOW_COORDS)
top, bottom = fy + 30, fy + fh - 30
# What it lies in clips it too: a scroll area's viewport.
a = found[0].parent
while a is not None and a != frame:
    _, ay, _, ah = a.queryComponent().getExtents(pyatspi.WINDOW_COORDS)
    top, bottom = max(top, ay), min(bottom, ay + ah)
    a = a.parent
if y < top:
    sys.exit(print("above"))
if y + h > bottom:
    sys.exit(print("below"))
ox, oy = subprocess.run([os.path.join(os.path.dirname(os.path.abspath(__file__)), "geometry.sh"), window],
                        capture_output=True, text=True, check=True).stdout.split()
print(int(ox) + x + w // 2, int(oy) + y + h // 2)
