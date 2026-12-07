"""state.py APP NAME: "checked" or "unchecked" for APP's showing accessible NAME (a check box or a checkable item);
nothing when none is named so."""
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


app = next(a for a in pyatspi.Registry.getDesktop(0) if a.name == sys.argv[1])
found = walk(app, lambda a: a.name == sys.argv[2] and a.getState().contains(pyatspi.STATE_SHOWING), [])
if found:
    print("checked" if found[0].getState().contains(pyatspi.STATE_CHECKED) else "unchecked")
