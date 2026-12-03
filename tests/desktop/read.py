"""read.py APP NAME: the text of APP's showing accessible NAME (a field's contents), or of every showing label whose
text contains NAME when no accessible is named so, one a line."""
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
showing = lambda a: a.getState().contains(pyatspi.STATE_SHOWING)
named = walk(app, lambda a: a.name == sys.argv[2] and showing(a), [])
if named:
    t = named[0].queryText()
    print(t.getText(0, t.characterCount))
else:
    for a in walk(app, lambda a: a.getRole() == pyatspi.ROLE_LABEL and sys.argv[2] in a.name and showing(a), []):
        print(a.name)
