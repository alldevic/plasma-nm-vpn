"""focused.py APP WINDOW: the role and name ("role:name") of the control with the keyboard focus in WINDOW of APP,
in brackets the label that labels it and in parentheses its description, as a screen reader announces them. Qt leaves the focused state on list
items, page tabs and containers it has left, so only controls count."""
import sys

import pyatspi

CONTROLS = (pyatspi.ROLE_TEXT, pyatspi.ROLE_PASSWORD_TEXT, pyatspi.ROLE_ENTRY, pyatspi.ROLE_COMBO_BOX,
            pyatspi.ROLE_PUSH_BUTTON, pyatspi.ROLE_CHECK_BOX, pyatspi.ROLE_LIST, pyatspi.ROLE_TREE,
            pyatspi.ROLE_TABLE, pyatspi.ROLE_SPIN_BUTTON, pyatspi.ROLE_RADIO_BUTTON, pyatspi.ROLE_PUSH_BUTTON_MENU)


def walk(a, pred, out):
    if a is None:
        return out
    if pred(a):
        out.append(a)
    for c in a:
        walk(c, pred, out)
    return out


app = next(a for a in pyatspi.Registry.getDesktop(0) if a.name == sys.argv[1])
window = next(w for w in walk(app, lambda a: a.name == sys.argv[2] and a.getRole() in (pyatspi.ROLE_DIALOG,
                                                                                     pyatspi.ROLE_FRAME), []))
focused = walk(window, lambda a: a.getRole() in CONTROLS and a.getState().contains(pyatspi.STATE_FOCUSED)
               and a.getState().contains(pyatspi.STATE_SHOWING), [])
if not focused:
    sys.exit(print(""))
c = focused[-1]
labels = [r.getTarget(i).name for r in c.getRelationSet() if r.getRelationType() == pyatspi.RELATION_LABELLED_BY
          for i in range(r.getNTargets())]
print(f"{c.getRoleName()}:{c.name}" + (f" [{', '.join(labels)}]" if labels else "")
      + (f" ({c.description})" if c.description else ""))
