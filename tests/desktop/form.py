"""form.py APP WINDOW STEP...: fill a Qt Widgets window of APP through AT-SPI, by accessible names.
  text:NAME=VALUE     the text field NAME
  check:NAME=yes|no   the check box NAME
  click:NAME          the button or page tab NAME
  open:OTHER=ITEM     print the Down presses (negative: Up) that make ITEM current in the combo box offering OTHER
                      and ITEM, and open its popup unless none: selecting through AT-SPI does not change a QComboBox,
                      keys do
  scroll:up|down      move the window's first showing vertical scroll bar by a fifth of its range (a wheel would
                      also turn the combo box under the pointer)
  wait:SECONDS"""
import sys
import time

import pyatspi

TEXT = (pyatspi.ROLE_TEXT, pyatspi.ROLE_PASSWORD_TEXT, pyatspi.ROLE_ENTRY)


def walk(a, pred, out):
    if a is None:
        return out
    if pred(a):
        out.append(a)
    for c in a:
        walk(c, pred, out)
    return out


def press(a, names=("press", "click", "toggle", "switch")):
    q = a.queryAction()
    q.doAction(next((i for i in range(q.nActions) if q.getName(i).lower() in names), 0))


app = next(a for a in pyatspi.Registry.getDesktop(0) if a.name == sys.argv[1])
window = next(w for w in walk(app, lambda a: a.name == sys.argv[2] and a.getRole() in (pyatspi.ROLE_DIALOG, pyatspi.ROLE_FRAME), []))
for step in sys.argv[3:]:
    kind, _, arg = step.partition(":")
    name, _, value = arg.partition("=")

    def one(pred):
        found = walk(window, lambda a: a.name == name and a.getState().contains(pyatspi.STATE_SHOWING) and pred(a), [])
        if not found:
            sys.exit(f"no {kind} {name!r}")
        return found[0]
    if kind == "text":
        one(lambda a: a.getRole() in TEXT).queryEditableText().setTextContents(value)
    elif kind == "check":
        box = one(lambda a: a.getRole() == pyatspi.ROLE_CHECK_BOX)
        if box.getState().contains(pyatspi.STATE_CHECKED) != (value == "yes"):
            press(box)
    elif kind == "click":
        press(one(lambda a: a.getRole() in (pyatspi.ROLE_PUSH_BUTTON, pyatspi.ROLE_PAGE_TAB)))
    elif kind == "open":
        # NAME: an item the combo box offers besides ITEM, to tell it from others (it is named by its current item).
        def offers(a):
            items = [i.name for i in walk(a, lambda c: c.getRole() in (pyatspi.ROLE_LIST_ITEM, pyatspi.ROLE_MENU_ITEM), [])]
            return name in items and value in items
        combo = next((c for c in walk(window, lambda a: a.getRole() == pyatspi.ROLE_COMBO_BOX
                                       and a.getState().contains(pyatspi.STATE_SHOWING), []) if offers(c)), None)
        if combo is None:
            sys.exit(f"no combo box offering {name!r} and {value!r}")
        names = [i.name for i in walk(combo, lambda a: a.getRole() in (pyatspi.ROLE_LIST_ITEM, pyatspi.ROLE_MENU_ITEM), [])]
        n = names.index(value) - names.index(combo.name)
        if n:
            press(combo, ("press",))
            for _ in range(40):
                if walk(combo, lambda a: a.getRole() == pyatspi.ROLE_LIST and a.getState().contains(pyatspi.STATE_SHOWING), []):
                    break
                time.sleep(0.05)
            else:
                sys.exit(f"{combo.name!r}: no popup")
        print(n)
    elif kind == "scroll":
        bars = walk(window, lambda a: a.getRole() == pyatspi.ROLE_SCROLL_BAR and a.getState().contains(pyatspi.STATE_SHOWING)
                    and a.getState().contains(pyatspi.STATE_VERTICAL), [])
        if not bars:
            sys.exit("no scroll bar")
        v = bars[0].queryValue()
        step = (v.maximumValue - v.minimumValue) / 5
        v.currentValue = max(v.minimumValue, min(v.maximumValue, v.currentValue + (step if arg == "down" else -step)))
    elif kind == "wait":
        time.sleep(float(arg))
    time.sleep(0.2)
