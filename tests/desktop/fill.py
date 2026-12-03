"""fill.py SECRET: wait up to 20 s for kded6's "VPN secrets" dialog, type SECRET and press OK."""
import sys, time, pyatspi


def find(a, pred):
    if pred(a):
        return a
    for c in a:
        if c is not None and (r := find(c, pred)):
            return r


def dialog():
    for app in pyatspi.Registry.getDesktop(0):
        if app.name == "kded6":
            return find(app, lambda a: a.getRole() == pyatspi.ROLE_DIALOG and "secrets" in a.name)


for _ in range(80):
    if (d := dialog()):
        break
    time.sleep(0.25)
else:
    sys.exit("no dialog")
field = find(d, lambda a: a.getRole() == pyatspi.ROLE_PASSWORD_TEXT and a.getState().contains(pyatspi.STATE_SHOWING))
field.queryEditableText().setTextContents(sys.argv[1])
ok = find(d, lambda a: a.getRole() == pyatspi.ROLE_PUSH_BUTTON and a.name == "OK")
q = ok.queryAction()
q.doAction(next(i for i in range(q.nActions) if q.getName(i).lower() == "press"))
