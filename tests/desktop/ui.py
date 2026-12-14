"""ui.py APP STEP...: drive APP's accessibles through AT-SPI. Steps:
click:[PARENT/]NAME   press the showing accessible NAME (inside the showing button PARENT)
focus:[PARENT/]NAME   give it the keyboard focus (QML buttons of the applet ignore a press)
open:BUTTON:ITEM      press BUTTON unless ITEM shows, then wait for ITEM
text:N:VALUE          set the N-th showing editable text or password field
search:VALUE          set the showing editable text named "Search" (the applet's filter: its list creates rows
                      only near the view)
dump                  print the showing accessibles that have a name, with a description where they have one
wait:SECONDS
Run in the session: XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus."""
import sys, time, pyatspi


def app(name):
    return next(a for a in pyatspi.Registry.getDesktop(0) if a.name == name)


def all_(a, pred, out):
    if a is None:
        return out
    if pred(a):
        out.append(a)
    for c in a:
        all_(c, pred, out)
    return out


def showing(a):
    return a.getState().contains(pyatspi.STATE_SHOWING)


def act(a, names):
    q = a.queryAction()
    q.doAction(next((i for i in range(q.nActions) if q.getName(i).lower() in names), 0))


def find(root, arg):
    *scope, target = arg.split("/")
    for part in scope:
        root = next(a for a in all_(root, lambda a: a.name == part and showing(a)
                                    and a.getRole() == pyatspi.ROLE_PUSH_BUTTON, []))
    return next(a for a in all_(root, lambda a: a.name == target and showing(a), []))


name = sys.argv[1]
for step in sys.argv[2:]:
    kind, _, arg = step.partition(":")
    root = app(name)
    if kind == "click":
        act(find(root, arg), ("press", "click", "toggle"))
    elif kind == "focus":
        act(find(root, arg), ("setfocus",))
    elif kind == "open":
        button, _, item = arg.partition(":")
        def shown():
            return any(all_(app(name), lambda a: a.name == item and showing(a), []))
        if not shown():
            act(find(root, button), ("press", "click", "toggle"))
            for _ in range(20):
                time.sleep(0.25)
                if shown():
                    break
            else:
                sys.exit(f"{item} not shown")
    elif kind == "text":
        n, _, value = arg.partition(":")
        roles = (pyatspi.ROLE_PASSWORD_TEXT, pyatspi.ROLE_TEXT, pyatspi.ROLE_ENTRY)
        fields = all_(root, lambda a: a.getRole() in roles and showing(a)
                      and a.getState().contains(pyatspi.STATE_EDITABLE), [])
        fields[int(n)].queryEditableText().setTextContents(value)
    elif kind == "search":
        field = next(a for a in all_(root, lambda a: a.name == "Search" and showing(a)
                                     and a.getState().contains(pyatspi.STATE_EDITABLE), []))
        field.queryEditableText().setTextContents(arg)
        time.sleep(0.5)
    elif kind == "dump":
        for a in all_(root, lambda a: showing(a) and a.name, []):
            print(a.getRoleName(), repr(a.name), *([repr(a.description)] if a.description else []))
    elif kind == "wait":
        time.sleep(float(arg))
