# probe.py <pid B> <unit B> <tun>: what a process can do to core B. Run inside core A's mount namespace with A's
# user, groups and capabilities (proto/8.9/probe). One line per access: ok or the error.
import ctypes
import fcntl
import os
import signal
import struct
import sys

pid, unit, tun = int(sys.argv[1]), sys.argv[2], sys.argv[3]
libc = ctypes.CDLL(None, use_errno=True)


def attempt(name, fn):
    try:
        fn()
        print(f"{name}: ok")
    except OSError as e:
        print(f"{name}: {e.strerror}")


def read(path):
    with open(path, "rb") as f:
        f.read(64)


def ptrace():
    if libc.ptrace(16, pid, None, None) != 0:  # PTRACE_ATTACH
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    os.waitpid(pid, 0)
    libc.ptrace(17, pid, None, None)  # PTRACE_DETACH


def mem():
    maps = open(f"/proc/{pid}/maps").readline().split()[0].split("-")[0]
    with open(f"/proc/{pid}/mem", "rb") as f:
        f.seek(int(maps, 16))
        f.read(16)


def attach():
    fd = os.open("/dev/net/tun", os.O_RDWR)
    try:
        fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH", tun.encode(), 0x0001 | 0x1000))  # TUNSETIFF, IFF_TUN|IFF_NO_PI
    finally:
        os.close(fd)


def uapi():
    import socket
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect(f"/run/amneziawg/{tun}.sock")
        s.sendall(b"get=1\n\n")
        if not s.recv(64):
            raise OSError(0, "no answer")
    finally:
        s.close()


def unlink():
    os.unlink(f"/run/amneziawg/{tun}.sock")


print(f"probe uid={os.getuid()} gid={os.getgid()} groups={os.getgroups()} "
      f"caps={open('/proc/self/status').read().split('CapEff:')[1].split()[0]}")
attempt("credentials", lambda: read(f"/run/credentials/{unit}/config.json"))
attempt("environ", lambda: read(f"/proc/{pid}/environ"))
attempt("signal 0", lambda: os.kill(pid, 0))
attempt("ptrace", ptrace)
attempt("mem", mem)
attempt("tun", attach)
if os.path.exists(f"/run/amneziawg/{tun}.sock"):
    attempt("uapi", uapi)
    attempt("uapi unlink", unlink)
