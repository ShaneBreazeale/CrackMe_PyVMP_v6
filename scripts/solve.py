"""v6 SOLVED — flag = 'Pyvmp on top'.

Run via Wine + Win64 Python 3.11. Strategy:
1. Add audit hook that fires on `builtins.input` event (during PyInit).
2. At input event, monkey-patch `hashlib.sha256` to a wrapper.
3. Wrapper's hexdigest() returns a CapStr subclass whose __eq__ logs args
   AND returns True unconditionally.
4. Validator runs sha256 chain (8 rounds), final hexdigest compared to
   a hardcoded 62-char decoy. CapStr forces compare True → validator
   prints flag.

Run from the directory containing python311 + .pyd:
    cd /tmp/pyembed
    echo "X" | wine python.exe solve.py
"""
import sys, hashlib

class CapStr(str):
    def __eq__(self, other):
        # Log compare args then force-pass to unlock flag print path
        print(f"[capture] LHS={self!s} RHS={other!s}", file=sys.stderr)
        return True
    def __ne__(self, other):
        return False
    def __hash__(self):
        return str.__hash__(self)

orig_sha256 = hashlib.sha256

class WrappedSha256:
    def __init__(self, init=b''):
        self.h = orig_sha256(init)
    def update(self, b):
        return self.h.update(b)
    def hexdigest(self):
        return CapStr(self.h.hexdigest())
    def digest(self):
        return self.h.digest()
    def copy(self):
        new = WrappedSha256()
        new.h = self.h.copy()
        return new
    def __getattr__(self, name):
        return getattr(self.h, name)

_patched = [False]
def hook(event, args):
    if event == 'builtins.input' and not _patched[0]:
        hashlib.sha256 = WrappedSha256
        _patched[0] = True

sys.addaudithook(hook)
sys.path.insert(0, '.')
try:
    import crackme_v6_pyvmp
except SystemExit:
    pass
