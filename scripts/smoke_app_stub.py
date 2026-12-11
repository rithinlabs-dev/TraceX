"""Smoke-test app_legacy.py with a STUB 'streamlit' module. This is NOT a real Streamlit run."""
import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


class _Any:
    """Context manager / callable that swallows everything."""
    def __init__(self, ret=None): self._ret = ret
    def __call__(self, *a, **k): return self._ret
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def __getitem__(self, i): return self
    def __getattr__(self, n):
        if n.startswith('__'):
            raise AttributeError(n)
        return getattr(st, n)      # column/tab objects behave like st itself
    def __iter__(self): return iter([self] * 9)


class Stub(types.ModuleType):
    def __init__(self):
        super().__init__("streamlit")
        self.session_state = {}
        self.sidebar = self
        self.calls = []
        self.loaded_sample = True

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        def f(*a, **k):
            self.calls.append(name)
            if name == "button":
                return a[0] == "Load synthetic sample" and self.loaded_sample
            if name in ("columns",):
                n = a[0] if isinstance(a[0], int) else len(a[0])
                return [_Any() for _ in range(n)]
            if name == "tabs":
                return [_Any() for _ in a[0]]
            if name in ("expander", "container", "spinner"):
                return _Any()
            if name == "selectbox":
                opts = a[1]
                return opts[0] if opts and opts[0] != "" else (opts[1] if len(opts) > 1 else "")
            if name == "multiselect":
                return []
            if name in ("checkbox",):
                return a[1] if len(a) > 1 else k.get("value", False)
            if name == "text_input":
                return a[1] if len(a) > 1 else ""
            if name == "number_input":
                return a[3] if len(a) > 3 else a[1]
            if name == "slider":
                return a[3]
            if name == "file_uploader":
                return [] if k.get("accept_multiple_files") else None
            if name == "stop":
                raise SystemExit("st.stop")
            return _Any()
        return f


st = Stub()
sys.modules["streamlit"] = st
comp = types.ModuleType("streamlit.components"); v1 = types.ModuleType("streamlit.components.v1")
html_sizes = []
v1.html = lambda h, **k: html_sizes.append(len(h))
sys.modules["streamlit.components"], sys.modules["streamlit.components.v1"] = comp, v1
comp.v1 = v1; st.components = comp

# 1) with data loaded
src = (Path(__file__).resolve().parent.parent / "app_legacy.py").read_text()
exec(compile(src, "app_legacy.py", "exec"), {"__name__": "__main__"})
assert "result" in st.session_state, "sample did not load"
assert html_sizes and html_sizes[0] > 1000, "graph HTML not rendered"
print("with data: OK;", len(st.calls), "widget calls; graph html bytes:", html_sizes[0])

# 2) no data -> info + stop
st.session_state.clear(); st.loaded_sample = False
try:
    exec(compile(src, "app_legacy.py", "exec"), {"__name__": "__main__"})
except SystemExit as e:
    print("empty state: OK (", e, ")")
print("STUB SMOKE TEST PASSED (not a real Streamlit run)")
