

from __future__ import annotations
from .deps import Any, Callable, cf, sys, time
from .ui import C, _NO_COLOR, color, info

# ═══════════════════════════════════════════════════════════════
# SPINNER
# ═══════════════════════════════════════════════════════════════

def spinner(fn: Callable[..., Any], label: str, *a: Any, **kw: Any) -> Any:
    info(label)
    t0 = time.time()
    with cf.ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(fn, *a, **kw)
        frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        i = 0
        while not fut.done():
            if not _NO_COLOR:
                sys.stdout.write(f"\r  {color(frames[i % len(frames)], C.CYAN)} "
                                 f"{color(f'working… {time.time()-t0:4.1f}s', C.DIM)}")
                sys.stdout.flush()
            i += 1
            time.sleep(0.1)
        if not _NO_COLOR:
            sys.stdout.write("\r" + " " * 40 + "\r")
        return fut.result()
