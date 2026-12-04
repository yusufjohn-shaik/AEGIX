from pathlib import Path

def read_report(base_dir, name):
    base = Path(base_dir).resolve()
    target = (base / name).resolve()
    target.relative_to(base)
    return target.read_text()
