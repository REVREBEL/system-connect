python3 - /Users/garystringham/github-revrebel/remote-connect/remote-connect --apply <<'EOF'
import os, sys

root = sys.argv[1]
apply = "--apply" in sys.argv[2:]
replacements = [
    ("io.github.revrebel/system-connect", "io.github.revrebel/system-connect"),
    ("REVREBEL/system-connect.git", "REVREBEL/system-connect.git"),
    ("@REVREBEL/system-connect", "@REVREBEL/system-connect"),
    ("system-connect", "system-connect"),
    ("system-connect", "system-connect"),
    ("System Connect", "System Connect"),
    ("REVREBEL", "REVREBEL"),
]

skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}

changed = 0
for dirpath, dirnames, filenames in os.walk(root):
    dirnames[:] = [d for d in dirnames if d not in skip_dirs]
    for name in filenames:
        path = os.path.join(dirpath, name)
        try:
            with open(path, "r", encoding="utf-8") as f:
                original = f.read()
        except (UnicodeDecodeError, OSError):
            continue

        updated = original
        for old, new in replacements:
            updated = updated.replace(old, new)

        if updated != original:
            with open(path, "w", encoding="utf-8") as f:
                f.write(updated)
            changed += 1
            print(f"UPDATED: {path}")

print(f"Done. Files modified: {changed}")
EOF