"""Check repository-local Markdown links and required Claude skill metadata."""

from pathlib import Path
import re
import sys
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
SKIP = {".git", ".venv", ".local", "__pycache__"}
errors: list[str] = []

for file in ROOT.rglob("*.md"):
    if SKIP.intersection(file.relative_to(ROOT).parts):
        continue
    text = file.read_text(encoding="utf-8")
    for target in re.findall(r"(?<!!)\[[^\]]+\]\(([^)]+)\)", text):
        target = target.split("#", 1)[0].split(" ", 1)[0]
        if not target or "://" in target or target.startswith(("mailto:", "#")):
            continue
        if not (file.parent / unquote(target)).exists():
            errors.append(f"{file.relative_to(ROOT)}: missing {target}")
    if file.name == "SKILL.md":
        frontmatter = text.split("---", 2)
        if len(frontmatter) < 3 or not all(
            re.search(rf"^{field}:\s*\S", frontmatter[1], re.MULTILINE)
            for field in ("name", "description")
        ):
            errors.append(f"{file.relative_to(ROOT)}: missing skill frontmatter")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
print("Documentation links and skill metadata passed.")

