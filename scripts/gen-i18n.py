"""Validate per-language UI dictionaries and merge them into assets/ui/i18n.json."""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "assets", "ui", "i18n")
OUT = os.path.join(ROOT, "assets", "ui", "i18n.json")
LANGS = ["en", "ru", "uk", "de", "fr", "es", "pt", "it", "pl", "tr", "ar", "fa", "hi", "zh", "ja", "ko", "vi", "id"]
PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")


def load(code):
    with open(os.path.join(SRC, code + ".json"), encoding="utf-8") as f:
        return json.load(f)


def main():
    en = load("en")
    merged = {}
    errors = []
    for code in LANGS:
        data = load(code)
        missing = sorted(set(en) - set(data))
        extra = sorted(set(data) - set(en))
        if missing:
            errors.append(f"{code}: missing keys: {missing}")
        if extra:
            errors.append(f"{code}: extra keys: {extra}")
        for key, value in data.items():
            if not isinstance(value, str) or not value.strip():
                errors.append(f"{code}.{key}: empty value")
                continue
            src = en.get(key, "")
            want = set(PLACEHOLDER.findall(src))
            got = set(PLACEHOLDER.findall(value))
            if want != got:
                errors.append(f"{code}.{key}: placeholders {sorted(want)} != {sorted(got)}")
        merged[code] = data
    if errors:
        print("\n".join(errors))
        sys.exit(1)
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump(merged, f, ensure_ascii=False, separators=(",", ":"))
        f.write("\n")
    print(f"i18n.json: {len(LANGS)} languages, {len(en)} keys, {os.path.getsize(OUT)} bytes")


if __name__ == "__main__":
    main()
