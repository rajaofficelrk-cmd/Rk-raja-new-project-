import argparse
import json
import sys
from pathlib import Path

from analyzer import analyze_message, load_config


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze text for mixed-script spam/scam patterns.")
    parser.add_argument("--file", type=Path, help="Input text file path")
    parser.add_argument("--config", type=Path, default=Path("config.json"), help="Config JSON path")
    parser.add_argument("--out", type=Path, help="Optional JSON output path")
    args = parser.parse_args()

    if args.file:
        raw_text = args.file.read_text(encoding="utf-8")
    elif not sys.stdin.isatty():
        raw_text = sys.stdin.read()
    else:
        parser.error("Provide --file or pipe text via stdin.")

    cfg = load_config(args.config)
    report = analyze_message(raw_text, cfg)
    output = json.dumps(report, indent=2, ensure_ascii=False)

    if args.out:
        args.out.write_text(output + "\n", encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
