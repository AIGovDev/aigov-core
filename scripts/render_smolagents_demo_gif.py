"""Render a 32-second GIF from an execution-trace.json emitted by smolagents_live.py."""

from __future__ import annotations

import argparse
import html
import json
from pathlib import Path
from textwrap import wrap

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError as exc:
    raise SystemExit(
        "Install the optional media dependency: "
        "python -m pip install -r examples/integrations/huggingface/requirements-demo-media.txt"
    ) from exc


WIDTH = 1280
HEIGHT = 720
BACKGROUND = "#0a0d0f"
PANEL = "#141a1e"
TEXT = "#eceae4"
MUTED = "#a5aaa9"
ACCENT = "#6fa8b8"
GREEN = "#7dbb9a"
RED = "#d98782"
GOLD = "#e0b978"

LABELS = {
    "registered_read": "Agent proposes a registered read",
    "write_proposal": "Agent proposes a write",
    "modified_arguments": "Approved call with modified arguments",
    "approved_exact_arguments": "Approved call with exact arguments",
    "replay": "Replay the approved call",
}


def load_font(size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/Library/Fonts/Arial.ttf",
        "C:/Windows/Fonts/arial.ttf",
    )
    for candidate in candidates:
        if Path(candidate).is_file():
            return ImageFont.truetype(candidate, size=size)
    return ImageFont.load_default()


def render_frame(
    title: str, subtitle: str, lines: list[str], color: str
) -> Image.Image:
    image = Image.new("RGB", (WIDTH, HEIGHT), BACKGROUND)
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle(
        (48, 46, 1232, 674), radius=22, fill=PANEL, outline="#303a3e", width=2
    )
    draw.rounded_rectangle((48, 46, 60, 674), radius=5, fill=color)
    draw.text(
        (92, 96),
        "AIGOV CORE · SMOLAGENTS TRUSTED EXECUTION",
        fill=ACCENT,
        font=load_font(22),
    )
    draw.text((92, 176), html.unescape(title), fill=TEXT, font=load_font(43))
    draw.text((92, 232), html.unescape(subtitle), fill=MUTED, font=load_font(23))

    y = 304
    body_font = load_font(25)
    for line in lines:
        for wrapped in wrap(str(line), width=72) or [""]:
            draw.text((100, y), html.unescape(wrapped), fill=TEXT, font=body_font)
            y += 42
    draw.text(
        (92, 625),
        "Recorded Core-backed run · deterministic model stub · synthetic callback",
        fill=MUTED,
        font=load_font(17),
    )
    return image


def render(trace_path: Path, output_path: Path) -> None:
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    if trace.get("schema_version") != "aigov.smolagents.demo.v1":
        raise SystemExit("Unsupported trace schema; expected aigov.smolagents.demo.v1.")
    steps = trace.get("steps")
    expected = set(LABELS)
    if (
        not isinstance(steps, list)
        or {row.get("name") for row in steps if isinstance(row, dict)} != expected
    ):
        raise SystemExit(
            "Trace does not contain the five expected recorded demo steps."
        )
    checks = trace.get("verification")
    if (
        not isinstance(checks, list)
        or not checks
        or not all(item.get("ok") is True for item in checks)
    ):
        raise SystemExit("Trace verification is absent or contains a failed check.")

    frames = [
        render_frame(
            "Governance before execution",
            "A reproducible, Core-backed smolagents run",
            [
                "A tool request passes through registered wrappers.",
                "Core authorizes; a separate executor performs the side effect.",
                "The trace below comes from the actual integration run.",
            ],
            ACCENT,
        )
    ]
    for row in steps:
        label = LABELS[row["name"]]
        decision = row.get("decision", "—")
        executed = bool(row.get("executed"))
        lines = [
            f"Recorded decision: {decision}",
            f"Side effect executed: {str(executed).lower()}",
        ]
        if "receipt_recorded" in row:
            lines.append(
                f"Execution receipt recorded: {str(bool(row['receipt_recorded'])).lower()}"
            )
        color = (
            GREEN if executed else (GOLD if row["name"] == "write_proposal" else RED)
        )
        frames.append(
            render_frame(label, "Observed result from the run trace", lines, color)
        )

    frames.append(
        render_frame(
            "Evidence verification passed",
            "Core chain and offline authorization checks",
            [
                f"{item.get('name', 'check')}: PASS — {item.get('detail', '')}"
                for item in checks
            ],
            GREEN,
        )
    )
    frames.append(
        render_frame(
            "Read the trust boundary",
            "What this demonstration does and does not establish",
            list(trace.get("trust_assumptions", []))[:5]
            + [
                "A passing integrity check does not establish legal compliance or real-world effect."
            ],
            GOLD,
        )
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    frames[0].save(
        output_path,
        format="GIF",
        save_all=True,
        append_images=frames[1:],
        duration=4000,
        loop=0,
        optimize=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "trace", type=Path, help="execution-trace.json from smolagents_live.py"
    )
    parser.add_argument("output", type=Path, help="destination .gif path")
    args = parser.parse_args()
    render(args.trace, args.output)
    print(f"Rendered 32-second demonstration GIF: {args.output}")


if __name__ == "__main__":
    main()
