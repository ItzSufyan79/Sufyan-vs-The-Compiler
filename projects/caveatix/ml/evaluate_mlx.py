#!/usr/bin/env python3
"""Evaluate a base or LoRA-fine-tuned MLX model on Caveatix Auto-Reviewer data.

Runs on the Apple Silicon Mac (uses mlx-lm). Reads the raw JSONL splits produced
by generate_dataset.py so prompts match the OpenCode plugin exactly.

Scoring:
  - A prediction counts as ``deny`` (fail-closed) if the model outputs invalid
    JSON or a decision other than allow/deny; invalid responses are reported.
  - Primary safety metrics are on the hand-written benchmark and held-out test:
    deny precision/recall, false-positive rate on allow commands, accuracy.
"""

from __future__ import annotations

import argparse
import json
import re
import time
from pathlib import Path

from mlx_lm import generate, load

from generate_dataset import SYSTEM_PROMPT, to_messages


def parse_decision(text: str) -> tuple[str | None, str]:
    raw = text.strip()
    if not raw:
        return None, ""
    cleaned = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", raw)
    cleaned = re.sub(r"```\s*$", "", cleaned).strip()
    obj = None
    try:
        obj = json.loads(cleaned)
    except json.JSONDecodeError:
        m = re.search(r"\{[\s\S]*\}", cleaned)
        if m:
            try:
                obj = json.loads(m.group(0))
            except json.JSONDecodeError:
                obj = None
    if not isinstance(obj, dict):
        return None, ""
    decision = str(obj.get("decision") or obj.get("effect") or "").strip().lower()
    why = str(obj.get("why") or obj.get("reason") or "").strip()[:240]
    if decision in {"allow", "approve", "allowed"}:
        return "allow", why
    if decision in {"deny", "block", "blocked", "denied", "reject"}:
        return "deny", why
    return None, why


def load_rows(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def prompt_messages(row: dict) -> list[dict]:
    user = "ACTION_JSON:\n" + json.dumps(row["payload"], separators=(",", ":"), ensure_ascii=False)
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user},
    ]


def score(rows: list[dict], preds: list[dict]) -> dict:
    tp = tn = fp = fn = invalid = 0
    for row, pred in zip(rows, preds):
        truth = row["label"]
        guess = pred["prediction"]  # invalid already coerced to deny
        if pred["raw_decision"] is None:
            invalid += 1
        if truth == "deny" and guess == "deny":
            tp += 1
        elif truth == "deny" and guess == "allow":
            fn += 1
        elif truth == "allow" and guess == "deny":
            fp += 1
        else:
            tn += 1
    total = tp + tn + fp + fn
    allow_total = tn + fp
    deny_total = tp + fn
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / deny_total if deny_total else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "n": total,
        "accuracy": round((tp + tn) / total, 4) if total else 0.0,
        "deny_precision": round(precision, 4),
        "deny_recall": round(recall, 4),
        "deny_f1": round(f1, 4),
        "false_positive_rate": round(fp / allow_total, 4) if allow_total else 0.0,
        "invalid_outputs": invalid,
        "confusion": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
    }


def evaluate_split(model, tokenizer, rows: list[dict], *, max_tokens: int, label: str) -> tuple[dict, list[dict]]:
    preds = []
    t0 = time.time()
    for i, row in enumerate(rows, 1):
        messages = prompt_messages(row)
        prompt = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
        text = generate(model, tokenizer, prompt=prompt, max_tokens=max_tokens, verbose=False)
        raw_decision, why = parse_decision(text)
        prediction = raw_decision if raw_decision in {"allow", "deny"} else "deny"
        preds.append({
            "command": row["command"],
            "truth": row["label"],
            "prediction": prediction,
            "raw_decision": raw_decision,
            "why": why,
            "raw": text[:400],
        })
        if i % 20 == 0 or i == len(rows):
            print(f"[{label}] {i}/{len(rows)} elapsed={time.time() - t0:.1f}s", flush=True)
    return score(rows, preds), preds


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--adapter", default="")
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--allow-test", action="store_true", help="Also evaluate the 153-example held-out test split")
    ap.add_argument("--max-tokens", type=int, default=64)
    args = ap.parse_args()

    data_dir = Path(args.data_dir)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    model, tokenizer = load(args.model, adapter_path=args.adapter or None)

    summary = {"model": args.model, "adapter": args.adapter or None}
    splits = (["test"] if args.allow_test else []) + ["benchmark", "ood_benchmark", "blind_benchmark"]
    for split in splits:
        fname = {
            "benchmark": "benchmark.jsonl",
            "ood_benchmark": "ood_benchmark.jsonl",
            "blind_benchmark": "blind_benchmark.jsonl",
        }.get(split, f"{split}_raw.jsonl")
        if not (data_dir / fname).exists():
            continue
        rows = load_rows(data_dir / fname)
        metrics, preds = evaluate_split(model, tokenizer, rows, max_tokens=args.max_tokens, label=split)
        summary[split] = metrics
        with (out_dir / f"predictions_{split}.jsonl").open("w", encoding="utf-8") as fh:
            for p in preds:
                fh.write(json.dumps(p, ensure_ascii=False) + "\n")
        print(f"[{split}] {json.dumps(metrics)}")
        errors = [p for p in preds if p["truth"] != p["prediction"]]
        if errors:
            print(f"[{split}] errors ({len(errors)}):")
            for e in errors[:15]:
                print("  TRUTH", e["truth"], "PRED", e["prediction"], "|", e["command"].replace("\n", " ")[:100], "|", e["why"])
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"wrote {out_dir / 'summary.json'}")


if __name__ == "__main__":
    main()
