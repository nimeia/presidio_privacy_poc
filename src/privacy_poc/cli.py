from __future__ import annotations

import argparse
import time
from collections import Counter
from pathlib import Path

from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

from .engine import build_analyzer


DEFAULT_SAMPLE = """
用户信息：
- 手机号：+86 13800138000
- 邮箱：alice@example.com
- 身份证：11010519491231002X
- 银行卡：4111 1111 1111 1111

JWT:
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c

连接串：
jdbc:postgresql://db_user:db_pass@127.0.0.1:5432/appdb?sslmode=disable
mongodb://user:pass@localhost:27017/admin
spring.datasource.password=SuperSecretPassw0rd
"""


def _load_text(args: argparse.Namespace) -> str:
    if args.text:
        return args.text
    if args.file:
        return Path(args.file).read_text(encoding="utf-8", errors="replace")
    return DEFAULT_SAMPLE


def main() -> None:
    parser = argparse.ArgumentParser(description="Presidio privacy POC (detect + anonymize)")
    parser.add_argument("--file", help="Input text file to scan", default=None)
    parser.add_argument("--text", help="Scan the given text directly", default=None)
    parser.add_argument("--no-anonymize", action="store_true", help="Only detect; do not output anonymized text")
    args = parser.parse_args()

    text = _load_text(args)

    analyzer = build_analyzer()
    anonymizer = AnonymizerEngine()

    entities = [
        "PHONE_NUMBER",
        "EMAIL_ADDRESS",
        "CREDIT_CARD",
        "CN_ID_CARD",
        "JWT",
        "CONNECTION_STRING",
    ]

    t0 = time.perf_counter()
    results = analyzer.analyze(text=text, language="en", entities=entities)
    t1 = time.perf_counter()

    # ---- Summary: categories & counts & elapsed time ----
    counter = Counter(r.entity_type for r in results)
    total = sum(counter.values())

    print("=== Summary ===")
    print(f"Total findings: {total}")
    for k in sorted(counter.keys()):
        print(f"- {k}: {counter[k]}")
    print(f"Elapsed: {(t1 - t0) * 1000:.2f} ms")

    # ---- Detail ----
    print("\n=== Findings (detail) ===")
    for r in results:
        frag = text[r.start:r.end]
        print(f"{r.entity_type:18} [{r.start}:{r.end}] score={r.score:.2f} -> {frag}")

    if args.no_anonymize:
        return

    operators = {
        "PHONE_NUMBER": OperatorConfig("replace", {"new_value": "<PHONE>"}),
        "EMAIL_ADDRESS": OperatorConfig("replace", {"new_value": "<EMAIL>"}),
        "CREDIT_CARD": OperatorConfig("replace", {"new_value": "<CARD>"}),
        "CN_ID_CARD": OperatorConfig("replace", {"new_value": "<CN_ID_CARD>"}),
        "JWT": OperatorConfig("replace", {"new_value": "<JWT>"}),
        "CONNECTION_STRING": OperatorConfig("replace", {"new_value": "<CONNECTION_STRING>"}),
    }

    anonymized = anonymizer.anonymize(text=text, analyzer_results=results, operators=operators)

    print("\n=== Anonymized ===")
    print(anonymized.text)


if __name__ == "__main__":
    main()
