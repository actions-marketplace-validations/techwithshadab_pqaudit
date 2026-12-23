"""Ask pqaudit about every server of the published TLS scanner lab, and check its answers.

The lab (github.com/securagenai/pqc-tls-benchmark-dataset, arXiv 2612.05462) runs servers whose
key exchange is known, among them the ones that scanners get wrong: hybrid supported but not
preferred, a retry that ends in a classical group, and pure ML-KEM. CI starts the lab, then runs

    python scripts/tls_lab.py answers servers.txt answers.json
    make selfcheck TRUTH=v2 INPUT=answers.json OUT=report      # in the lab's folder
    python scripts/tls_lab.py check report/report.json

`servers.txt` is what `make lab-up` prints: a name, a host and an address on each line. Only what
a probe really shows is answered. A group that was not seen is "no" when the server turned down
all of them, and left out otherwise. This is a self-check and not a score of the lab.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys

from pqaudit import __version__
from pqaudit.tls import PQ_STATUS_NOT_FOUND, TLSProbeResult, probe_tls_endpoint


EXPECTED_RIGHT = 59

GROUP_QUESTIONS = {
    "X25519MLKEM768": "x25519mlkem768_supported",
    "SecP256r1MLKEM768": "secp256r1mlkem768_supported",
    "SecP384r1MLKEM1024": "secp384r1mlkem1024_supported",
    "MLKEM768": "mlkem768_supported",
    "MLKEM1024": "mlkem1024_supported",
}
_SERVER = re.compile(r"^(?P<id>[A-Za-z]{2,4}-[\w-]+)\s+(?P<host>[\w.-]+)\s+(?P<address>[\d.]+):(?P<port>\d+)")


def answers_for(probe: TLSProbeResult) -> dict[str, str]:
    """Turn one probe into answers to the lab's questions, leaving out what it does not show."""
    if probe.error:
        return {}
    answers: dict[str, str] = {}
    seen = {group for group in (probe.negotiated_group, probe.pq_group_supported) if group in GROUP_QUESTIONS}
    if probe.pq_status == PQ_STATUS_NOT_FOUND:
        answers = dict.fromkeys([*GROUP_QUESTIONS.values(), "any_hybrid_supported", "any_pq_pure_supported"], "no")
    for group in seen:
        answers[GROUP_QUESTIONS[group]] = "yes"
        answers["any_pq_pure_supported" if group.startswith("MLKEM") else "any_hybrid_supported"] = "yes"
    if probe.protocol:
        answers["tls13_handshake_succeeds"] = "yes" if probe.protocol == "TLSv1.3" else "no"
        if probe.protocol == "TLSv1.2":
            answers["tls12_handshake_succeeds"] = "yes"
    return answers


def write_answers(servers: Path, target: Path) -> int:
    rows: list[dict[str, str]] = []
    failed = 0
    for line in servers.read_text(encoding="utf-8").splitlines():
        server = _SERVER.match(line)
        if server is None or server["id"].startswith("DEMO"):
            continue
        probe = probe_tls_endpoint(server["host"], int(server["port"]), addresses=(server["address"],))
        print(f"{server['id']:14} {probe.error or f'{probe.protocol} {probe.pq_status}: {probe.negotiated_group}, also {probe.pq_group_supported}'}")
        failed += probe.error is not None
        if not server["id"].startswith("CAL"):
            rows += [{"endpoint": server["id"], "question": q, "answer": a} for q, a in answers_for(probe).items()]
    if not rows or failed:
        print(f"{failed} server(s) did not answer, {len(rows)} answers", file=sys.stderr)
        return 1
    tool = {"name": "pqaudit", "version": __version__, "invocation": "scripts/tls_lab.py"}
    target.write_text(json.dumps({"tool": tool, "answers": rows}, indent=2) + "\n", encoding="utf-8")
    return 0


def check_report(report: Path) -> int:
    """Fail on any wrong answer, and on fewer right ones than pqaudit gives today."""
    data = json.loads(report.read_text(encoding="utf-8"))
    counts = data["counts"]["strict"]
    for cell in data["cells"]:
        if cell.get("strict", {}).get("status") == "wrong":
            print(f"wrong: {cell}")
    print(f"{counts['correct']} right, {counts['wrong']} wrong, {counts['abstained']} not answered")
    if counts["wrong"] or counts["correct"] < EXPECTED_RIGHT:
        print(f"expected no wrong answer and at least {EXPECTED_RIGHT} right ones", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["answers"] and len(sys.argv) == 4:
        raise SystemExit(write_answers(Path(sys.argv[2]), Path(sys.argv[3])))
    if sys.argv[1:2] == ["check"] and len(sys.argv) == 3:
        raise SystemExit(check_report(Path(sys.argv[2])))
    raise SystemExit(__doc__)
