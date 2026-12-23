"""IPsec configs. The files in ipsec_configs say on each line what should be found there."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
import re
import time

import pytest

from pqaudit.filescan import scan_path
from pqaudit.iacfix import manual_steps
from pqaudit.ipsec import is_ipsec, read_connections, read_proposal
from pqaudit.remediate import detect_config_type
from pqaudit.risk import build_remediation_plan

FOLDER = Path(__file__).parent / "ipsec_configs"


@pytest.mark.parametrize("path", sorted(FOLDER.glob("*.conf")), ids=lambda p: p.stem)
def test_every_line_of_a_labelled_config(path, tmp_path):
    text = path.read_text(encoding="utf-8")
    expected: dict[int, set[str]] = {}
    priorities: dict[tuple[int, str], str] = {}
    for number, line in enumerate(text.splitlines(), 1):
        label = re.search(r"#\s*expect:(.*)", line)
        for word in label[1].split() if label else ():
            primitive, _, priority = word.partition(":")
            expected.setdefault(number, set()).add(primitive)
            if priority:
                priorities[number, primitive] = priority
    copy = tmp_path / "vpn.conf"
    copy.write_text(re.sub(r"#\s*expect:.*", "", text), encoding="utf-8")
    items = scan_path(copy)
    found: dict[int, set[str]] = defaultdict(set)
    for item in items:
        found[int(item.location.rpartition(":")[2])].add(item.primitive)
    assert dict(found) == expected

    plan = {}
    for entry in build_remediation_plan(items):
        plan[int(entry.item.location.rpartition(":")[2]), entry.item.primitive] = entry.priority.value[:2]
    assert {key: plan[key] for key in priorities} == priorities


def test_a_secret_is_never_shown():
    text = 'connections {\n a {\n  proposals = default\n }\n}\nsecrets {\n ike { secret = "hunter2-modp1024" }\n}\n'
    items = [i for c in read_connections(text) for i in c.settings.values()]
    assert items and not any("hunter2" in i.value for i in items)


def test_other_files_are_not_ipsec():
    assert is_ipsec("connections { max 5; }\nserver { listen 80; }\n") is None
    assert is_ipsec("conn = db.connect()\nleft=1\n") is None
    assert is_ipsec("[connections]\nproposals=1\n") is None


def test_the_fix_is_a_step_for_both_ends():
    text = "connections {\n a {\n  remote_addrs = x\n  proposals = aes256-sha256-x25519\n }\n}\n"
    assert detect_config_type("vpn.conf", text) is None  # no patch for one end alone
    step = manual_steps("vpn.conf", text, "vpn.conf")[0]
    assert step.location == "vpn.conf:4" and step.snippet.endswith(
        "-x25519-ke1_mlkem768, aes256-sha256-x25519"
    )
    assert "Both ends" in step.why_manual
    hybrid = text.replace("x25519\n", "x25519-ke1_mlkem768\n")
    assert manual_steps("vpn.conf", hybrid, "vpn.conf") == []
    old = "conn a\n\tleft=1\n\tright=2\n\tkeyexchange=ikev1\n"
    assert "move to IKEv2 first" in manual_steps("ipsec.conf", old, "ipsec.conf")[0].why_manual


@pytest.mark.parametrize(
    "name", ["aes256gmac", "sha256", "prfsha1", "aesxcbc", "camelliaxcbc", "noesn", "", "ke1_", "x" * 5000]
)
def test_names_that_say_nothing_about_quantum_attacks(name):
    proposal = read_proposal(name)
    assert not proposal.groups and not proposal.macs and proposal.mlkem is None


MANY = "".join(f"conn c{i}\n\talso=big\n\tauto=add\n" for i in range(4_000))
SWAN = "connections {\nproposals = x\n"


@pytest.mark.parametrize(
    "text",
    [
        "connections {\nproposals = " + "aes-" * 60_000,
        "connections {\nproposals = a\n" + "a : b {\n" * 30_000,
        "connections {\nproposals = a\n" + "a {" * 60_000 + "}" * 60_000,
        "connections {\nproposals = a\n}" + "a\n\n" * 60_000,
        "connections {\n" + "".join(f"a{i} : a{i + 1} {{ proposals = x }}\n" for i in range(8_000)) + "}",
        "conn a\n\tleft=1\n" + "".join(f"conn a{i}\n\talso=a{i + 1}\n\tauto=add\n" for i in range(8_000)),
        "conn a\n\tleft=1\n\tike=" + "aes256," * 40_000,
        "conn a\n\tleft=1\n\talso=" + "a," * 100_000,
        # Many connections that take their settings from one big section.
        "conn big\n\talso=" + "b," * 50_000 + "\n" + MANY,
        "conn big\n" + "".join(f"\tk{i}=x\n" for i in range(4_000)) + MANY,
        "conn big\n\tike=" + "aes256," * 14_000 + "\n" + MANY,
        "conn big\n\tauthby=" + "rsasig," * 14_000 + "\n" + MANY,
        SWAN + "z : " + "big," * 25_000 + " { }\n" + "a : z { }\n" * 4_000 + "}",
        "big {\n" + "".join(f"k{i} = x\n" for i in range(4_000)) + "}\n" + SWAN + "a : big { }\n" * 4_000 + "}",
        "big {\nchildren {\n" + "k { esp_proposals = aes256 }\n" * 3_000 + "}\n}\n" + SWAN + "a : big { }\n" * 4_000 + "}",
    ],
    ids=[
        "one-long-proposal",
        "open-sections",
        "deep-sections",
        "words",
        "inheritance",
        "also",
        "many-proposals",
        "also-itself",
        "shared-also",
        "shared-names",
        "shared-proposals",
        "shared-signatures",
        "shared-parents",
        "shared-settings",
        "shared-children",
    ],
)
def test_time_grows_with_the_file(text, tmp_path):
    (tmp_path / "vpn.conf").write_text(text)
    started = time.perf_counter()
    scan_path(tmp_path)
    assert time.perf_counter() - started < 4


def test_what_a_section_shares_is_still_read():
    """The limits are for crafted files. A few names, repeated or unknown, change nothing."""
    text = "conn base\n\tike=aes256-sha256-x25519\n\tauthby=rsasig\nconn a\n\talso=nope, base, base base\n\tauto=add\n"
    text += "conn b\n\talso=a\n\tauto=add\n"
    read = [(c.name, c.settings["ike"].value, len(c.auth)) for c in read_connections(text)]
    assert read == [("a", "aes256-sha256-x25519", 1), ("b", "aes256-sha256-x25519", 1)]
