"""The /compliance-review skill's regulatory packs: well-formed, cited, consistent with the skill."""

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / ".claude" / "skills" / "compliance-review"
PACKS = SKILL / "references" / "packs"
SETS = ROOT / "src" / "appsec_gate" / "sets"

EXPECTED = {
    "eu": {"ai_act", "gdpr", "dora"},
    "uk": {"uk_gdpr", "ai_cyber_code", "fca_ps21_3"},
    "us": {"nist_ai_rmf", "nist_ssdf", "sr_26_02"},
}
BINDINGS = {"statute", "guidance", "supervisory"}
EVIDENCE = {"code", "run", "document"}
FLAGS = {
    "high_risk", "gpai_systemic", "eu_financial_entity", "uk_fca_firm", "us_banking_org",
    "ai_system", "generative_ai", "interacts_with_people", "generates_content",
    "automated_decisions",
}


def _packs():
    return {p.stem: yaml.safe_load(p.read_text(encoding="utf-8")) for p in PACKS.glob("*.yaml")}


def _gate_ids():
    ids = set()
    for name in ("owasp_top10_2025", "owasp_llm_2025"):
        ids |= {c["id"] for c in yaml.safe_load((SETS / f"{name}.yaml").read_text())["controls"]}
    return ids


def test_every_configured_pack_exists_under_its_regime():
    packs = _packs()
    assert set(packs) == set().union(*EXPECTED.values())
    for regime, names in EXPECTED.items():
        for n in names:
            assert packs[n]["pack"] == n
            assert packs[n]["regime"] == regime


@pytest.mark.parametrize("name", sorted(set().union(*EXPECTED.values())))
def test_pack_is_cited_dated_and_well_formed(name):
    path = PACKS / f"{name}.yaml"
    text = path.read_text(encoding="utf-8")
    pack = yaml.safe_load(text)
    assert text.startswith("#"), "header comment naming the primary source"
    assert str(pack["retrieved"]).startswith("2026-"), "retrieval date"
    assert pack["source"].startswith("https://")
    assert pack["binding"] in BINDINGS
    assert pack.get("requires", "high_risk") in FLAGS
    ids = [c["id"] for c in pack["controls"]]
    assert len(ids) == len(set(ids))
    gate_ids = _gate_ids()
    for c in pack["controls"]:
        assert {"id", "ref", "title", "label", "evidence", "checklist"} <= set(c), c["id"]
        assert c["evidence"] in EVIDENCE, c["id"]
        assert c.get("binding", pack["binding"]) in BINDINGS
        assert c.get("requires", "high_risk") in FLAGS, c["id"]
        assert set(c.get("gate", [])) <= gate_ids, c["id"]
        if "st" in c:
            assert set(c["st"]) == {"regulation", "ref"}


def test_all_control_ids_are_unique_across_packs():
    ids = [c["id"] for p in _packs().values() for c in p["controls"]]
    assert len(ids) == len(set(ids))


def test_skill_names_every_flag_and_says_not_legal_advice():
    body = (SKILL / "SKILL.md").read_text(encoding="utf-8")
    assert "not legal advice" in body.lower()
    for flag in FLAGS:
        assert f"`{flag}`" in body, flag
    for names in EXPECTED.values():
        for n in names:
            assert n in body, n


def test_repo_config_selects_known_packs_and_flags():
    cfg = yaml.safe_load((ROOT / "security-compliance.yaml").read_text(encoding="utf-8"))["compliance"]
    assert {r: set(p) for r, p in cfg["packs"].items()} == EXPECTED
    assert set(cfg["profile"]) <= FLAGS
