"""One element owns the installed container policy (tuna-os/tromso#478).

Pure source inspection: stdlib only.
"""

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ELEMENTS = REPO / "elements"
POLICY = "containers/policy.json"


def test_exactly_one_element_writes_the_container_policy():
    writers = {
        element.relative_to(REPO).as_posix()
        for element in sorted(ELEMENTS.rglob("*.bst"))
        if f'install -Dm644 /dev/stdin "%{{install-root}}/etc/{POLICY}"' in element.read_text()
    }
    assert writers == {"elements/tromso/containers-config.bst"}, writers


def test_vendored_payloads_drop_the_duplicate_policy():
    for name in ("common.bst", "bluefin-common.bst"):
        text = (ELEMENTS / "tromso" / name).read_text()
        assert f'rm -f "%{{install-root}}%{{sysconfdir}}/{POLICY}"' in text, name
        for line in text.splitlines():
            assert f"/etc/{POLICY}" not in line, f"{name}: {line.strip()}"


def test_security_model_matches_the_policy():
    """The docs must describe the policy we ship, in either direction."""
    policy = (ELEMENTS / "tromso/containers-config.bst").read_text()
    enforced = any(rule in policy for rule in ("sigstoreSigned", "fulcio", "signedBy"))
    if not enforced:
        assert '"type": "insecureAcceptAnything"' in policy
    section = (REPO / "SECURITY.md").read_text().split("## Security Model", 1)[1]
    section = section.split("## Supply Chain Security", 1)[0]
    claims_unverified = "do not verify the cosign signature" in section
    claims_tls_only = "GHCR over TLS is the only authentication" in section
    assert enforced != claims_unverified
    assert enforced != claims_tls_only

def _heredocs(text):
    """Return the body of each <<'EOF' heredoc in a .bst, in order."""
    bodies = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        if "<<'EOF'" in lines[i]:
            body = []
            i += 1
            while i < len(lines) and lines[i].strip() != "EOF":
                body.append(lines[i].strip())
                i += 1
            bodies.append("\n".join(body))
        i += 1
    return bodies


def test_tromso_transport_requires_the_shipped_key_signature():
    """/etc/containers/policy.json enforces sigstoreSigned for
    ghcr.io/tuna-os/tromso only, with the key the image ships (#659)."""
    import json

    text = (ELEMENTS / "tromso/containers-config.bst").read_text()
    bodies = _heredocs(text)
    assert len(bodies) == 3, bodies
    policy = json.loads(bodies[0])
    assert policy["default"] == [{"type": "insecureAcceptAnything"}]
    docker = policy["transports"]["docker"]
    assert set(docker) == {"ghcr.io/tuna-os/tromso"}, docker
    (rule,) = docker["ghcr.io/tuna-os/tromso"]
    assert rule["type"] == "sigstoreSigned"
    assert rule["keyPath"] == "/usr/lib/pki/containers/tromso.pub"
    assert rule["signedIdentity"] == {"type": "matchRepository"}
    assert bodies[1].strip() == (REPO / "cosign.pub").read_text().strip()
    assert "use-sigstore-attachments: true" in bodies[2]
    assert "ghcr.io/tuna-os/tromso:" in bodies[2]
    for fragment in (
        'install -Dm644 /dev/stdin "%{install-root}%{indep-libdir}/pki/containers/tromso.pub"',
        'install -Dm644 /dev/stdin "%{install-root}%{sysconfdir}/containers/registries.d/tuna-os-tromso.yaml"',
        "'%{sysconfdir}/containers/registries.d/tuna-os-tromso.yaml'",
        "'%{indep-libdir}/pki/containers/tromso.pub'",
    ):
        assert fragment in text, fragment


def test_key_signature_is_made_only_from_the_release_environment():
    """The cosign private key may be read only by sign_final jobs that name
    the `release` environment (its branch rule keeps the key off branches)."""
    import re

    import yaml

    for path in sorted((REPO / ".github" / "workflows").glob("*.y*ml")):
        doc = yaml.safe_load(path.read_text())
        for name, job in (doc.get("jobs") or {}).items():
            if "COSIGN_PRIVATE_KEY" not in yaml.dump(job):
                continue
            assert name.startswith("sign_final"), f"{path.name}:{name}"
            assert job.get("environment") == "release", f"{path.name}:{name}"
            assert re.search(r"cosign sign --yes --key env://COSIGN_PRIVATE_KEY", yaml.dump(job))
