"""config_audit.iam_policy — offline: lê arquivos locais, nenhum socket."""

import asyncio
import json
import socket
from pathlib import Path

import pytest

from thursec.core.context import RunContext
from thursec.core.finding import Severity
from thursec.core.i18n import get_lang, set_lang
from thursec.core.module import Intensity
from thursec.modules.config_audit.iam_policy import IamPolicy


@pytest.fixture(autouse=True)
def _en_sem_rede(monkeypatch):
    def _proibido(*a, **k):
        raise AssertionError("o módulo abriu um socket")

    monkeypatch.setattr(socket.socket, "connect", _proibido)
    previous = get_lang()
    set_lang("en")
    try:
        yield
    finally:
        set_lang(previous)


def _run(target, **options):
    return asyncio.run(IamPolicy().run(RunContext(target=str(target), options=options)))


def _policy(tmp_path: Path, statement, name="p.json", envelope=False) -> Path:
    doc = {"Version": "2012-10-17", "Statement": statement}
    if envelope:
        doc = {"PolicyVersion": {"Document": doc, "VersionId": "v1", "IsDefaultVersion": True}}
    f = tmp_path / name
    f.write_text(json.dumps(doc))
    return f


def test_e_passivo():
    assert IamPolicy.intensity is Intensity.PASSIVE


def test_admin_string(tmp_path):
    f = _policy(tmp_path, {"Effect": "Allow", "Action": "*", "Resource": "*"})
    (finding,) = _run(f)
    assert finding.severity is Severity.CRITICAL
    assert '"Action": "*"' in finding.evidence
    assert "ARN" in finding.recommendation


def test_admin_lista(tmp_path):
    f = _policy(tmp_path, [{"Effect": "Allow", "Action": ["s3:Get*", "*"], "Resource": ["*"]}])
    assert [x.severity for x in _run(f)] == [Severity.CRITICAL]


def test_action_curinga_com_resource_especifico_nao_acha(tmp_path):
    f = _policy(tmp_path, {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::example-bucket/*"})
    assert _run(f) == []


def test_curinga_parcial_nao_e_admin(tmp_path):
    f = _policy(tmp_path, {"Effect": "Allow", "Action": ["s3:Get*", "s3:List*"], "Resource": "*"})
    assert _run(f) == []


def test_notaction_high_qualquer_resource(tmp_path):
    f = _policy(
        tmp_path,
        {"Effect": "Allow", "NotAction": "iam:*", "Resource": "arn:aws:s3:::example-bucket"},
    )
    (finding,) = _run(f)
    assert finding.severity is Severity.HIGH
    assert "NotAction" in finding.title


@pytest.mark.parametrize("action", ["iam:*", ["ec2:Describe*", "IAM:*"], "*:*"])
def test_iam_curinga_high(tmp_path, action):
    f = _policy(tmp_path, {"Effect": "Allow", "Action": action, "Resource": "*"})
    (finding,) = _run(f)
    assert finding.severity is Severity.HIGH


def test_deny_nao_acha(tmp_path):
    f = _policy(tmp_path, {"Effect": "Deny", "Action": "*", "Resource": "*"})
    assert _run(f) == []


def test_envelope_get_policy_version(tmp_path):
    f = _policy(tmp_path, {"Effect": "Allow", "Action": "*", "Resource": "*"}, envelope=True)
    assert [x.severity for x in _run(f)] == [Severity.CRITICAL]


def test_envelope_com_documento_url_encoded(tmp_path):
    from urllib.parse import quote

    doc = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    f = tmp_path / "e.json"
    f.write_text(json.dumps({"PolicyVersion": {"Document": quote(doc)}}))
    assert [x.severity for x in _run(f)] == [Severity.CRITICAL]


def test_json_invalido_vira_info(tmp_path):
    f = tmp_path / "x.json"
    f.write_text("{nao e json")
    (finding,) = _run(f)
    assert finding.severity is Severity.INFO
    assert "ignored" in finding.title


def test_sem_statement_vira_info(tmp_path):
    f = tmp_path / "x.json"
    f.write_text('{"name": "pacote"}')
    (finding,) = _run(f)
    assert finding.severity is Severity.INFO


def test_diretorio_acha_recursivo_e_ignora_nao_politicas_em_silencio(tmp_path):
    sub = tmp_path / "iam"
    sub.mkdir()
    _policy(sub, {"Effect": "Allow", "Action": "*", "Resource": "*"})
    (tmp_path / "package.json").write_text('{"name": "x"}')
    (tmp_path / "quebrado.json").write_text("{")
    (tmp_path / "notas.txt").write_text("*")
    assert [x.severity for x in _run(tmp_path)] == [Severity.CRITICAL]


def test_diretorio_sem_politica(tmp_path):
    (tmp_path / "README.md").write_text("nada")
    assert _run(tmp_path) == []


@pytest.mark.parametrize("target", ["example.com", ".", "/nao/existe/mesmo", ""])
def test_alvo_que_nao_e_arquivo_fica_quieto(target, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert _run(target) == []


def test_diretorio_respeita_exclude(tmp_path):
    fx = tmp_path / "tests" / "fx"
    fx.mkdir(parents=True)
    _policy(fx, {"Effect": "Allow", "Action": "*", "Resource": "*"})
    assert _run(tmp_path, exclude="tests/*") == []
    assert len(_run(tmp_path)) == 1
