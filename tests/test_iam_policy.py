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


# --- achados do Adversário (PR #60) ----------------------------------------
def test_fifo_nao_trava(tmp_path):
    import os

    fifo = tmp_path / "x.json"
    os.mkfifo(fifo)
    (finding,) = _run(fifo)  # explícito, não regular: INFO, sem abrir o arquivo
    assert finding.severity is Severity.INFO
    assert _run(tmp_path) == []


def test_symlink_para_dispositivo_nao_e_lido(tmp_path):
    (tmp_path / "x.json").symlink_to("/dev/zero")
    assert _run(tmp_path) == []


def test_aninhamento_profundo_nao_derruba_e_nao_perde_achados(tmp_path):
    _policy(tmp_path, {"Effect": "Allow", "Action": "*", "Resource": "*"}, name="a.json")
    (tmp_path / "b.json").write_text("[" * 100_000 + "]" * 100_000)
    assert [x.severity for x in _run(tmp_path)] == [Severity.CRITICAL]
    (finding,) = _run(tmp_path / "b.json")
    assert finding.severity is Severity.INFO


@pytest.mark.parametrize("enc", ["utf-8-sig", "utf-16"])
def test_bom_utf8_e_utf16_sao_lidos(tmp_path, enc):
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    f = tmp_path / "ps.json"
    f.write_bytes(json.dumps(doc).encode(enc))
    assert [x.severity for x in _run(f)] == [Severity.CRITICAL]


def test_action_curinga_com_notresource_e_critical(tmp_path):
    f = _policy(
        tmp_path,
        {"Effect": "Allow", "Action": "*", "NotResource": "arn:aws:s3:::example-bucket/*"},
    )
    assert [x.severity for x in _run(f)] == [Severity.CRITICAL]


@pytest.mark.parametrize("key", ["PolicyDocument", "AssumeRolePolicyDocument"])
def test_envelope_get_role_policy(tmp_path, key):
    doc = {"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}
    f = tmp_path / "r.json"
    f.write_text(json.dumps({"RoleName": "example", "PolicyName": "p", key: doc}))
    found = [x.severity for x in _run(f) if x.severity > Severity.INFO]
    assert found == ([Severity.CRITICAL] if key == "PolicyDocument" else [])


def test_resource_arn_curinga_total_conta_como_admin(tmp_path):
    f = _policy(tmp_path, {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:*"})
    assert [x.severity for x in _run(f)] == [Severity.CRITICAL]


def test_scp_nao_e_admin(tmp_path):
    inner = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    summary = {"Id": "p-FullAWSAccess", "Type": "SERVICE_CONTROL_POLICY"}
    f = tmp_path / "s.json"
    f.write_text(json.dumps({"Policy": {"PolicySummary": summary, "Content": inner}}))
    assert _run(f) == []


def test_arquivo_acima_do_limite_diz_o_motivo(tmp_path, monkeypatch):
    from thursec.modules.config_audit import iam_policy

    monkeypatch.setattr(iam_policy, "_MAX_BYTES", 10)
    f = _policy(tmp_path, {"Effect": "Allow", "Action": "*", "Resource": "*"})
    (finding,) = _run(f)
    assert finding.severity is Severity.INFO
    assert "limit" in finding.description.lower()


def test_limite_de_arquivos_avisa_que_a_varredura_ficou_incompleta(tmp_path, monkeypatch):
    from thursec.modules.config_audit import iam_policy

    monkeypatch.setattr(iam_policy, "_MAX_FILES", 3)
    for i in range(5):
        (tmp_path / f"a{i}.json").write_text('{"name": "x"}')
    _policy(tmp_path, {"Effect": "Allow", "Action": "*", "Resource": "*"}, name="z.json")
    findings = _run(tmp_path)
    assert any(x.severity is Severity.INFO and "incomplete" in x.title.lower() for x in findings)


def test_envelope_describe_policy_sem_tipo_scp_e_lido(tmp_path):
    inner = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    summary = {"Id": "p-exemplo", "Type": "TAG_POLICY"}  # não é teto de permissões
    f = tmp_path / "s.json"
    f.write_text(json.dumps({"Policy": {"PolicySummary": summary, "Content": inner}}))
    assert [x.severity for x in _run(f)] == [Severity.CRITICAL]


@pytest.mark.parametrize(
    "arn", ["arn:aws:*:*:*:*", "arn:*:*:*:*:*", "arn:aws-cn:*", "arn:aws:*:*:*:*:*"]
)
def test_arn_curinga_em_todos_os_segmentos_e_todos_os_recursos(tmp_path, arn):
    f = _policy(tmp_path, {"Effect": "Allow", "Action": "*", "Resource": arn})
    assert [x.severity for x in _run(f)] == [Severity.CRITICAL]


@pytest.mark.parametrize("arn", ["arn:aws:s3:::*", "arn:aws:*:*:123456789012:*", "arn:aws:iam::*:role/x"])
def test_arn_curinga_parcial_nao_e_todos_os_recursos(tmp_path, arn):
    f = _policy(tmp_path, {"Effect": "Allow", "Action": "*", "Resource": arn})
    assert _run(f) == []


def test_surrogate_solitario_nao_chega_ao_relatorio(tmp_path):
    f = tmp_path / "s.json"
    f.write_text('{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Sid":"\\ud800"}]}')
    (finding,) = _run(f)
    finding.evidence.encode("utf-8")  # não pode levantar UnicodeEncodeError


def test_diretorio_avisa_de_json_grande_demais_em_vez_de_calar(tmp_path, monkeypatch):
    from thursec.modules.config_audit import iam_policy

    monkeypatch.setattr(iam_policy, "_MAX_BYTES", 10)
    _policy(tmp_path, {"Effect": "Allow", "Action": "*", "Resource": "*"})
    findings = _run(tmp_path)
    assert [x.severity for x in findings] == [Severity.INFO]
    assert "incomplete" in findings[0].title.lower()
