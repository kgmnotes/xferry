"""Exercise the numeric wizard through its prompts, with no host installation."""

import argparse
from unittest.mock import Mock, call

import pytest

from xferry.management import application, configuration, instances, wizard
from xferry.management.deployment import OperationResult
from xferry.settings import SettingsError, load_settings_text


@pytest.fixture
def profile(tmp_path):
    path = tmp_path / "operator.ini"
    path.write_text("[server]\nconfig_version = 1\naccess = private\n")
    return path


def answers(monkeypatch, *values):
    monkeypatch.setattr("builtins.input", Mock(side_effect=values))


def setting_choice(name):
    rows = configuration.describe_settings("", all_settings=True)
    groups = list(dict.fromkeys(row["group"] for row in rows))
    group = next(row["group"] for row in rows if row["name"] == name)
    fields = [row["name"] for row in rows if row["group"] == group]
    return "7", str(groups.index(group) + 1), str(fields.index(name) + 1)


@pytest.mark.parametrize("apply", [False, True])
def test_editor_preserves_draft_across_back_and_invalid_choices(
    profile, monkeypatch, capsys, apply
):
    before = profile.read_bytes()
    hosts = setting_choice("allowed_hosts")
    back_from_group = ("7", "")
    back_from_field = ("7", hosts[1], "")
    invalid_field = ("7", hosts[1], "999")
    answers(
        monkeypatch,
        "2",
        "31",
        *back_from_group,
        *back_from_field,
        *invalid_field,
        *setting_choice("config_version"),
        *hosts,
        "localhost 127.0.0.1",
        "9",
        "yes" if apply else "no",
    )
    assert wizard.configure(profile, "portable", "en", plain=True) == 0
    output = capsys.readouterr().out
    assert "choose a listed setting number" in output
    assert "Managed automatically" in output
    assert "max_size_mb = 31" in output and "allowed_hosts = localhost 127.0.0.1" in output
    if apply:
        saved = load_settings_text(profile.read_text())
        assert saved.max_size_mb == 31
        assert set(saved.allowed_hosts) == {"localhost", "127.0.0.1"}
    else:
        assert profile.read_bytes() == before


def test_save_and_password_refuse_public_profile_then_allow_correction(
    profile, monkeypatch, capsys
):
    monkeypatch.chdir(profile.parent)
    answers(monkeypatch, "1", ".", "9", "8", "yes", "1", "-", "9", "yes")
    assert wizard.configure(profile, "portable", "en", plain=True) == 0
    output = capsys.readouterr().out
    assert "outside the public files folder" in output
    assert "must not contain authentication or TLS files" in output
    assert not (profile.parent / "xferry.auth").exists()
    assert load_settings_text(profile.read_text()).files_dir == str(
        configuration.default_files_dir()
    )


@pytest.mark.parametrize(("choice", "mode"), [("3", "off"), ("5", "self-signed")])
def test_return_to_private_access_clears_public_settings(profile, monkeypatch, choice, mode):
    answers(monkeypatch, "6", "2", "files.example.org", "6", choice, "9", "yes")
    assert wizard.configure(profile, "portable", "en", plain=True) == 0
    settings = load_settings_text(profile.read_text())
    assert (settings.access, settings.host, settings.port) == ("private", "127.0.0.1", 8080)
    assert settings.https_mode == mode
    assert not settings.domain and "files.example.org" not in settings.allowed_hosts


def test_tls_options_replace_values_only_after_valid_selection(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    draft = {"https_mode": "off"}
    for response in [("99",), ("2", ""), ("4",), ("5",)]:
        answers(monkeypatch, *response)
        with pytest.raises(SettingsError):
            wizard._tls_changes(draft, "en", "docker")
        assert draft == {"https_mode": "off"}
    answers(monkeypatch, "1", "8.8.8.8", "4", "cert.pem", "key.pem", "files.example.org")
    wizard._tls_changes(draft, "en")
    assert draft["public_ip"] == "8.8.8.8"
    wizard._tls_changes(draft, "en")
    assert draft["https_mode"] == "files" and not draft["public_ip"]
    assert draft["cert_file"] == str(tmp_path / "cert.pem")
    assert draft["key_file"] == str(tmp_path / "key.pem")
    assert draft["allowed_hosts"] == "files.example.org"


@pytest.mark.parametrize(("preview_code", "answer"), [(2, None), (0, "no"), (0, "yes")])
def test_installed_editor_applies_only_reviewed_changes(
    profile, monkeypatch, capsys, preview_code, answer
):
    before = profile.read_text()
    app = Mock()
    app.configure.side_effect = [
        OperationResult(preview_code, "review"),
        OperationResult(0, "done"),
    ]
    monkeypatch.setattr(application, "default_application", lambda: app)
    answers(
        monkeypatch,
        *setting_choice("state_dir"),
        "2",
        "33",
        "8",
        "9",
        *([answer] if answer else []),
    )
    assert wizard.configure(profile, "managed", "en", plain=True) == preview_code
    output = capsys.readouterr().out
    assert "Managed automatically" in output
    assert "Save or cancel pending settings" in output
    app.credentials.assert_not_called()
    assert app.configure.call_args_list == [
        call(None, {"max_size_mb": "33"}, apply=apply, expected_text=before)
        for apply in ([False, True] if answer == "yes" else [False])
    ]
    assert profile.read_text() == before


def test_missing_installed_profile_never_creates_a_portable_one(tmp_path):
    path = tmp_path / "missing.ini"
    with pytest.raises(SettingsError, match="setup first"):
        wizard.configure(path, "managed", "en", plain=True)
    assert not path.exists()


@pytest.mark.parametrize(
    ("choice", "command"),
    [("0", None), (EOFError, None), ("3", ["config"]), ("4", ["status"]), ("5", ["help"])],
)
def test_plain_menu_dispatches_only_selected_actions(monkeypatch, choice, command):
    monkeypatch.setattr(instances, "discover_instances", lambda: [])
    answers(monkeypatch, choice)
    dispatch = Mock(return_value=7)
    assert wizard.menu("en", dispatch, plain=True) == (7 if command else 0)
    assert dispatch.call_args_list == ([call(command)] if command else [])


@pytest.mark.parametrize("replies", [("9",), ("1", "8")])
def test_invalid_menu_selection_cannot_launch_setup(monkeypatch, replies):
    monkeypatch.setattr(instances, "discover_instances", lambda: [])
    answers(monkeypatch, *replies)
    dispatch = Mock()
    with pytest.raises(SettingsError):
        wizard.menu("en", dispatch, plain=True)
    dispatch.assert_not_called()


def test_domain_setup_requires_an_explicit_name_before_review(tmp_path, monkeypatch):
    args = argparse.Namespace(backend="native", files_dir=str(tmp_path / "share"))
    for response in [("8",), ("2", "")]:
        answers(monkeypatch, *response)
        with pytest.raises(SettingsError):
            wizard.prepare_setup(args, "en", plain=True)
    answers(monkeypatch, "2", "files.example.org")
    assert wizard.prepare_setup(args, "en", plain=True)
    assert (args.access, args.domain) == ("public", "files.example.org")
    answers(monkeypatch, "", "0", "3", "1")
    assert wizard.review_setup(args, OperationResult(2, "invalid"), "en", plain=True) == "edit"
    preview = OperationResult(0, "ready")
    for action in ("edit", "cancel", "apply"):
        assert wizard.review_setup(args, preview, "en", plain=True) == action
    assert not (tmp_path / "share").exists()
