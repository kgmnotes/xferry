"""Small terminal journeys built on the same configuration and deployment APIs."""

from __future__ import annotations

import argparse
import os
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING

from xferry.settings import SettingsError

if TYPE_CHECKING:
    from .deployment import StateName
    from .instances import Instance

from .channels import normalize_channel
from .configuration import (
    change_configuration,
    default_files_dir,
    describe_settings,
    edit_ini,
    reset_portable_password,
    resolve_with_origins,
    state_for_config,
)

_PRIMARY_ACTIONS: dict[StateName, tuple[str, str, str]] = {
    "absent": ("setup", "Set up a server", "Установить сервер"),
    "running": ("config", "Manage running server", "Настроить работающий сервер"),
    "stopped": ("start", "Start installed server", "Запустить установленный сервер"),
    "incomplete": ("setup", "Recover incomplete setup", "Восстановить незавершённую установку"),
    "retained": ("setup", "Reinstall using retained data", "Переустановить с сохранёнными данными"),
    "broken": ("doctor", "Diagnose installation", "Диагностика установки"),
}


def primary_label(state: StateName, language: str) -> str:
    _, english, russian = _PRIMARY_ACTIONS[state]
    return _text(language, english, russian)


def primary_command(state: StateName, selected: Instance | None) -> list[str]:
    """Keep recovery on the selected backend and release channel in both menus."""
    action = _PRIMARY_ACTIONS[state][0]
    if selected is None:
        if state != "absent":
            raise ValueError("choose an installation first")
        return [action]
    command = [action]
    if state in {"incomplete", "retained"}:
        command.extend(("--backend", selected.backend))
        channel = normalize_channel(selected.spec.artifact.get("channel", "stable"))
        if channel == "testing":
            command.extend(("--channel", channel))
    return [*command, "--instance", selected.id]


def _text(language: str, english: str, russian: str) -> str:
    return russian if language == "ru" else english


def prompt(label: str, default: str = "") -> str:
    value = input(f"{label}{f' [{default}]' if default else ''}: ").strip()
    return value or default


def confirm(language: str, description: str = "", *, plain: bool = False) -> bool:
    from .terminal import Back, get_ui

    ui = get_ui(language, plain=plain)
    if ui.enhanced:
        try:
            return ui.confirm(
                description or _text(language, "Apply these changes?", "Применить изменения?")
            )
        except Back:
            return False
    if description:
        print(description)
    answer = input(_text(language, "Apply these changes? [y/N] ", "Применить изменения? [y/N] "))
    return answer.strip().casefold() in {"y", "yes", "д", "да"}


def prepare_setup(
    args: argparse.Namespace, language: str, *, plain: bool = False, edit: bool = False
) -> bool:
    """Ask only essential inputs; validation still belongs to setup planning."""
    from .terminal import get_ui

    ui = get_ui(language, plain=plain)
    if ui.enhanced:
        from .interactive import prepare_setup as enhanced_setup

        return enhanced_setup(args, language, ui=ui, edit=edit)
    print(_text(language, "Set up the server on this host.", "Настройка сервера на этой машине."))
    if not args.files_dir:
        args.files_dir = str(
            Path(
                prompt(
                    _text(language, "Files folder on this host", "Папка файлов на этой машине"),
                    str(default_files_dir(managed=args.backend != "docker")),
                )
            )
            .expanduser()
            .resolve()
        )
    print(
        _text(
            language,
            "Existing files will be available for downloading; uploads are saved in this folder.",
            "Существующие файлы доступны для скачивания; новые загрузки сохранятся в этой папке.",
        )
    )
    print(
        _text(
            language,
            "1. Public HTTPS, automatic address\n2. Public HTTPS, own domain\n3. Private access",
            "1. Публичный HTTPS, автоматический адрес\n"
            "2. Публичный HTTPS, свой домен\n3. Приватный доступ",
        )
    )
    choice = prompt(_text(language, "Access", "Доступ"), "1")
    if choice == "2":
        args.domain = prompt(_text(language, "Domain", "Домен"))
        if not args.domain:
            raise SettingsError("a domain is required")
    elif choice == "3":
        args.access = "private"
    elif choice != "1":
        raise SettingsError("choose 1, 2 or 3")
    if choice != "3":
        args.access = "public"
    return True


def menu(language: str, dispatch: Callable[[list[str]], int], *, plain: bool = False) -> int:
    """Offer actions from observed deployment state, never registry presence alone."""
    from .terminal import get_ui

    ui = get_ui(language, plain=plain)
    if ui.enhanced:
        from .interactive import menu as enhanced_menu

        return enhanced_menu(language, dispatch, ui=ui)
    from .application import default_application
    from .instances import discover_instances, foreground_config, select_instance

    found = discover_instances()
    selected = found[0] if len(found) == 1 else None
    state: StateName = default_application().observe(selected).state if selected else "absent"
    first = primary_label(state, language)
    if len(found) > 1:
        first = _text(language, "Manage installed server", "Управлять установленным сервером")
    print(_text(language, "XFerry: server on this host", "XFerry: сервер на этой машине"))
    print(f"1. {first}")
    print(
        _text(
            language,
            "2. Run once\n3. Settings\n4. Status\n5. Help\n0. Exit",
            "2. Запустить разово\n3. Настройки\n4. Состояние\n5. Справка\n0. Выход",
        )
    )
    selection = ["--instance", selected.id] if selected else []
    try:
        choice = prompt(_text(language, "Action", "Действие"), "1" if found else "2")
        if choice == "0":
            return 0
        if choice == "1":
            if len(found) > 1:
                selected = select_instance(interactive=True, language=language)
                state = default_application().observe(selected).state
            command = primary_command(state, selected)
            if selected is not None:
                return dispatch(command)
            print(_text(language, "1. Linux service\n2. Docker", "1. Служба Linux\n2. Docker"))
            mode = prompt(_text(language, "Run as", "Способ запуска"), "1")
            if mode not in {"1", "2"}:
                raise SettingsError("choose 1 or 2")
            return dispatch([*command, "--backend", "docker" if mode == "2" else "native"])
        if choice == "2":
            saved = foreground_config()
            return dispatch(["run", *(["--config", str(saved)] if saved.is_file() else [])])
        if choice == "3":
            return dispatch(["config", *selection])
        if choice == "4":
            return dispatch(["status", *selection])
        if choice == "5":
            return dispatch(["help"])
        raise SettingsError("unknown menu action")
    except (EOFError, KeyboardInterrupt):
        print(_text(language, "Cancelled.", "Отменено."))
        return 0


def _edit_setting(
    changes: dict[str, str], rows: list[dict[str, object]], name: str, language: str
) -> None:
    row = next(row for row in rows if row["name"] == name)
    print(row["description"])
    print(_text(language, "Example", "Пример") + f": {row['example']}")
    print(_text(language, "Allowed values", "Допустимые значения") + f": {row['constraints']}")
    raw = row["value"]
    if isinstance(raw, list):
        current = (", " if name == "plugin_allowlist" else " ").join(str(item) for item in raw)
    else:
        current = str(raw) if raw is not None else ""
    current = changes.get(name, current)
    value = prompt(_text(language, "New value (- clears)", "Новое значение (- очистить)"), current)
    if value == "-":
        value = ""
    if name == "files_dir" and value:
        value = str(Path(value).expanduser().resolve())
    changes[name] = value


def _tls_changes(changes: dict[str, str], language: str, target: str = "portable") -> None:
    print(
        _text(
            language,
            "1. Public HTTPS, automatic address\n2. Public HTTPS, own domain\n3. Private HTTP",
            "1. Публичный HTTPS, автоматический адрес\n"
            "2. Публичный HTTPS, свой домен\n3. Приватный HTTP",
        )
    )
    if target != "docker":
        print(
            _text(
                language,
                "4. HTTPS with certificate files\n5. Private self-signed HTTPS",
                "4. HTTPS с готовыми сертификатами\n"
                "5. Приватный HTTPS с самоподписанным сертификатом",
            )
        )
    choice = prompt(_text(language, "Access", "Доступ"), "1")
    selected = {
        "cert_file": "",
        "key_file": "",
        "domain": "",
        "public_ip": "",
        "allowed_hosts": "",
        "email": "",
        "acme_server": "",
        "acme_http_address": "",
    }
    if choice in {"1", "2", "4"}:
        selected.update(
            access="public",
            # explicit public access selection.
            host="0.0.0.0",  # nosec B104
            port="443",
        )
    elif choice in {"3", "5"}:
        selected.update(
            access="private",
            host="127.0.0.1",
            port="8080",
        )
    else:
        raise SettingsError("choose one of the listed access modes")
    if choice == "1":
        selected["https_mode"] = "auto"
        selected["acme_http_port"] = "80"
        address = prompt(
            _text(
                language, "Public IPv4 (Enter: automatic)", "Публичный IPv4 (Enter: автоматически)"
            )
        )
        if address:
            selected["public_ip"] = address
        elif target in {"managed", "docker"}:
            from xferry.security.tls import resolve_public_ipv4

            selected["public_ip"] = resolve_public_ipv4()
    elif choice == "2":
        domain = prompt(_text(language, "Domain", "Домен"))
        if not domain:
            raise SettingsError("a domain is required")
        selected.update(
            https_mode="domain",
            domain=domain,
            allowed_hosts=domain,
            acme_http_port="80",
        )
    elif choice == "3":
        selected.update(https_mode="off", acme_http_port="80", allowed_hosts="127.0.0.1 localhost")
    elif choice == "4" and target != "docker":
        selected.update(https_mode="files", acme_http_port="80")
        selected["cert_file"] = str(Path(prompt("Certificate file")).expanduser().resolve())
        selected["key_file"] = str(Path(prompt("Private key file")).expanduser().resolve())
        selected["allowed_hosts"] = prompt(
            _text(language, "Certificate hostnames", "Имена хостов сертификата")
        )
    elif choice == "5" and target != "docker":
        selected.update(https_mode="self-signed", acme_http_port="80")
    else:
        raise SettingsError("choose one of the listed access modes")
    changes.update(selected)


def _advanced(
    changes: dict[str, str], rows: list[dict[str, object]], language: str, target: str = "portable"
) -> None:
    groups = list(dict.fromkeys(str(row["group"]) for row in rows))
    print(_text(language, "Choose a settings group:", "Выберите группу настроек:"))
    for index, group in enumerate(groups, 1):
        print(f"{index}. {group}")
    answer = prompt(_text(language, "Group number (Enter: back)", "Номер группы (Enter: назад)"))
    if not answer:
        return
    if not answer.isdigit() or not 1 <= int(answer) <= len(groups):
        raise SettingsError("choose a listed group number")
    matching = [row for row in rows if row["group"] == groups[int(answer) - 1]]
    for index, row in enumerate(matching, 1):
        print(f"{index}. {row['name']} = {row['value']}\n   {row['description']}")
    answer = prompt(
        _text(language, "Setting number (Enter: back)", "Номер параметра (Enter: назад)")
    )
    if not answer:
        return
    if not answer.isdigit() or not 1 <= int(answer) <= len(matching):
        raise SettingsError("choose a listed setting number")
    name = str(matching[int(answer) - 1]["name"])
    if name == "config_version" or (name == "state_dir" and target != "portable"):
        print(
            _text(
                language,
                "Managed automatically by this deployment.",
                "Управляется установкой автоматически.",
            )
        )
        return
    if name == "auth_file":
        print(
            _text(
                language,
                "Use Password to generate credentials.",
                "Используйте пункт «Пароль» для генерации учётных данных.",
            )
        )
        return
    _edit_setting(changes, rows, name, language)


def configure(
    path: Path,
    target: str,
    language: str,
    *,
    dispatch: Callable[[list[str]], int] | None = None,
    instance: Instance | None = None,
    plain: bool = False,
) -> int:
    from .terminal import get_ui

    ui = get_ui(language, plain=plain)
    if ui.enhanced:
        from .interactive import configure as enhanced_configure

        return enhanced_configure(path, target, language, instance=instance, ui=ui)
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    # New foreground profiles explicitly select stable files and private state.
    changes: dict[str, str] = {}
    if not text:
        if target == "managed":
            raise SettingsError("no managed configuration exists; run xferry setup first")
        changes = {
            "access": "private",
            "files_dir": str(default_files_dir()),
        }
    last_valid = edit_ini(text, changes)
    applying = False

    def confirm_portable(diff: str) -> bool:
        nonlocal applying
        applying = confirm(language, diff, plain=plain)
        return applying

    try:
        while True:
            environment = dict(os.environ) if target == "portable" else {}
            draft_error = None
            try:
                candidate = edit_ini(text, changes)
                rows = describe_settings(
                    candidate,
                    env=environment,
                    all_settings=True,
                    config_path=path,
                    state_dir=state_for_config(path, target),
                )
                settings, _origins = resolve_with_origins(
                    candidate,
                    env=environment,
                    config_path=path,
                    state_dir=state_for_config(path, target),
                )
                last_valid = candidate
            except ValueError as error:
                draft_error = str(error)
                print(
                    _text(language, "Draft needs correction: ", "Нужно исправить: ") + draft_error
                )
                rows = describe_settings(
                    last_valid,
                    env=environment,
                    all_settings=True,
                    config_path=path,
                    state_dir=state_for_config(path, target),
                )
                settings, _origins = resolve_with_origins(
                    last_valid,
                    env=environment,
                    config_path=path,
                    state_dir=state_for_config(path, target),
                )
                for row in rows:
                    name = str(row["name"])
                    if name in changes:
                        row["value"] = changes[name]
                        row["source"] = "draft"
            if instance is not None:
                from .cli import _annotate_deployment_rows

                _annotate_deployment_rows(rows, instance)
            posture = settings.runtime_posture()
            visible_folder = changes.get("files_dir", posture.uploads_path)
            preview_url = posture.effective_url
            print(f"\nURL: {preview_url}\nHTTPS: {posture.tls_mode}\nAuth: {posture.auth_mode}")
            print(_text(language, "Files folder", "Папка файлов") + f": {visible_folder}")
            print(
                _text(
                    language,
                    "1. Files folder\n2. HTTP request size limit\n3. Total storage limit\n"
                    "4. Free space reserve\n5. Encrypted uploads\n6. HTTPS\n"
                    "7. Advanced settings\n8. Password\n9. Save and apply\n0. Cancel",
                    "1. Папка файлов\n2. Максимальный размер HTTP-запроса\n3. Общая квота\n"
                    "4. Резерв места\n5. Зашифрованные передачи\n6. HTTPS\n"
                    "7. Все настройки\n8. Пароль\n9. Сохранить и применить\n0. Отмена",
                )
            )
            choice = prompt(_text(language, "Action", "Действие"), "9")
            basic = {
                "1": "files_dir",
                "2": "max_size_mb",
                "3": "upload_storage_limit_mb",
                "4": "upload_reserve_free_mb",
                "5": "encrypted_uploads",
            }
            if choice == "0":
                return 0
            if choice in basic:
                _edit_setting(changes, rows, basic[choice], language)
            elif choice in {"6", "7"}:
                try:
                    if choice == "6":
                        _tls_changes(changes, language, target)
                    else:
                        _advanced(changes, rows, language, target)
                except ValueError as error:
                    print(error)
            elif choice == "8":
                if changes and target != "portable":
                    print(
                        _text(
                            language,
                            "Save or cancel pending settings before resetting credentials.",
                            "Сначала сохраните или отмените изменения настроек.",
                        )
                    )
                    continue
                if not confirm(
                    language,
                    _text(
                        language,
                        "Generate a 12-character password and save pending settings? "
                        "A running installed server will restart.",
                        "Сгенерировать пароль из 12 символов и сохранить настройки? "
                        "Работающий установленный сервер перезапустится.",
                    ),
                    plain=plain,
                ):
                    continue
                if target != "portable":
                    from .application import default_application
                    from .cli import _application_call, _render_application_result

                    app = default_application()
                    applying = True
                    managed_result = _application_call(app, ui, partial(app.credentials, instance))
                    return _render_application_result(
                        managed_result,
                        json_output=False,
                        language=language,
                    )
                elif target == "portable":
                    try:
                        applying = True
                        portable_password_result = reset_portable_password(path, changes=changes)
                    except ValueError as error:
                        applying = False
                        print(error)
                        continue
                    print(portable_password_result.message)
                    if (
                        portable_password_result.exit_code == 0
                        and portable_password_result.password
                    ):
                        print(
                            f"Credentials: {portable_password_result.username}:"
                            f"{portable_password_result.password}"
                        )
                    return portable_password_result.exit_code
                else:
                    raise SettingsError("managed password changes require the management CLI")
            elif choice == "9":
                if draft_error:
                    print(
                        _text(
                            language,
                            "Correct the draft before saving.",
                            "Исправьте настройки перед сохранением.",
                        )
                    )
                    continue
                if target != "portable":
                    from .application import default_application
                    from .cli import _application_call, _render_application_result

                    app = default_application()
                    preview = app.configure(instance, changes, apply=False, expected_text=text)
                    _render_application_result(preview, json_output=False, language=language)
                    if preview.exit_code or not confirm(language, plain=plain):
                        return preview.exit_code
                    applying = True
                    managed_result = _application_call(
                        app,
                        ui,
                        partial(app.configure, instance, changes, apply=True, expected_text=text),
                    )
                    return _render_application_result(
                        managed_result,
                        json_output=False,
                        language=language,
                    )
                try:
                    result = change_configuration(
                        path,
                        changes,
                        target=target,
                        confirm=confirm_portable,
                    )
                except SettingsError as error:
                    applying = False
                    print(error)
                    continue
                print(result.message)
                return result.exit_code
    except (EOFError, KeyboardInterrupt):
        print(
            _text(
                language,
                "Operation interrupted. Check xferry status and xferry doctor before continuing.",
                "Операция прервана. Проверьте xferry status и xferry doctor перед продолжением.",
            )
            if applying
            else _text(language, "Cancelled; no changes made.", "Отменено; изменения не сохранены.")
        )
        return 130 if applying else 0


def review_setup(
    args: argparse.Namespace, preview: object, language: str, *, plain: bool = False
) -> str:
    """Review an enhanced setup plan without changing the installation."""
    from .interactive import review_setup as enhanced_review
    from .terminal import get_ui

    return enhanced_review(args, preview, language, ui=get_ui(language, plain=plain))
