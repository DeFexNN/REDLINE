"""Small source transformations with explicit supported AST shapes and reviewable diffs."""

import ast
import difflib
import json
import re

from pydantic import BaseModel, Field

from .recipes import Flow, sdk_files

CATALOG = [
    {
        "id": "python-sqlite",
        "title": "Python SQLite: параметризувати запит",
        "description": "execute(f'… WHERE column = {value}') → placeholders і tuple параметрів. Лише значення у WHERE, без динамічних імен таблиць.",
        "article_id": "sqlmap",
    },
    {
        "id": "python-subprocess",
        "title": "Python subprocess: передати аргумент без shell",
        "description": "Фіксована команда та один змінний аргумент → список argv, shell=False. Поведінку перевірити записаними запитами.",
        "article_id": "defense",
    },
    {
        "id": "python-path",
        "title": "Python: обмежити шлях дозволеним каталогом",
        "description": "open(os.path.join(ROOT, name)) або open(ROOT / name): canonical path і перевірка належності root.",
        "article_id": "defense",
    },
    {
        "id": "python-flask-owner",
        "title": "Python Flask: перевірити власника запису",
        "description": "Після обраного присвоєння додає порівняння owner/actor та abort(403). Ви задаєте обидва поля з моделі вашого сервісу.",
        "article_id": "defense",
    },
]


class PatchRecipe(BaseModel):
    recipe_id: str
    path: str = Field(default="service.py", min_length=1, max_length=160)
    source: str = Field(min_length=1, max_length=64000)
    line: int = Field(default=0, ge=0)
    owner: str = Field(default='record["owner_id"]', max_length=200)
    actor: str = Field(default='session["user_id"]', max_length=200)


def splice(source, node, replacement):
    lines = source.encode().splitlines(keepends=True)
    first = sum(map(len, lines[: node.lineno - 1])) + node.col_offset
    last = sum(map(len, lines[: node.end_lineno - 1])) + node.end_col_offset
    return (source.encode()[:first] + replacement.encode() + source.encode()[last:]).decode()


def simple_expression(node):
    return all(
        isinstance(n, (ast.Name, ast.Attribute, ast.Subscript, ast.Constant, ast.Load))
        for n in ast.walk(node)
    )


def prepare_patch(body):
    if not body.path.endswith(".py"):
        raise ValueError("Ці рецепти підтримують Python .py; інші мови мають статичні інструкції")
    tree = ast.parse(body.source)
    modified, chosen = None, None
    candidates = []
    for node in ast.walk(tree):
        if body.line and getattr(node, "lineno", 0) != body.line:
            continue
        if (
            body.recipe_id == "python-sqlite"
            and isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "execute"
            and len(node.args) == 1
            and not node.keywords
            and isinstance(node.args[0], ast.JoinedStr)
        ):
            parts, parameters, values = [], [], node.args[0].values
            if (
                not values
                or not isinstance(values[0], ast.Constant)
                or not re.match(r"\s*SELECT\b", str(values[0].value), re.I)
            ):
                continue
            valid = True
            for index, value in enumerate(values):
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    literal = value.value
                    if (
                        index
                        and isinstance(values[index - 1], ast.FormattedValue)
                        and parts[-1].endswith("?'")
                    ):
                        parts[-1] = parts[-1][:-1]
                        literal = literal[1:] if literal.startswith("'") else literal
                    parts.append(literal)
                elif (
                    isinstance(value, ast.FormattedValue)
                    and value.format_spec is None
                    and value.conversion == -1
                    and simple_expression(value.value)
                ):
                    before = "".join(parts)
                    following = (
                        values[index + 1].value
                        if index + 1 < len(values) and isinstance(values[index + 1], ast.Constant)
                        else ""
                    )
                    if not re.search(r"\bWHERE\b", before, re.I) or not re.search(
                        r"(?:=|LIKE|>=|<=|!=|>|<)\s*'?$", before, re.I
                    ):
                        valid = False
                        break
                    if before.endswith("'"):
                        if not following.startswith("'"):
                            valid = False
                            break
                        parts[-1] = parts[-1][:-1]
                        parts.append("?'")
                    else:
                        parts.append("?")
                    parameters.append(ast.unparse(value.value))
                else:
                    valid = False
            if valid and parameters:
                query = "".join(parts)
                replacement = (
                    ast.unparse(node.func) + "(" + repr(query) + ", (" + ", ".join(parameters) + ",))"
                )
                candidates.append((node, replacement))
        elif (
            body.recipe_id == "python-subprocess"
            and isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "subprocess"
            and node.func.attr in ("run", "check_output", "check_call")
            and node.args
            and isinstance(node.args[0], ast.JoinedStr)
        ):
            if not any(
                k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                for k in node.keywords
            ) or any(k.arg == "executable" for k in node.keywords):
                continue
            values = node.args[0].values
            if (
                len(values) != 2
                or not isinstance(values[0], ast.Constant)
                or not isinstance(values[1], ast.FormattedValue)
                or values[1].format_spec
                or values[1].conversion != -1
                or not simple_expression(values[1].value)
            ):
                continue
            command = values[0].value
            if not re.fullmatch(r"[A-Za-z0-9_./-]+ ", command) or command.strip().split("/")[-1] in (
                "sh",
                "bash",
                "python",
                "node",
                "eval",
            ):
                continue
            clone = ast.parse(ast.unparse(node), mode="eval").body
            clone.args[0] = ast.List(elts=[ast.Constant(command.strip()), values[1].value], ctx=ast.Load())
            clone.keywords = [k for k in clone.keywords if k.arg != "shell"] + [
                ast.keyword(arg="shell", value=ast.Constant(False))
            ]
            candidates.append((node, ast.unparse(ast.fix_missing_locations(clone))))
        elif (
            body.recipe_id == "python-path"
            and isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "open"
            and node.args
        ):
            value = node.args[0]
            if (
                isinstance(value, ast.Call)
                and isinstance(value.func, ast.Attribute)
                and ast.unparse(value.func) == "os.path.join"
                and len(value.args) == 2
            ):
                root, name = value.args
            elif isinstance(value, ast.BinOp) and isinstance(value.op, ast.Div):
                root, name = value.left, value.right
            else:
                continue
            if simple_expression(root) and simple_expression(name):
                clone = ast.parse(ast.unparse(node), mode="eval").body
                clone.args[0] = ast.Call(
                    func=ast.Name(id="_adcc_safe_path", ctx=ast.Load()), args=[root, name], keywords=[]
                )
                candidates.append((node, ast.unparse(ast.fix_missing_locations(clone))))
        elif body.recipe_id == "python-flask-owner" and isinstance(node, (ast.Assign, ast.AnnAssign)):
            if not body.line:
                continue
            owner, actor = ast.parse(body.owner, mode="eval").body, ast.parse(body.actor, mode="eval").body
            if not simple_expression(owner) or not simple_expression(actor):
                raise ValueError("Owner/actor — лише ім'я, attribute або індекс поля")
            if not any(
                isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)) and node in parent.body
                for parent in ast.walk(tree)
            ):
                raise ValueError("Оберіть присвоєння безпосередньо в тілі handler-функції")
            if "flask" not in body.source:
                raise ValueError("Рецепт owner-check розрахований на Flask")
            indent = " " * node.col_offset
            original = ast.get_source_segment(body.source, node)
            replacement = (
                original
                + "\n"
                + indent
                + "from flask import abort as _adcc_abort\n"
                + indent
                + "if "
                + body.owner
                + " != "
                + body.actor
                + ":\n"
                + indent
                + "    _adcc_abort(403)"
            )
            candidates.append((node, replacement))
    if not candidates:
        raise ValueError("Підтримувану конструкцію не знайдено. Рецепт не змінює невідомий код навмання")
    if len(candidates) > 1:
        return {
            "candidates": [
                {"line": n.lineno, "preview": ast.get_source_segment(body.source, n)[:500]}
                for n, _ in candidates
            ],
            "requires_line": True,
        }
    chosen, replacement = candidates[0]
    modified = splice(body.source, chosen, replacement)
    if body.recipe_id == "python-path":
        if any(
            (isinstance(n, ast.Name) and n.id == "_adcc_safe_path")
            or (isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name == "_adcc_safe_path")
            for n in ast.walk(tree)
        ):
            raise ValueError("Ім’я _adcc_safe_path уже використовується; потрібна ручна адаптація")
        helper = '\n\ndef _adcc_safe_path(root, name):\n    from pathlib import Path\n    base = Path(root).resolve()\n    value = (base / name).resolve()\n    if not value.is_relative_to(base):\n        raise PermissionError("Path outside allowed root")\n    return value\n'
        # Append before the first top-level executable statement: main guards may start a server.
        insertion = next(
            (
                n.lineno
                for n in tree.body
                if not isinstance(
                    n, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                )
                and not (
                    isinstance(n, ast.Expr)
                    and isinstance(n.value, ast.Constant)
                    and isinstance(n.value.value, str)
                )
            ),
            len(body.source.splitlines()) + 1,
        )
        lines = modified.splitlines(keepends=True)
        modified = "".join(lines[: insertion - 1]) + helper + "".join(lines[insertion - 1 :])
    ast.parse(modified)
    return {
        "recipe_id": body.recipe_id,
        "path": body.path,
        "language": "python",
        "line": chosen.lineno,
        "original": body.source,
        "modified": modified,
        "diff": "".join(
            difflib.unified_diff(
                body.source.splitlines(True), modified.splitlines(True), fromfile=body.path, tofile=body.path
            )
        ),
        "requires_line": False,
        "needs_regression": True,
    }


class Check(BaseModel):
    step: int = Field(default=1, ge=1, le=12)
    contains: str = Field(default="", max_length=2000)
    not_contains: str = Field(default="", max_length=2000)
    absent_pattern: str = Field(default="", max_length=500)


class Regression(BaseModel):
    flow: Flow
    normal: list[Check] = Field(min_length=1, max_length=12)
    attack: list[Check] = Field(min_length=1, max_length=12)
    normal_steps: list[int] = Field(min_length=1, max_length=12)
    attack_steps: list[int] = Field(min_length=1, max_length=12)
    service_file: str = Field(default="service.py", pattern=r"^[A-Za-z_][A-Za-z0-9_]*\.py$")
    app_name: str = Field(default="app", pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")
    normal_statuses: list[int] = Field(default_factory=lambda: [200], min_length=1, max_length=10)
    attack_statuses: list[int] = Field(
        default_factory=lambda: [200, 400, 401, 403, 404], min_length=1, max_length=10
    )


def regression_project(body, target):
    from .grep_helper import validate_extractor

    steps = body.flow.steps
    if any(not 100 <= code <= 599 for code in body.normal_statuses + body.attack_statuses):
        raise ValueError("HTTP statuses мають бути 100–599")
    for index in body.normal_steps + body.attack_steps:
        if not 1 <= index <= len(steps):
            raise ValueError("Оберіть наявні normal/attack кроки")
    for checks in (body.normal, body.attack):
        if not any(c.contains or c.not_contains or c.absent_pattern for c in checks):
            raise ValueError("Кожна група потребує перевірки вмісту відповіді")
        for item in checks:
            validate_extractor(item.absent_pattern)
    if any(c.step > len(body.normal_steps) for c in body.normal) or any(
        c.step > len(body.attack_steps) for c in body.attack
    ):
        raise ValueError("Check.step має вказувати крок у відповідній групі")
    data = body.model_dump()
    code = (
        "import json\nfrom adcc_flow import run, check\nCONFIG = json.loads("
        + repr(json.dumps(data, ensure_ascii=True))
        + ")\n"
    )
    code += "def verify(target, request=None):\n    for kind in ('normal', 'attack'):\n        flow = dict(CONFIG['flow'])\n        flow['steps'] = [dict(CONFIG['flow']['steps'][i - 1], emit=False) for i in CONFIG[kind + '_steps']]\n        flow['steps'][-1]['statuses'] = CONFIG[kind + '_statuses']\n        check(run(flow, target, request=request, emit=False), CONFIG[kind])\n        print(kind + ': PASS', flush=True)\n"
    network = (
        code
        + "from adcc import input_data, dry_run\nDEFAULT_TARGET = json.loads("
        + repr(json.dumps(target))
        + ")\nif not dry_run():\n    verify(input_data().get('target', DEFAULT_TARGET))\n"
    )
    offline = (
        code
        + "import importlib.util\nfrom adcc_flow import wsgi_request\nspec = importlib.util.spec_from_file_location('tested_service', '/work/"
        + body.service_file
        + "')\nservice = importlib.util.module_from_spec(spec)\nspec.loader.exec_module(service)\nverify({'url':'http://localhost'}, wsgi_request(getattr(service, "
        + repr(body.app_name)
        + ")))\n"
    )
    runtime = sdk_files()
    # Patch runner stages this as a single test file alongside source.
    embedded = offline.replace("from adcc_flow import run, check\n", "").replace(
        "from adcc_flow import wsgi_request\n", ""
    )
    embedded = runtime["adcc_flow.py"] + "\n" + embedded
    return {
        "project": {
            "language": "python",
            "entrypoint": "main.py",
            "files": {"main.py": network, **runtime},
            "template": "recorded-regression",
            "collect_flags": False,
            "prepared_target_id": body.flow.target_id,
            "secret_bindings": body.flow.secret_bindings,
        },
        "test_code": embedded,
        "requirements": "WSGI app та її залежності мають бути доступні в Python worker; тест не робить зовнішніх запитів",
    }
