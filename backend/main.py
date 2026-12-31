import ast
import re
from datetime import datetime, timezone

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

MAX_FILE_SIZE = 1_048_576
SEVERITIES = ("Critical", "High", "Medium", "Low")

app = FastAPI(title="BoundaryGuard")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def home():
    return {"message": "Welcome to BoundaryGuard!"}


@app.get("/health")
def health_check():
    return {"status": "BoundaryGuard is running"}


class ScanRequest(BaseModel):
    filename: str
    code: str


def _call_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _contains_input(node, tainted_names):
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id in tainted_names:
            return True
        if isinstance(child, ast.Call) and _call_name(child.func) == "input":
            return True
        if isinstance(child, ast.Attribute) and child.attr in {
            "args",
            "cookies",
            "files",
            "form",
            "GET",
            "POST",
            "query_params",
        } and isinstance(child.value, ast.Name) and child.value.id == "request":
            return True
    return False


def _has_sql_literal(node):
    sql_pattern = re.compile(r"\b(select|insert|update|delete|replace|drop|alter)\b", re.I)
    return any(
        isinstance(child, ast.Constant)
        and isinstance(child.value, str)
        and sql_pattern.search(child.value)
        for child in ast.walk(node)
    )


def _expand_assigned_names(node, assigned_values, visited=None):
    visited = visited or set()
    expanded = [node]
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id in assigned_values and child.id not in visited:
            expanded.extend(
                _expand_assigned_names(
                    assigned_values[child.id],
                    assigned_values,
                    visited | {child.id},
                )
            )
    return expanded


def _is_dynamic_sql(node):
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(value, ast.FormattedValue) for value in node.values)
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, (ast.Add, ast.Mod)):
            if isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant):
                return False
            return True
        return _is_dynamic_sql(node.left) or _is_dynamic_sql(node.right)
    if isinstance(node, ast.Call):
        return node.func.attr == "format" or any(_is_dynamic_sql(arg) for arg in node.args)
    return False


def _assigned_names(node):
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        names = []
        for child in node.elts:
            names.extend(_assigned_names(child))
        return names
    return []


def _is_placeholder(value):
    normalized = value.strip().lower()
    return not normalized or normalized in {
        "changeme",
        "change_me",
        "example",
        "password",
        "placeholder",
        "replace_me",
        "replace-me",
        "secret",
        "test",
        "your_api_key",
        "your_password",
        "your_secret",
    } or normalized.startswith(("your_", "<", "${"))


def analyze_code(filename, code):
    findings = []
    seen = set()

    def report(issue, node, severity, description, suggested_fix):
        line = max(getattr(node, "lineno", 1), 1)
        key = (issue, line)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            {
                "issue": issue,
                "line": line,
                "severity": severity,
                "description": description,
                "suggested_fix": suggested_fix,
            }
        )

    try:
        tree = ast.parse(code, filename=filename)
    except SyntaxError:
        tree = None

    tainted_names = set()
    if tree:
        assigned_values = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                value = getattr(node, "value", None)
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    for name in _assigned_names(target):
                        if value is not None:
                            assigned_values[name] = value

        for _ in range(3):
            for node in ast.walk(tree):
                if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                    value = getattr(node, "value", None)
                    if value and _contains_input(value, tainted_names):
                        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                        for target in targets:
                            tainted_names.update(_assigned_names(target))

        api_key_patterns = (
            re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
            re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
            re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        )
        sensitive_name = re.compile(
            r"(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)",
            re.I,
        )

        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                value = getattr(node, "value", None)
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                names = [name for target in targets for name in _assigned_names(target)]
                if (
                    value
                    and isinstance(value, ast.Constant)
                    and isinstance(value.value, str)
                    and not _is_placeholder(value.value)
                    and any(sensitive_name.search(name) for name in names)
                ):
                    if not any(pattern.search(value.value) for pattern in api_key_patterns):
                        report(
                            "Hardcoded Credential",
                            node,
                            "High",
                            "A non-placeholder password, token, or secret is assigned directly in source code.",
                            "Revoke exposed credentials and load replacements from a secret manager or environment variable.",
                        )

            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if (
                        isinstance(key, ast.Constant)
                        and isinstance(key.value, str)
                        and sensitive_name.search(key.value)
                        and isinstance(value, ast.Constant)
                        and isinstance(value.value, str)
                        and not _is_placeholder(value.value)
                        and not any(pattern.search(value.value) for pattern in api_key_patterns)
                    ):
                        report(
                            "Hardcoded Credential",
                            value,
                            "High",
                            "A non-placeholder password, token, or secret is embedded directly in a dictionary.",
                            "Revoke exposed credentials and load replacements from a secret manager or environment variable.",
                        )

            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if any(pattern.search(node.value) for pattern in api_key_patterns):
                    report(
                        "Exposed API Key",
                        node,
                        "Critical",
                        "A string matches a recognizable live API-key format; treat it as compromised.",
                        "Revoke the key immediately, rotate it, and store the replacement outside source control.",
                    )

            if isinstance(node, ast.Call):
                name = _call_name(node.func)
                short_name = name.rsplit(".", 1)[-1]

                if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                    report(
                        "Dangerous Code Execution",
                        node,
                        "High",
                        f"{short_name}() evaluates code dynamically and may execute attacker-controlled input.",
                        "Replace dynamic evaluation with explicit parsing or safe, allow-listed operations.",
                    )

                if short_name in {"execute", "executemany"} and node.args:
                    query = node.args[0]
                    query_expressions = _expand_assigned_names(query, assigned_values)
                    if any(_has_sql_literal(expression) for expression in query_expressions) and any(
                        _is_dynamic_sql(expression) for expression in query_expressions
                    ):
                        report(
                            "Possible SQL Injection",
                            node,
                            "High",
                            "SQL text is assembled dynamically, which can let input alter the query structure.",
                            "Use a parameterized query and pass data separately as the database driver's parameters.",
                        )

                if name in {"pickle.load", "pickle.loads", "dill.load", "dill.loads", "marshal.load", "marshal.loads"}:
                    report(
                        "Insecure Deserialization",
                        node,
                        "High",
                        f"{name}() can construct unsafe objects when its input is untrusted.",
                        "Do not deserialize untrusted data with object-capable formats; prefer JSON or another constrained schema.",
                    )
                elif name in {"yaml.load", "yaml.unsafe_load"}:
                    safe_loader = any(
                        isinstance(keyword.value, ast.Attribute)
                        and keyword.value.attr == "SafeLoader"
                        for keyword in node.keywords
                        if keyword.arg == "Loader"
                    )
                    if not safe_loader:
                        report(
                            "Insecure Deserialization",
                            node,
                            "High",
                            "YAML loading without a safe loader may construct arbitrary Python objects.",
                            "Use yaml.safe_load() or explicitly pass yaml.SafeLoader for untrusted YAML.",
                        )

                if name in {"hashlib.md5", "hashlib.sha1"}:
                    report(
                        "Weak Cryptography",
                        node,
                        "Medium",
                        f"{name}() is unsuitable for security-sensitive hashing because it is collision-prone.",
                        "Use SHA-256 or stronger for integrity checks, and a password-hashing function such as Argon2 for passwords.",
                    )

                if name == "tempfile.mktemp":
                    report(
                        "Unsafe File Handling",
                        node,
                        "High",
                        "mktemp() returns a filename without securely creating the file, allowing a race condition.",
                        "Use tempfile.NamedTemporaryFile() or another API that creates the file securely.",
                    )
                elif short_name == "extractall":
                    report(
                        "Unsafe File Handling",
                        node,
                        "High",
                        "Archive extraction can write files outside the intended directory if member paths are not validated.",
                        "Validate each archive member path against the extraction root before writing files.",
                    )

                if name in {"os.path.join", "pathlib.Path", "Path"} and _contains_input(node, tainted_names):
                    report(
                        "Potential Path Traversal",
                        node,
                        "High",
                        "A path is composed from user-controlled input without a visible containment check.",
                        "Resolve the final path and verify it remains within the intended base directory before accessing it.",
                    )
                elif (short_name == "open" or name in {"builtins.open", "io.open"}) and node.args:
                    if _contains_input(node.args[0], tainted_names):
                        report(
                            "Potential Path Traversal",
                            node,
                            "High",
                            "A file path is opened using user-controlled input without a visible containment check.",
                            "Resolve the final path and verify it remains within the intended base directory before accessing it.",
                        )

                if name in {"os.system", "os.popen"} and node.args:
                    user_controlled = _contains_input(node.args[0], tainted_names)
                    report(
                        "Command Injection" if user_controlled else "Insecure Command Execution",
                        node,
                        "Critical" if user_controlled else "High",
                        "A shell command is constructed from user-controlled data."
                        if user_controlled
                        else "This API invokes a command through a shell, increasing injection and quoting risk.",
                        "Avoid shell command strings; use subprocess with an argument list and validate each argument."
                        if user_controlled
                        else "Use subprocess.run() with an argument list and shell=False.",
                    )

                if name in {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_call", "subprocess.check_output"}:
                    shell_true = any(
                        keyword.arg == "shell"
                        and isinstance(keyword.value, ast.Constant)
                        and keyword.value.value is True
                        for keyword in node.keywords
                    )
                    command = node.args[0] if node.args else None
                    user_controlled = command is not None and _contains_input(command, tainted_names)
                    if shell_true and user_controlled:
                        report(
                            "Command Injection",
                            node,
                            "Critical",
                            "A shell-enabled subprocess receives user-controlled command data.",
                            "Pass a list of arguments with shell=False and validate values against an allow-list.",
                        )
                    elif shell_true:
                        report(
                            "Insecure Subprocess Usage",
                            node,
                            "High",
                            "shell=True enables shell parsing and creates avoidable command-injection risk.",
                            "Pass an argument list and use the default shell=False unless shell behavior is essential.",
                        )

    severity_counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        severity_counts[finding["severity"]] += 1

    return {
        "filename": filename,
        "scan_date": datetime.now(timezone.utc).isoformat(),
        "total_issues": len(findings),
        "critical_risk_count": severity_counts["Critical"],
        "high_risk_count": severity_counts["High"],
        "medium_risk_count": severity_counts["Medium"],
        "low_risk_count": severity_counts["Low"],
        "severity_counts": severity_counts,
        "findings": findings,
        "analysis_note": "Static analysis identifies potential issues; findings require manual review and are not proof of exploitability.",
    }


@app.post("/scan")
def scan_code(request: ScanRequest):
    return analyze_code(request.filename, request.code)


@app.post("/scan-file")
async def scan_file(file: UploadFile = File(...)):
    filename = (file.filename or "").replace("\\", "/").rsplit("/", 1)[-1]
    if not filename.lower().endswith(".py"):
        raise HTTPException(status_code=400, detail="Only Python (.py) files are allowed.")

    content = await file.read(MAX_FILE_SIZE + 1)
    await file.close()
    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="File is too large. Maximum upload size is 1 MB.")
    if not content.strip():
        raise HTTPException(status_code=400, detail="The uploaded Python file is empty.")
    try:
        code = content.decode("utf-8")
    except UnicodeDecodeError as error:
        raise HTTPException(status_code=400, detail="File must contain valid UTF-8 text.") from error

    return analyze_code(filename, code)
