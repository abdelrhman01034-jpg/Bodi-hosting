import os
import json
import signal
import subprocess
import shutil
import zipfile
import hashlib
import base64
import psutil
import threading
import time
import urllib.request
import sys
import shlex
import re
import uuid
from pathlib import Path
from functools import wraps
from datetime import datetime, timedelta, timezone
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from cryptography.fernet import Fernet, InvalidToken

app = Flask(__name__)
PLATFORM_SECRET_KEY = os.environ.get("SECRET_KEY", "")
app.secret_key = PLATFORM_SECRET_KEY or os.urandom(32).hex()
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024

# Secure session cookies
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=bool(
        os.environ.get("RAILWAY_ENVIRONMENT") or os.environ.get("RENDER")
    ),
)


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({"success": False, "error": "حجم الملف أكبر من الحد المسموح (100 ميجابايت)."}), 413

BASE_DIR = Path(__file__).parent
DATA_FILE = BASE_DIR / "data.json"
SERVERS_DIR = BASE_DIR / "servers"
SERVERS_DIR.mkdir(exist_ok=True)

ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "bodi").strip().lower()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
SITE_NAME = "Bodi Hosting"

RUNNING_PROCESSES = {}
_DATA_LOCK = threading.RLock()
_PROJECT_INSTALL_LOCKS = {}
_PROJECT_INSTALL_LOCKS_GUARD = threading.Lock()


def _empty_data():
    return {
        "servers": {},
        "users": {},
        "settings": {
            "maintenance": False,
            "maintenance_msg": "System under maintenance.",
            "theme_color": "#ef233c",
            "site_name": SITE_NAME,
            "auto_restart_interval": 300
        }
    }


def load_data():
    """Load persisted state without silently replacing a damaged database."""
    with _DATA_LOCK:
        if not DATA_FILE.exists():
            return _empty_data()
        try:
            data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"تعذر قراءة ملف البيانات {DATA_FILE.name}. تم إيقاف التحميل لحماية حسابات ومشاريع المستخدمين؛ "
                "لا تحذف الملف أو تستبدله بقاعدة فارغة. استعد نسخة احتياطية سليمة أولًا."
            ) from exc
        if not isinstance(data, dict):
            raise RuntimeError("ملف البيانات غير صالح: الجذر يجب أن يكون كائن JSON.")
        for key in ("servers", "users", "settings"):
            if key not in data:
                data[key] = {} if key != "settings" else _empty_data()["settings"]
            if not isinstance(data[key], dict):
                raise RuntimeError(f"ملف البيانات غير صالح: الحقل {key} يجب أن يكون كائنًا.")
        return data


def save_data(data):
    """Atomically replace data.json so a partial write cannot corrupt it."""
    if not isinstance(data, dict):
        raise TypeError("data must be a dictionary")
    payload = json.dumps(data, ensure_ascii=False, indent=2, default=str)
    temp_path = DATA_FILE.with_name(f".{DATA_FILE.name}.{uuid.uuid4().hex}.tmp")
    with _DATA_LOCK:
        try:
            DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
            with open(temp_path, "w", encoding="utf-8") as temp_file:
                os.chmod(temp_path, 0o600)
                temp_file.write(payload)
                temp_file.flush()
                os.fsync(temp_file.fileno())
            os.replace(temp_path, DATA_FILE)
            try:
                dir_fd = os.open(str(DATA_FILE.parent), os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                # Directory fsync is not supported on every filesystem.
                pass
        finally:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass


ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
ENV_RESERVED_NAMES = {
    "PORT", "PATH", "PYTHONPATH", "SECRET_KEY", "LD_PRELOAD",
    "LD_LIBRARY_PATH", "HOME", "TMP", "TEMP", "TMPDIR", "SYSTEMROOT",
}
SUPPORTED_RUNTIMES = {"python", "node", "php", "ruby", "go", "java", "rust", "dotnet", "static"}

# Only non-secret operating-system variables are inherited by customer processes.
# Railway/API credentials and Bodi's own secrets must never be copied into project processes.
PROJECT_PROCESS_INHERITED_ENV = {
    "PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL", "TZ",
}


def _project_env_cipher():
    """Build a stable Fernet cipher from the platform SECRET_KEY."""
    if not PLATFORM_SECRET_KEY:
        raise RuntimeError("يجب ضبط SECRET_KEY ثابت في إعدادات Railway قبل حفظ متغيرات المشروع.")
    derived = hashlib.sha256(PLATFORM_SECRET_KEY.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(derived))


def decrypt_project_env(cfg):
    encrypted = cfg.get("env_vars_encrypted")
    if not encrypted:
        return {}
    try:
        raw = _project_env_cipher().decrypt(encrypted.encode("ascii"))
        values = json.loads(raw.decode("utf-8"))
        if not isinstance(values, dict):
            raise ValueError("Invalid environment data")
        return {str(key): str(value) for key, value in values.items()}
    except InvalidToken as exc:
        raise RuntimeError("تعذر فك تشفير إعدادات المشروع. تأكد أنك تستخدم نفس SECRET_KEY الذي حُفظت به.") from exc


def encrypt_project_env(cfg, values):
    cipher = _project_env_cipher()
    payload = json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    cfg["env_vars_encrypted"] = cipher.encrypt(payload).decode("ascii")


def hash_password(password):
    return generate_password_hash(password, method="pbkdf2:sha256", salt_length=16)

def verify_password(stored, password):
    if not stored:
        return False
    if stored.startswith(("pbkdf2:", "scrypt:")):
        return check_password_hash(stored, password)
    # Legacy SHA-256 hashes are accepted only for existing provisioned accounts.
    return hashlib.sha256(password.encode()).hexdigest() == stored

def is_admin_user(username):
    data = load_data()
    user = data.get("users", {}).get(username, {})
    return user.get("role") == "admin"

def account_status(user):
    if user.get("disabled"):
        return "disabled"
    expires = user.get("expires_at")
    if expires:
        try:
            exp = datetime.fromisoformat(expires)
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp <= datetime.now(timezone.utc):
                return "expired"
        except (TypeError, ValueError):
            return "invalid"
    return "active"

def bootstrap_admin():
    data = load_data()
    users = data.setdefault("users", {})
    if ADMIN_PASSWORD:
        old = users.get(ADMIN_USERNAME, {})
        users[ADMIN_USERNAME] = {
            **old, "role": "admin", "disabled": False,
            "joined": old.get("joined", datetime.now(timezone.utc).isoformat()),
            "password_hash": hash_password(ADMIN_PASSWORD)
        }
        save_data(data)
    # Migrate branding without changing existing user/server ownership records.
    settings = data.setdefault("settings", {})
    settings["site_name"] = SITE_NAME
    settings["theme_color"] = "#ef233c"
    settings.pop("normal_password", None)
    save_data(data)

bootstrap_admin()

def get_theme_color():
    data = load_data()
    return data.get("settings", {}).get("theme_color", "#ef233c")

@app.context_processor
def inject_theme():
    username = session.get("username")
    return {
        "theme_color": get_theme_color(),
        "site_name": SITE_NAME,
        "current_user": username,
        "is_admin": bool(username and is_admin_user(username))
    }

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("username"):
            return redirect(url_for("login"))
        data = load_data()
        user = data.get("users", {}).get(session.get("username"), {})
        status = account_status(user)
        if status != "active":
            session.clear()
            return redirect(url_for("login", expired=1))
        settings = data.get("settings", {})
        if settings.get("maintenance") and user.get("role") != "admin":
            return render_template("maintenance.html", message=settings.get("maintenance_msg", "Under maintenance"), site_name=SITE_NAME, theme_color=get_theme_color())
        return f(*args, **kwargs)
    return decorated

def is_process_alive(pid):
    try:
        if not pid:
            return False
        p = psutil.Process(pid)
        return p.is_running() and p.status() not in [psutil.STATUS_ZOMBIE, psutil.STATUS_DEAD]
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False

def kill_process(pid):
    try:
        p = psutil.Process(pid)
        children = p.children(recursive=True)
        p.terminate()
        for child in children:
            try:
                child.terminate()
            except Exception:
                pass
        try:
            p.wait(timeout=5)
        except psutil.TimeoutExpired:
            p.kill()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass

def auto_detect_main_file(extract_dir, runtime="python"):
    root = Path(extract_dir)
    ignored = {".git", "__pycache__", "node_modules", ".venv", "venv", ".bodi-home", ".bodi-tmp"}
    candidates = {
        "python": ["main.py", "app.py", "bot.py", "wsgi.py", "manage.py"],
        "node": ["package.json", "index.js", "server.js", "app.js", "main.js", "index.ts"],
        "php": ["artisan", "index.php"],
        "ruby": ["config.ru", "app.rb", "main.rb"],
        "go": ["go.mod", "main.go"],
        "java": ["pom.xml", "build.gradle", "build.gradle.kts", "Main.java", "main.java"],
        "rust": ["Cargo.toml", "src/main.rs", "main.rs"],
        "dotnet": [],
        "static": ["index.html"],
    }.get(runtime, ["main.py"])

    def visible_files():
        return (item for item in root.rglob("*")
                if item.is_file()
                and not any(part in ignored for part in item.relative_to(root).parts[:-1]))

    files = list(visible_files())
    for candidate in candidates:
        matches = sorted(
            (item for item in files if item.name.lower() == candidate.lower()),
            key=lambda item: (len(item.relative_to(root).parts), str(item).lower())
        )
        if matches:
            return matches[0].relative_to(root).as_posix()

    if runtime == "dotnet":
        matches = sorted((item for item in files if item.suffix.lower() in {".csproj", ".sln"}),
                         key=lambda item: (len(item.relative_to(root).parts), str(item).lower()))
        if matches:
            return matches[0].relative_to(root).as_posix()

    extensions = {
        "python": {".py"}, "node": {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"},
        "php": {".php"}, "ruby": {".rb"}, "go": {".go"},
        "java": {".java", ".jar"}, "rust": {".rs"}, "dotnet": {".cs"},
        "static": {".html"},
    }.get(runtime, {".py"})
    matches = sorted((item for item in files if item.suffix.lower() in extensions),
                     key=lambda item: (len(item.relative_to(root).parts), str(item).lower()))
    return matches[0].relative_to(root).as_posix() if matches else ""


def project_python_executable(extract_dir, create=False):
    """Resolve a project-local Python interpreter; never install customer packages globally."""
    extract_dir = Path(extract_dir)
    venv_dir = extract_dir / ".venv"
    if os.name == "nt":
        executable = venv_dir / "Scripts" / "python.exe"
    else:
        executable = venv_dir / "bin" / "python"
    if executable.is_file():
        return str(executable)
    if not create:
        return sys.executable
    result = subprocess.run([sys.executable, "-m", "venv", str(venv_dir)],
                            cwd=str(extract_dir), env=safe_project_base_env(extract_dir),
                            capture_output=True, text=True, timeout=300)
    if result.returncode != 0 or not executable.is_file():
        detail = "\n".join(x for x in (result.stdout, result.stderr) if x)[-4000:]
        raise RuntimeError(f"Could not create this project's Python environment: {detail or 'venv creation failed'}")
    # Some minimal Python distributions create a venv without pip. Repair it explicitly.
    pip_check = subprocess.run([str(executable), "-m", "pip", "--version"],
                               capture_output=True, text=True, timeout=60)
    if pip_check.returncode != 0:
        ensure = subprocess.run([str(executable), "-m", "ensurepip", "--upgrade"],
                                capture_output=True, text=True, timeout=180)
        pip_check = subprocess.run([str(executable), "-m", "pip", "--version"],
                                   capture_output=True, text=True, timeout=60)
        if pip_check.returncode != 0:
            detail = "\n".join(x for x in (ensure.stdout, ensure.stderr, pip_check.stderr) if x)[-4000:]
            raise RuntimeError(f"Project venv was created but pip is unavailable: {detail}")
    return str(executable)


def safe_project_base_env(extract_dir):
    """Return a minimal OS environment without Bodi/Railway service secrets."""
    extract_dir = Path(extract_dir)
    env = {key: value for key, value in os.environ.items()
           if key in PROJECT_PROCESS_INHERITED_ENV}
    env.setdefault("PATH", os.defpath)
    project_home = extract_dir / ".bodi-home"
    project_tmp = extract_dir / ".bodi-tmp"
    project_home.mkdir(parents=True, exist_ok=True)
    project_tmp.mkdir(parents=True, exist_ok=True)
    env["HOME"] = str(project_home)
    env["TMPDIR"] = str(project_tmp)
    env["TMP"] = str(project_tmp)
    env["TEMP"] = str(project_tmp)
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    return env


def _project_install_lock(extract_dir):
    key = str(Path(extract_dir).resolve())
    with _PROJECT_INSTALL_LOCKS_GUARD:
        return _PROJECT_INSTALL_LOCKS.setdefault(key, threading.RLock())


def _manifest_hash(manifests):
    digest = hashlib.sha256()
    for manifest in manifests:
        digest.update(manifest.name.encode("utf-8"))
        digest.update(manifest.read_bytes())
    return digest.hexdigest()


def _find_manifest(extract_dir, filename):
    root = Path(extract_dir)
    direct = root / filename
    if direct.is_file():
        return direct
    ignored = {".git", ".venv", "venv", "node_modules", "__pycache__", ".bodi-home", ".bodi-tmp"}
    matches = [p for p in root.rglob(filename)
               if p.is_file() and not any(part in ignored for part in p.parts)]
    return sorted(matches, key=lambda p: (len(p.relative_to(root).parts), str(p).lower()))[0] if matches else None


def prepare_environment_and_deps(extract_dir, log_path, runtime="python"):
    """Prepare one project's dependencies exactly once at a time; never launch after a failed install."""
    extract_dir = Path(extract_dir).resolve()
    log_path = Path(log_path)
    env = safe_project_base_env(extract_dir)
    subfolders = [str(extract_dir)]
    for item in extract_dir.iterdir():
        if item.is_dir() and not item.name.startswith((".", "__pycache__", "node_modules")):
            subfolders.append(str(item))
    env["PYTHONPATH"] = os.pathsep.join(subfolders)

    with _project_install_lock(extract_dir):
        manifest_name = {
            "python": "requirements.txt", "node": "package.json", "php": "composer.json",
            "ruby": "Gemfile", "go": "go.mod", "rust": "Cargo.toml"
        }.get(runtime)
        manifest = _find_manifest(extract_dir, manifest_name) if manifest_name else None
        commands = []
        if runtime == "python" and manifest:
            python_exe = project_python_executable(extract_dir, create=True)
            commands.append(([python_exe, "-m", "pip", "install", "--disable-pip-version-check", "--no-input", "-r", str(manifest)], manifest.parent))
        elif runtime == "node" and manifest:
            commands.append((["npm", "install", "--no-audit", "--no-fund"], manifest.parent))
        elif runtime == "php" and manifest:
            commands.append((["composer", "install", "--no-interaction", "--prefer-dist"], manifest.parent))
        elif runtime == "ruby" and manifest:
            commands.append((["bundle", "install"], manifest.parent))
        elif runtime == "go" and manifest:
            commands.append((["go", "mod", "download"], manifest.parent))
        elif runtime == "java":
            if (extract_dir / "mvnw").is_file():
                commands.append((["sh", "mvnw", "-DskipTests", "package"], extract_dir))
            elif (extract_dir / "pom.xml").is_file():
                commands.append((["mvn", "-DskipTests", "package"], extract_dir))
            elif (extract_dir / "gradlew").is_file():
                commands.append((["sh", "gradlew", "build", "-x", "test"], extract_dir))
            elif (extract_dir / "build.gradle").is_file():
                commands.append((["gradle", "build", "-x", "test"], extract_dir))
        elif runtime == "rust" and manifest:
            commands.append((["cargo", "build", "--release"], manifest.parent))
        elif runtime == "dotnet":
            projects = sorted(extract_dir.glob("*.csproj"))
            if projects:
                commands.append((["dotnet", "restore", str(projects[0])], extract_dir))

        if not commands:
            return env

        state_file = extract_dir / ".bodi-deps-state.json"
        try:
            current_hash = _manifest_hash([manifest]) if manifest else ""
            previous = json.loads(state_file.read_text(encoding="utf-8")) if state_file.is_file() else {}
        except (OSError, ValueError, TypeError):
            previous = {}
            current_hash = ""
        # Python venv removal invalidates the success marker even if requirements are unchanged.
        venv_ready = runtime != "python" or (extract_dir / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")).is_file()
        if current_hash and previous.get("runtime") == runtime and previous.get("manifest_hash") == current_hash and venv_ready:
            return env

        for command, cwd in commands:
            binary = command[0]
            available = Path(binary).is_file() if os.path.isabs(binary) else bool(shutil.which(binary))
            if not available:
                message = f"Required tool '{binary}' is not installed for runtime '{runtime}'."
                with open(log_path, "a", encoding="utf-8") as lf:
                    lf.write(f"\n[SYSTEM ERROR] {message}\n")
                raise RuntimeError(message)
            with open(log_path, "a", encoding="utf-8") as lf:
                lf.write(f"\n[SYSTEM] Preparing {runtime} dependencies in {cwd}...\n")
                lf.flush()
                try:
                    result = subprocess.run(command, cwd=str(cwd), env=env, stdout=lf,
                                            stderr=subprocess.STDOUT, text=True, timeout=900)
                except subprocess.TimeoutExpired as exc:
                    lf.write(f"\n[SYSTEM ERROR] Dependency installation timed out after 900 seconds: {exc}\n")
                    raise RuntimeError("Dependency installation timed out after 15 minutes. Check the project logs.") from exc
                if result.returncode != 0:
                    lf.write(f"\n[SYSTEM ERROR] Dependency installation failed (exit {result.returncode}). Project was not started.\n")
                    raise RuntimeError(f"Dependency installation failed (exit {result.returncode}). Open project logs for the exact package error.")
                lf.write("\n[SYSTEM] Dependencies installed successfully.\n")
        if current_hash:
            temp_state = state_file.with_suffix(".tmp")
            temp_state.write_text(json.dumps({"runtime": runtime, "manifest_hash": current_hash}), encoding="utf-8")
            os.replace(temp_state, state_file)
    return env


def get_run_command(runtime, main_file, port=8080, project_dir=None):
    project_dir = Path(project_dir or ".")
    main_path = Path(main_file)
    if runtime == "static":
        return [sys.executable, "-m", "http.server", str(port), "--bind", "0.0.0.0"]
    if runtime == "python":
        return [project_python_executable(project_dir, create=False), "-u", main_file]
    if runtime == "node":
        package_json = project_dir / "package.json"
        if package_json.exists():
            try:
                package = json.loads(package_json.read_text())
                if package.get("scripts", {}).get("start"):
                    return ["npm", "start"]
            except (OSError, ValueError):
                pass
        if main_path.suffix.lower() in {".ts", ".tsx"}:
            return ["npx", "tsx", main_file]
        return ["node", main_file]
    if runtime == "php":
        if main_file == "artisan" or (project_dir / "artisan").is_file():
            return ["php", "artisan", "serve", "--host=0.0.0.0", f"--port={port}"]
        return ["php", "-S", f"0.0.0.0:{port}", "-t", "."]
    if runtime == "ruby":
        if main_file == "config.ru":
            return ["bundle", "exec", "rackup", "--host", "0.0.0.0", "--port", str(port)]
        return (["bundle", "exec", "ruby", main_file]
                if (project_dir / "Gemfile").exists() else ["ruby", main_file])
    if runtime == "go":
        return ["go", "run", "."] if (project_dir / "go.mod").exists() else ["go", "run", main_file]
    if runtime == "java":
        if main_path.suffix.lower() == ".jar":
            return ["java", "-jar", main_file]
        if main_path.suffix.lower() == ".java":
            return ["java", main_file]
        if (project_dir / "mvnw").exists():
            return ["sh", "mvnw", "spring-boot:run"]
        if (project_dir / "pom.xml").exists() and shutil.which("mvn"):
            return ["mvn", "spring-boot:run"]
        if (project_dir / "gradlew").exists():
            return ["sh", "gradlew", "bootRun"]
        raise RuntimeError("Java project needs a runnable .jar/.java file or a Maven/Gradle web entry point. Set a custom command in Settings if needed.")
    if runtime == "rust":
        if (project_dir / "Cargo.toml").exists():
            return ["cargo", "run", "--release"]
        raise RuntimeError("Rust projects need Cargo.toml. Upload the complete Cargo project.")
    if runtime == "dotnet":
        if main_path.suffix.lower() == ".dll":
            return ["dotnet", main_file]
        return ["dotnet", "run", "--project", main_file, "--urls", f"http://0.0.0.0:{port}"]
    raise RuntimeError(f"Unsupported runtime: {runtime}")

def _sync_process_status():
    data = load_data()
    changed = False
    for name, cfg in data["servers"].items():
        pid = cfg.get("pid")
        if pid and not is_process_alive(pid):
            cfg["status"] = "stopped"
            cfg["pid"] = None
            changed = True
    if changed:
        save_data(data)

_sync_process_status()

# ==================== RENDER RESTART PREVENTION ====================
def render_keep_alive():
    while True:
        try:
            time.sleep(600)
            port = os.environ.get("PORT", 5000)
            url = f"http://127.0.0.1:{port}/api/ping"
            
            req = urllib.request.Request(url, headers={'User-Agent': 'Render-KeepAlive/1.0'})
            urllib.request.urlopen(req, timeout=10)
            
            external_url = os.environ.get("RENDER_EXTERNAL_URL")
            if external_url:
                ping_url = f"{external_url}/api/ping"
                req2 = urllib.request.Request(ping_url, headers={'User-Agent': 'Render-KeepAlive/1.0'})
                urllib.request.urlopen(req2, timeout=10)
        except Exception:
            pass

threading.Thread(target=render_keep_alive, daemon=True).start()

@app.route("/api/ping")
def ping():
    return "pong", 200

def keep_alive():
    while True:
        time.sleep(240)
        try:
            url = os.environ.get("RENDER_EXTERNAL_URL")
            if url:
                ping_url = f"{url}/api/ping"
            else:
                port = os.environ.get("PORT", 5000)
                ping_url = f"http://127.0.0.1:{port}/api/ping"
            req = urllib.request.Request(ping_url, headers={'User-Agent': 'KeepAlive-Bot/1.0'})
            urllib.request.urlopen(req, timeout=10)
        except Exception:
            pass

threading.Thread(target=keep_alive, daemon=True).start()

# ==================== AUTO RESTART SYSTEM ====================
def auto_restart_server(name):
    try:
        data = load_data()
        cfg = data["servers"].get(name)
        if not cfg:
            return
        
        pid = cfg.get("pid")
        if pid and is_process_alive(pid):
            kill_process(pid)
            if name in RUNNING_PROCESSES:
                try:
                    RUNNING_PROCESSES[name]["proc"].terminate()
                    RUNNING_PROCESSES[name]["log_file"].close()
                except Exception:
                    pass
                del RUNNING_PROCESSES[name]
        
        extract_dir = SERVERS_DIR / name / "extracted"
        main_file = cfg.get("main_file") or auto_detect_main_file(extract_dir, cfg.get("runtime", "python"))
        main_cmd = cfg.get("main_command") or ""
        main_path = extract_dir / main_file
        
        if not main_path.exists():
            return
        
        log_path = SERVERS_DIR / name / "logs.txt"
        # Prepare the project first: Python preparation creates its local .venv.
        # Resolve the default command afterwards so START uses that interpreter,
        # rather than accidentally falling back to Bodi's global Python.
        env = prepare_environment_and_deps(extract_dir, log_path, cfg.get("runtime", "python"))
        if main_cmd:
            cmd = shlex.split(main_cmd)
        else:
            cmd = get_run_command(cfg.get("runtime", "python"), main_file, cfg.get("port", 8080), extract_dir)
        env.update(decrypt_project_env(cfg))
        env["PORT"] = str(cfg.get("port", 8080))
        
        with open(log_path, "a") as lf:
            lf.write(f"\n{'='*50}\n[{datetime.now().isoformat()}] AUTO-RESTART triggered\n{'='*50}\n")
        log_file = open(log_path, "a")
        try:
            proc = subprocess.Popen(cmd, cwd=str(extract_dir), stdout=log_file, stderr=log_file, env=env, preexec_fn=os.setsid)
        except Exception:
            log_file.close()
            raise
        RUNNING_PROCESSES[name] = {"proc": proc, "log_file": log_file}
        cfg["status"] = "running"
        cfg["pid"] = proc.pid
        data["servers"][name] = cfg
        save_data(data)
    except Exception as e:
        print(f"Auto-restart error for {name}: {e}")

def auto_restart_monitor():
    while True:
        try:
            data = load_data()
            settings = data.get("settings", {})
            interval = settings.get("auto_restart_interval", 300)
            
            for name, cfg in data["servers"].items():
                pid = cfg.get("pid")
                if pid and not is_process_alive(pid):
                    cfg["status"] = "stopped"
                    cfg["pid"] = None
                    save_data(data)
                
                if cfg.get("desired_state", "stopped") == "running" and cfg.get("status") == "stopped":
                    extract_dir = SERVERS_DIR / name / "extracted"
                    main_file = cfg.get("main_file") or auto_detect_main_file(extract_dir, cfg.get("runtime", "python"))
                    if (extract_dir / main_file).exists():
                        threading.Thread(target=auto_restart_server, args=[name], daemon=True).start()
            
            time.sleep(interval)
        except Exception:
            time.sleep(30)

threading.Thread(target=auto_restart_monitor, daemon=True).start()

# ==================== LANDING + LOGIN ====================
USERNAME_RE = re.compile(r"^[a-z0-9_.-]{1,64}$")

def site_name_value():
    return SITE_NAME

@app.route("/")
def landing():
    # First page: landing screen. START button -> login page.
    if session.get("username"):
        return redirect(url_for("dashboard"))
    data = load_data()
    return render_template("landing.html", site_name=site_name_value(),
                           total_servers=len(data.get("servers", {})),
                           theme_color=get_theme_color())

@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("username"):
        return redirect(url_for("dashboard"))
    data = load_data()
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        user = data.get("users", {}).get(username)
        def fail(msg):
            return render_template("login.html", error=msg, username=username,
                                   theme_color=get_theme_color(), site_name=SITE_NAME)
        if not USERNAME_RE.match(username) or not user or not verify_password(user.get("password_hash"), password):
            return fail("اسم المستخدم أو كلمة المرور غير صحيحة")
        status = account_status(user)
        if status != "active":
            return fail("انتهت مدة اشتراكك أو تم إيقاف الحساب. تواصل مع الإدارة.")
        session.clear()
        session["username"] = username
        return redirect(url_for("dashboard"))
    error = "انتهت صلاحية الجلسة أو الاشتراك" if request.args.get("expired") else None
    return render_template("login.html", error=error, username="",
                           theme_color=get_theme_color(), site_name=SITE_NAME)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ==================== DASHBOARD ====================
@app.route("/admin/users", methods=["GET", "POST"])
@login_required
def admin_users():
    if not is_admin_user(session["username"]):
        return "Forbidden", 403
    data = load_data()
    users = data.setdefault("users", {})
    message = None
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        plan = request.form.get("plan", "Basic").strip()[:40] or "Basic"
        price_raw = request.form.get("price", "0").strip()
        days_raw = request.form.get("days", "30").strip()
        try:
            days = int(days_raw)
            price = float(price_raw)
            if days < 1 or days > 3650 or price < 0 or price > 10000000:
                raise ValueError
        except ValueError:
            error = "تحقق من السعر والمدة (المدة من يوم إلى 3650 يومًا)."
        username_length_raw = request.form.get("username_length", "").strip()
        password_length_raw = request.form.get("password_length", "").strip()
        try:
            username_length = int(username_length_raw) if username_length_raw else None
            password_length = int(password_length_raw) if password_length_raw else None
            if username_length is not None and not 1 <= username_length <= 64:
                raise ValueError
            if password_length is not None and not 1 <= password_length <= 256:
                raise ValueError
        except ValueError:
            username_length = password_length = None
            error = "عدد الحروف يجب أن يكون ضمن الحدود الموضحة."
        if not error and not USERNAME_RE.match(username):
            error = "اسم المستخدم يجب أن يكون من 1 إلى 64 حرفًا إنجليزيًا أو رقمًا أو ( _ . - )."
        elif not error and username_length is not None and len(username) != username_length:
            error = f"اسم المستخدم يجب أن يتكون من {username_length} حرفًا بالضبط."
        elif not error and username in users:
            error = "اسم المستخدم موجود بالفعل."
        elif not error and (not password or len(password) > 256):
            error = "كلمة المرور مطلوبة وبحد أقصى 256 حرفًا."
        elif not error and password_length is not None and len(password) != password_length:
            error = f"كلمة المرور يجب أن تتكون من {password_length} حرفًا بالضبط."
        if not error:
            now = datetime.now(timezone.utc)
            users[username] = {
                "joined": now.isoformat(),
                "password_hash": hash_password(password),
                "role": "user",
                "plan": plan,
                "price": round(price, 2),
                "currency": "EGP",
                "expires_at": (now + timedelta(days=days)).isoformat(),
                "disabled": False
            }
            save_data(data)
            message = f"تم إنشاء حساب {username} بنجاح."
    data = load_data()
    user_rows = []
    for uname, u in data.get("users", {}).items():
        if u.get("role") == "admin":
            continue
        user_rows.append({
            "username": uname, "plan": u.get("plan", "قديم"),
            "price": u.get("price", 0), "expires_at": u.get("expires_at", "غير محدد"),
            "status": account_status(u), "disabled": u.get("disabled", False)
        })
    return render_template("admin.html", users=user_rows, message=message, error=error, site_name=SITE_NAME)

@app.route("/admin/users/<username>/action", methods=["POST"])
@login_required
def admin_user_action(username):
    if not is_admin_user(session["username"]):
        return "Forbidden", 403
    action = request.form.get("action", "")
    data = load_data()
    user = data.get("users", {}).get(username)
    if not user or user.get("role") == "admin":
        return "User not found", 404
    if action == "disable":
        user["disabled"] = True
    elif action == "enable":
        user["disabled"] = False
    elif action == "delete":
        data["users"].pop(username, None)
        for cfg in data.get("servers", {}).values():
            if cfg.get("owner") == username:
                cfg["desired_state"] = "stopped"
                pid = cfg.get("pid")
                if pid:
                    kill_process(pid)
                cfg["status"] = "stopped"
                cfg["pid"] = None
    elif action == "extend":
        try:
            days = int(request.form.get("days", "30"))
            if not 1 <= days <= 3650:
                raise ValueError
            current = datetime.now(timezone.utc)
            old = user.get("expires_at")
            if old:
                try:
                    old_dt = datetime.fromisoformat(old)
                    if old_dt.tzinfo is None:
                        old_dt = old_dt.replace(tzinfo=timezone.utc)
                    if old_dt > current:
                        current = old_dt
                except ValueError:
                    pass
            user["expires_at"] = (current + timedelta(days=days)).isoformat()
            user["disabled"] = False
        except ValueError:
            return "Invalid duration", 400
    else:
        return "Invalid action", 400
    save_data(data)
    return redirect(url_for("admin_users"))

@app.route("/dashboard")
@login_required
def dashboard():
    username = session["username"]
    data = load_data()
    settings = data.get("settings", {})
    site_name = SITE_NAME
    user_servers = {k: v for k, v in data["servers"].items() if v.get("owner") == username}
    changed = False
    for name, cfg in user_servers.items():
        pid = cfg.get("pid")
        if pid and not is_process_alive(pid):
            cfg["status"] = "stopped"
            cfg["pid"] = None
            data["servers"][name] = cfg
            changed = True
    if changed:
        save_data(data)
    running = sum(1 for v in user_servers.values() if v.get("status") == "running")
    return render_template("dashboard.html", servers=user_servers, running=running, total=len(user_servers), username=username, site_name=site_name, theme_color=get_theme_color())

@app.route("/api/stats")
@login_required
def system_stats():
    cpu = psutil.cpu_percent(interval=0.1)
    ram = psutil.virtual_memory().percent
    disk = psutil.disk_usage("/").percent
    return jsonify({"cpu": cpu, "ram": ram, "disk": disk})

# ==================== SERVER CRUD ====================
@app.route("/server/create", methods=["POST"])
@login_required
def create_server():
    name = request.form.get("name", "").strip().replace(" ", "-")
    runtime = request.form.get("runtime", "python")
    if not re.fullmatch(r"[A-Za-z0-9_-]{2,40}", name) or runtime not in SUPPORTED_RUNTIMES:
        return redirect(url_for("dashboard"))
    data = load_data()
    if name in data["servers"]:
        return redirect(url_for("dashboard"))
    cfg = {
        "name": name,
        "owner": session["username"],
        "runtime": runtime,
        "status": "stopped",
        "desired_state": "stopped",
        "main_file": "",
        "main_command": "",
        "port": 8080,
        "pid": None,
        "created": datetime.now().isoformat()
    }
    data["servers"][name] = cfg
    save_data(data)
    (SERVERS_DIR / name / "extracted").mkdir(parents=True, exist_ok=True)
    return redirect(url_for("server_detail", name=name))

@app.route("/server/delete/<name>", methods=["POST"])
@login_required
def delete_server(name):
    data = load_data()
    cfg = data["servers"].get(name)
    if cfg and cfg.get("owner") == session["username"]:
        pid = cfg.get("pid")
        if pid:
            kill_process(pid)
        if name in RUNNING_PROCESSES:
            try:
                RUNNING_PROCESSES[name]["proc"].terminate()
                RUNNING_PROCESSES[name]["log_file"].close()
            except Exception:
                pass
            del RUNNING_PROCESSES[name]
        del data["servers"][name]
        save_data(data)
        shutil.rmtree(SERVERS_DIR / name, ignore_errors=True)
    return redirect(url_for("dashboard"))

@app.route("/server/<name>")
@login_required
def server_detail(name):
    data = load_data()
    cfg = data["servers"].get(name)
    if not cfg:
        return "Server not found", 404
    if cfg.get("owner") != session["username"]:
        return "Access denied", 403
    pid = cfg.get("pid")
    if pid and not is_process_alive(pid):
        cfg["status"] = "stopped"
        cfg["pid"] = None
        data["servers"][name] = cfg
        save_data(data)
    if "main_command" not in cfg:
        cfg["main_command"] = ""
    extract_dir = SERVERS_DIR / name / "extracted"
    files = list_files(extract_dir)
    try:
        env_keys = sorted(decrypt_project_env(cfg).keys())
        env_error = None
    except RuntimeError as exc:
        env_keys = []
        env_error = str(exc)
    return render_template(
        "server.html", server_name=name, config=cfg, files=files,
        env_keys=env_keys, env_error=env_error,
        env_secret_ready=bool(PLATFORM_SECRET_KEY), theme_color=get_theme_color()
    )

def list_files(directory, base=""):
    result = []
    if not directory.exists():
        return result
    try:
        for entry in sorted(directory.iterdir(), key=lambda e: (e.is_file(), e.name)):
            rel = f"{base}/{entry.name}" if base else entry.name
            if entry.is_dir():
                result.append({"name": entry.name, "path": rel, "type": "dir", "size": 0})
                result.extend(list_files(entry, rel))
            else:
                result.append({"name": entry.name, "path": rel, "type": "file", "size": entry.stat().st_size})
    except Exception:
        pass
    return result

def pip_run(args, cwd=None, python_executable=None):
    """Install Python packages in the owning project's virtual environment."""
    project_dir = Path(cwd or BASE_DIR)
    safe_env = safe_project_base_env(project_dir)
    interpreter = python_executable or project_python_executable(project_dir, create=True)
    base = [interpreter, "-m", "pip", "install"]
    return subprocess.run(base + args, cwd=cwd, env=safe_env, capture_output=True, text=True)

def _auto_install_from_files(name):
    """Prepare dependencies after upload; errors are written to the project's log."""
    extract_dir = SERVERS_DIR / name / "extracted"
    log_path = SERVERS_DIR / name / "logs.txt"
    try:
        data = load_data()
        cfg = data.get("servers", {}).get(name, {})
        runtime = cfg.get("runtime", "python")
        prepare_environment_and_deps(extract_dir, log_path, runtime)
    except Exception as exc:
        with open(log_path, "a", encoding="utf-8") as lf:
            lf.write(f"\n[AUTO-INSTALL] FAILED: {exc}\n")

@app.route("/server/<name>/env", methods=["POST"])
@login_required
def save_server_env(name):
    data = load_data()
    cfg = data.get("servers", {}).get(name)
    if not cfg:
        return jsonify({"success": False, "error": "Server not found"}), 404
    if cfg.get("owner") != session["username"]:
        return jsonify({"success": False, "error": "Access denied"}), 403

    payload = request.get_json(silent=True) or {}
    key = str(payload.get("name", "")).strip()
    value = payload.get("value", "")
    if not ENV_NAME_RE.fullmatch(key):
        return jsonify({"success": False, "error": "اسم المتغير غير صالح."}), 400
    if key.upper() in ENV_RESERVED_NAMES:
        return jsonify({"success": False, "error": "هذا الاسم محجوز للنظام ولا يمكن تغييره."}), 400
    if not isinstance(value, str) or len(value) > 16384 or "\x00" in value:
        return jsonify({"success": False, "error": "القيمة غير صالحة أو أكبر من 16 كيلوبايت."}), 400

    try:
        values = decrypt_project_env(cfg)
        values[key] = value
        encrypt_project_env(cfg, values)
        data["servers"][name] = cfg
        save_data(data)
    except (RuntimeError, ValueError) as exc:
        return jsonify({"success": False, "error": str(exc)}), 503
    return jsonify({"success": True, "keys": sorted(values.keys())})


@app.route("/server/<name>/env/<key>/delete", methods=["POST"])
@login_required
def delete_server_env(name, key):
    data = load_data()
    cfg = data.get("servers", {}).get(name)
    if not cfg:
        return jsonify({"success": False, "error": "Server not found"}), 404
    if cfg.get("owner") != session["username"]:
        return jsonify({"success": False, "error": "Access denied"}), 403
    if not ENV_NAME_RE.fullmatch(key):
        return jsonify({"success": False, "error": "اسم المتغير غير صالح."}), 400
    try:
        values = decrypt_project_env(cfg)
        if key not in values:
            return jsonify({"success": False, "error": "Variable not found"}), 404
        values.pop(key)
        encrypt_project_env(cfg, values)
        data["servers"][name] = cfg
        save_data(data)
    except (RuntimeError, ValueError) as exc:
        return jsonify({"success": False, "error": str(exc)}), 503
    return jsonify({"success": True, "keys": sorted(values.keys())})


@app.route("/server/<name>/upload", methods=["POST"])
@login_required
def upload_file(name):
    data = load_data()
    cfg = data.get("servers", {}).get(name)
    if not cfg:
        return jsonify({"success": False, "error": "Server not found"}), 404
    if cfg.get("owner") != session["username"]:
        return jsonify({"success": False, "error": "Access denied"}), 403

    uploaded = request.files.get("file")
    original_name = (uploaded.filename or "").strip() if uploaded else ""
    if not uploaded or not original_name:
        return jsonify({"success": False, "error": "Please choose a file first"}), 400

    normalized_name = original_name.replace("\\", "/")
    safe_name = secure_filename(Path(normalized_name).name)
    if not safe_name:
        return jsonify({"success": False, "error": "Invalid filename"}), 400

    server_dir = (SERVERS_DIR / name).resolve()
    extract_dir = (server_dir / "extracted").resolve()
    if server_dir not in extract_dir.parents:
        return jsonify({"success": False, "error": "Invalid project path"}), 400
    extract_dir.mkdir(parents=True, exist_ok=True)

    upload_path = server_dir / f"upload_{uuid.uuid4().hex}_{safe_name}"
    try:
        uploaded.save(upload_path)
        extracted_files = []

        if Path(normalized_name).suffix.lower() == ".zip":
            max_zip_files = 5000
            max_expanded_size = 500 * 1024 * 1024
            try:
                with zipfile.ZipFile(upload_path, "r") as archive:
                    members = archive.infolist()
                    if len(members) > max_zip_files:
                        return jsonify({"success": False, "error": "ملف ZIP يحتوي على عدد ملفات أكبر من المسموح."}), 400
                    total_size = sum(member.file_size for member in members if not member.is_dir())
                    if total_size > max_expanded_size:
                        return jsonify({"success": False, "error": "الحجم بعد فك الضغط أكبر من الحد المسموح."}), 400

                    validated = []
                    for member in members:
                        normalized = member.filename.replace("\\", "/")
                        parts = [part for part in normalized.split("/") if part not in ("", ".")]
                        mode = (member.external_attr >> 16) & 0o170000
                        if (not parts or normalized.startswith("/") or ".." in parts
                                or (parts and ":" in parts[0]) or mode == 0o120000):
                            return jsonify({"success": False, "error": "Invalid zip path or link"}), 400
                        target = extract_dir.joinpath(*parts).resolve()
                        if target != extract_dir and extract_dir not in target.parents:
                            return jsonify({"success": False, "error": "Invalid zip path"}), 400
                        validated.append((member, target, member.is_dir()))

                    for member, target, is_dir in validated:
                        if is_dir:
                            target.mkdir(parents=True, exist_ok=True)
                            continue
                        target.parent.mkdir(parents=True, exist_ok=True)
                        # Re-check after directory creation to avoid writing through a pre-existing symlink.
                        resolved_target = target.resolve()
                        if resolved_target != extract_dir and extract_dir not in resolved_target.parents:
                            return jsonify({"success": False, "error": "Invalid zip destination"}), 400
                        with archive.open(member, "r") as source, open(resolved_target, "wb") as destination:
                            shutil.copyfileobj(source, destination)
                        extracted_files.append(resolved_target.relative_to(extract_dir).as_posix())
            except zipfile.BadZipFile:
                return jsonify({"success": False, "error": "The ZIP file is damaged or invalid"}), 400
            except (OSError, RuntimeError, ValueError, zipfile.LargeZipFile) as exc:
                return jsonify({"success": False, "error": f"ZIP extraction failed: {exc}"}), 400
        else:
            dest = (extract_dir / safe_name).resolve()
            if dest != extract_dir and extract_dir not in dest.parents:
                return jsonify({"success": False, "error": "Invalid project path"}), 400
            shutil.move(str(upload_path), str(dest))
            extracted_files = [safe_name]

        detected_main = auto_detect_main_file(extract_dir, cfg.get("runtime", "python"))
        if not cfg.get("main_file") or not (extract_dir / cfg.get("main_file", "")).is_file():
            cfg["main_file"] = detected_main
        data["servers"][name] = cfg
        save_data(data)

        threading.Thread(target=_auto_install_from_files, args=(name,), daemon=True).start()
        return jsonify({"success": True, "message": "Upload completed successfully", "files": extracted_files})
    except OSError as exc:
        return jsonify({"success": False, "error": f"Upload failed: {exc}"}), 500
    finally:
        try:
            upload_path.unlink(missing_ok=True)
        except OSError:
            pass

def validate_server_settings(payload, current_config):
    """Validate user-editable launch settings before persisting them."""
    if not isinstance(payload, dict):
        return None, "Invalid settings payload"

    main_file = payload.get("main_file", current_config.get("main_file", ""))
    main_command = payload.get("main_command", current_config.get("main_command", ""))
    port_value = payload.get("port", current_config.get("port", 8080))

    if not isinstance(main_file, str) or len(main_file) > 255 or "\x00" in main_file:
        return None, "Invalid main file"
    normalized_main_file = main_file.strip().replace("\\", "/")
    main_parts = normalized_main_file.split("/") if normalized_main_file else []
    if normalized_main_file and (
        normalized_main_file.startswith("/")
        or any(part in ("", ".", "..") for part in main_parts)
    ):
        return None, "Main file must be a relative project path"

    if not isinstance(main_command, str) or len(main_command) > 512 or "\x00" in main_command:
        return None, "Invalid custom command (maximum 512 characters)"

    if isinstance(port_value, bool) or not isinstance(port_value, (int, str)):
        return None, "Port must be an integer between 1 and 65535"
    try:
        port = int(port_value)
        if str(port) != str(port_value).strip() or not 1 <= port <= 65535:
            raise ValueError
    except (TypeError, ValueError):
        return None, "Port must be an integer between 1 and 65535"

    return {
        "main_file": normalized_main_file,
        "main_command": main_command.strip(),
        "port": port,
    }, None


@app.route("/server/<name>/settings", methods=["POST"])
@login_required
def save_settings(name):
    data = load_data()
    cfg = data["servers"].get(name)
    if not cfg:
        return jsonify({"success": False, "error": "Server not found"}), 404

    if cfg.get("owner") != session["username"]:
        return jsonify({"success": False, "error": "Access denied"}), 403

    settings, error = validate_server_settings(request.get_json(silent=True), cfg)
    if error:
        return jsonify({"success": False, "error": error}), 400

    cfg.update(settings)
    data["servers"][name] = cfg
    save_data(data)
    return jsonify({"success": True})

@app.route("/server/<name>/start", methods=["POST"])
@login_required
def start_server(name):
    data = load_data()
    cfg = data["servers"].get(name)
    if not cfg:
        return jsonify({"success": False, "error": "Server not found"}), 404
    
    if cfg.get("owner") != session["username"]:
        return jsonify({"success": False, "error": "Access denied"}), 403
    
    pid = cfg.get("pid")
    if pid and is_process_alive(pid):
        return jsonify({"success": False, "error": "Already running"})
    
    extract_dir = SERVERS_DIR / name / "extracted"
    main_file = cfg.get("main_file") or auto_detect_main_file(extract_dir, cfg.get("runtime", "python"))
    main_cmd = cfg.get("main_command") or ""
    main_path = (extract_dir / main_file).resolve()
    if main_path != extract_dir.resolve() and extract_dir.resolve() not in main_path.parents:
        return jsonify({"success": False, "error": "Invalid main file path"}), 400
    if not main_path.is_file():
        return jsonify({"success": False, "error": f"{main_file} not found. Upload your files first."})
    
    log_path = SERVERS_DIR / name / "logs.txt"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    
    try:
        # Prepare dependencies and the project-local runtime before resolving
        # the launch command (especially important for Python .venv projects).
        env = prepare_environment_and_deps(extract_dir, log_path, cfg.get("runtime", "python"))
        if main_cmd:
            cmd = shlex.split(main_cmd)
        else:
            cmd = get_run_command(cfg.get("runtime", "python"), main_file, cfg.get("port", 8080), extract_dir)
        env.update(decrypt_project_env(cfg))
        env["PORT"] = str(cfg.get("port", 8080))
        cfg["desired_state"] = "running"
        with open(log_path, "a") as lf:
            lf.write(f"\n{'='*50}\n[{datetime.now().isoformat()}] Starting: {' '.join(cmd)}\n{'='*50}\n")
        log_file = open(log_path, "a")
        try:
            proc = subprocess.Popen(cmd, cwd=str(extract_dir), stdout=log_file, stderr=log_file, env=env, preexec_fn=os.setsid)
        except Exception:
            log_file.close()
            raise
        RUNNING_PROCESSES[name] = {"proc": proc, "log_file": log_file}
        cfg["status"] = "running"
        cfg["pid"] = proc.pid
        cfg["main_file"] = main_file
        data["servers"][name] = cfg
        save_data(data)
        return jsonify({"success": True, "pid": proc.pid})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)})

@app.route("/server/<name>/stop", methods=["POST"])
@login_required
def stop_server(name):
    data = load_data()
    cfg = data["servers"].get(name)
    if not cfg:
        return jsonify({"success": False}), 404
    
    if cfg.get("owner") != session["username"]:
        return jsonify({"success": False}), 403
    
    pid = cfg.get("pid")
    stopped = False
    
    if name in RUNNING_PROCESSES:
        entry = RUNNING_PROCESSES[name]
        proc = entry["proc"]
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass
        try:
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            entry["log_file"].close()
        except Exception:
            pass
        del RUNNING_PROCESSES[name]
        stopped = True
    
    if pid and not stopped:
        kill_process(pid)
    
    log_path = SERVERS_DIR / name / "logs.txt"
    try:
        with open(log_path, "a") as lf:
            lf.write(f"[{datetime.now().isoformat()}] Server stopped\n")
    except Exception:
        pass
    
    cfg["status"] = "stopped"
    cfg["desired_state"] = "stopped"
    cfg["pid"] = None
    data["servers"][name] = cfg
    save_data(data)
    return jsonify({"success": True})

# ==================== LOGS & EXECUTION ====================
@app.route("/server/<name>/logs")
@login_required
def get_logs(name):
    data = load_data()
    cfg = data["servers"].get(name)
    if not cfg:
        return jsonify({"logs": "Server not found"}), 404
    if cfg.get("owner") != session["username"]:
        return jsonify({"logs": "Access denied"}), 403
    
    log_path = SERVERS_DIR / name / "logs.txt"
    if not log_path.exists():
        return jsonify({"logs": "No logs yet. Start the server to see output."})
    
    try:
        with open(log_path, 'rb') as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 50000), os.SEEK_SET)
            content = f.read().decode('utf-8', errors='ignore')
            
        lines = content.splitlines()
        if len(lines) > 200:
            lines = lines[-200:]
            content = "... (showing last 200 lines) ...\n" + "\n".join(lines)
        return jsonify({"logs": content or "No output yet."})
    except Exception as e:
        return jsonify({"logs": f"Error reading logs: {e}"})

@app.route("/server/<name>/exec", methods=["POST"])
@login_required
def exec_command(name):
    data = load_data()
    cfg = data["servers"].get(name)
    if not cfg or cfg.get("owner") != session["username"]:
        return jsonify({"success": False, "error": "Access denied"}), 403

    payload = request.get_json() or {}
    cmd_text = payload.get("command", "").strip()

    if not cmd_text:
        return jsonify({"success": False, "error": "No command specified"})

    log_path = SERVERS_DIR / name / "logs.txt"
    extract_dir = SERVERS_DIR / name / "extracted"

    try:
        with open(log_path, "a") as lf:
            lf.write(f"\n$ {cmd_text}\n")

        # shlex ব্যবহার করে নিরাপদে আর্গুমেন্ট পার্স করা হচ্ছে
        cmd_args = shlex.split(cmd_text)
        with open(log_path, "a") as lf:
            command_env = safe_project_base_env(extract_dir)
            command_env.update(decrypt_project_env(cfg))
            command_env["PORT"] = str(cfg.get("port", 8080))
            subprocess.Popen(
                cmd_args,
                cwd=str(extract_dir),
                stdout=lf,
                stderr=lf,
                env=command_env,
                preexec_fn=os.setsid
            )
        return jsonify({"success": True})
    except Exception as e:
        with open(log_path, "a") as lf:
            lf.write(f"Command execution error: {e}\n")
        return jsonify({"success": False, "error": str(e)})

@app.route("/server/<name>/logs/clear", methods=["POST"])
@login_required
def clear_logs(name):
    data = load_data()
    cfg = data["servers"].get(name)
    if not cfg:
        return jsonify({"success": False}), 404
    if cfg.get("owner") != session["username"]:
        return jsonify({"success": False, "error": "Access denied"}), 403
    
    log_path = SERVERS_DIR / name / "logs.txt"
    try:
        log_path.write_text("")
    except Exception:
        pass
    return jsonify({"success": True})

# ==================== PACKAGE MANAGER ENDPOINTS ====================

@app.route("/server/<name>/packages", methods=["GET"])
@login_required
def list_packages(name):
    data = load_data()
    cfg = data["servers"].get(name)
    if not cfg or cfg.get("owner") != session["username"]:
        return jsonify({"success": False, "error": "Access denied"}), 403

    runtime = cfg.get("runtime", "python")
    if runtime not in {"python", "node"}:
        return jsonify({"success": True, "packages": [], "runtime": runtime,
                        "message": "Use the project's native manifest and runtime build tools for this language."})
    installed = []

    try:
        if runtime == "node":
            extract_dir = SERVERS_DIR / name / "extracted"
            pkg_json = extract_dir / "package.json"
            if pkg_json.exists():
                pdata = json.loads(pkg_json.read_text())
                deps = pdata.get("dependencies", {})
                for pkg, ver in deps.items():
                    installed.append({"name": pkg, "version": ver})
        else:
            req_file = SERVERS_DIR / name / "extracted" / "requirements.txt"
            if req_file.exists():
                lines = req_file.read_text().splitlines()
                for line in lines:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        parts = line.split("==")
                        pkg_name = parts[0].strip()
                        ver = parts[1].strip() if len(parts) > 1 else "latest"
                        installed.append({"name": pkg_name, "version": ver})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

    return jsonify({"success": True, "packages": installed, "runtime": runtime})

PKG_RE = re.compile(r"^[A-Za-z0-9@/_.\-]+$")

def _run_install(name, runtime, pkg_name, version):
    extract_dir = SERVERS_DIR / name / "extracted"
    log_path = SERVERS_DIR / name / "logs.txt"
    label = f"{pkg_name}=={version}" if (version and runtime != "node") else (f"{pkg_name}@{version}" if version else pkg_name)
    def log(msg):
        with open(log_path, "a") as lf:
            lf.write(msg)
    try:
        log(f"\n[PACKAGE] Installing {label} ...\n")
        if runtime == "node":
            cmd = ["npm", "install", label]
            res = subprocess.run(cmd, cwd=str(extract_dir), env=safe_project_base_env(extract_dir), capture_output=True, text=True)
        else:
            res = pip_run([label], cwd=str(extract_dir), python_executable=project_python_executable(extract_dir, create=True))
        if res.returncode != 0:
            log((res.stderr or res.stdout or "")[-1500:] + f"\n[PACKAGE] FAILED: {label}\n")
            return
        if runtime != "node":
            req_file = extract_dir / "requirements.txt"
            lines = req_file.read_text().splitlines() if req_file.exists() else []
            lines = [l for l in lines if not re.match(rf"^{re.escape(pkg_name)}(==|$)", l.strip(), re.I)]
            lines.append(label)
            req_file.write_text("\n".join(lines) + "\n")
        log(f"[PACKAGE] DONE: {label} installed successfully\n")
    except Exception as e:
        log(f"[PACKAGE] ERROR: {label}: {e}\n")

@app.route("/server/<name>/packages/install", methods=["POST"])
@login_required
def install_package(name):
    data = load_data()
    cfg = data["servers"].get(name)
    if not cfg or cfg.get("owner") != session["username"]:
        return jsonify({"success": False, "error": "Access denied"}), 403

    payload = request.get_json() or {}
    pkg_name = payload.get("name", "").strip()
    version = payload.get("version", "").strip()

    if not pkg_name or not PKG_RE.match(pkg_name) or (version and not PKG_RE.match(version)):
        return jsonify({"success": False, "error": "Invalid package name"}), 400

    runtime = cfg.get("runtime", "python")
    if runtime not in {"python", "node"}:
        return jsonify({"success": False, "error": "For this runtime, add dependencies to its native manifest and upload the updated project."}), 400
    (SERVERS_DIR / name / "extracted").mkdir(parents=True, exist_ok=True)
    threading.Thread(target=_run_install, args=(name, runtime, pkg_name, version), daemon=True).start()
    return jsonify({"success": True, "message": f"Installing {pkg_name}... check LOGS"})

@app.route("/server/<name>/file/delete", methods=["POST"])
@login_required
def delete_file(name):
    data = load_data()
    cfg = data["servers"].get(name)
    if not cfg or cfg.get("owner") != session["username"]:
        return jsonify({"success": False, "error": "Access denied"}), 403
    rel = (request.get_json() or {}).get("filename", "").strip()
    base = (SERVERS_DIR / name / "extracted").resolve()
    target = (base / rel).resolve()
    if not rel or base not in target.parents or not target.exists():
        return jsonify({"success": False, "error": "Not found"}), 404
    if target.is_dir():
        shutil.rmtree(target, ignore_errors=True)
    else:
        target.unlink()
    return jsonify({"success": True})



# ==================== ADVANCED FILE WORKSPACE ====================
MAX_EDIT_BYTES = 2 * 1024 * 1024
HISTORY_LIMIT = 30

def _owned_project(name):
    data = load_data()
    cfg = data.get("servers", {}).get(name)
    if not cfg:
        return None, None, (jsonify({"success": False, "error": "Server not found"}), 404)
    if cfg.get("owner") != session.get("username"):
        return None, None, (jsonify({"success": False, "error": "Access denied"}), 403)
    base = (SERVERS_DIR / name / "extracted").resolve()
    base.mkdir(parents=True, exist_ok=True)
    return cfg, base, None

def _safe_project_path(base, rel, allow_root=False):
    rel = str(rel or "").replace("\\\\", "/").strip()
    if not rel:
        return base if allow_root else None
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if any(p == ".." or "\x00" in p for p in parts):
        return None
    target = base.joinpath(*parts).resolve()
    if target != base and base not in target.parents:
        return None
    # Reject symlinks, including symlinks in existing parent components.
    cur = base
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            return None
    return target

def _meta_dir(name):
    p = SERVERS_DIR / name / ".bodi_meta"
    p.mkdir(parents=True, exist_ok=True)
    return p

def _record_file_history(name, base, target):
    if not target.exists() or not target.is_file():
        return
    rel = target.relative_to(base).as_posix()
    if target.stat().st_size > MAX_EDIT_BYTES:
        return
    history = _meta_dir(name) / "history"
    history.mkdir(exist_ok=True)
    entries = sorted(history.glob("*.json"))
    record = {"path": rel, "content": base64.b64encode(target.read_bytes()).decode("ascii"),
              "created": datetime.now(timezone.utc).isoformat()}
    (history / f"{int(time.time()*1000)}_{uuid.uuid4().hex}.json").write_text(
        json.dumps(record), encoding="utf-8")
    entries = sorted(history.glob("*.json"), key=lambda p:p.stat().st_mtime)
    for old in entries[:-HISTORY_LIMIT]:
        old.unlink(missing_ok=True)

@app.route("/server/<name>/workspace/tree")
@login_required
def workspace_tree(name):
    cfg, base, err = _owned_project(name)
    if err: return err
    rel = request.args.get("path", "")
    folder = _safe_project_path(base, rel, allow_root=True)
    if folder is None or not folder.is_dir():
        return jsonify({"success":False,"error":"Folder not found"}),404
    items=[]
    try:
        for p in sorted(folder.iterdir(), key=lambda x:(not x.is_dir(),x.name.lower())):
            if p.is_symlink(): continue
            items.append({"name":p.name,"path":p.relative_to(base).as_posix(),
                          "type":"dir" if p.is_dir() else "file",
                          "size":p.stat().st_size if p.is_file() else 0})
    except OSError as exc:
        return jsonify({"success":False,"error":str(exc)}),400
    return jsonify({"success":True,"path":rel,"items":items})

@app.route("/server/<name>/workspace/read", methods=["POST"])
@login_required
def workspace_read(name):
    cfg, base, err = _owned_project(name)
    if err: return err
    rel=(request.get_json(silent=True) or {}).get("path","")
    target=_safe_project_path(base,rel)
    if target is None or not target.is_file(): return jsonify({"success":False,"error":"File not found"}),404
    try:
        if target.stat().st_size > MAX_EDIT_BYTES: return jsonify({"success":False,"error":"File is larger than 2 MB and cannot be opened in the editor."}),413
        raw=target.read_bytes()
        content=raw.decode("utf-8")
    except UnicodeDecodeError: return jsonify({"success":False,"error":"Binary file cannot be edited as text."}),415
    except OSError as exc: return jsonify({"success":False,"error":str(exc)}),400
    return jsonify({"success":True,"path":rel,"content":content})

@app.route("/server/<name>/workspace/write", methods=["POST"])
@login_required
def workspace_write(name):
    cfg, base, err = _owned_project(name)
    if err: return err
    payload=request.get_json(silent=True) or {}
    rel=payload.get("path","")
    content=payload.get("content","")
    target=_safe_project_path(base,rel)
    if target is None or not isinstance(content,str) or not rel:
        return jsonify({"success":False,"error":"Invalid file path or content"}),400
    encoded=content.encode("utf-8")
    if len(encoded)>MAX_EDIT_BYTES: return jsonify({"success":False,"error":"Maximum editable file size is 2 MB."}),413
    try:
        if target.exists() and not target.is_file(): return jsonify({"success":False,"error":"Path is not a file"}),400
        _record_file_history(name,base,target)
        target.parent.mkdir(parents=True,exist_ok=True)
        temp=target.with_name("."+target.name+"."+uuid.uuid4().hex+".tmp")
        temp.write_bytes(encoded)
        os.replace(temp,target)
    except OSError as exc: return jsonify({"success":False,"error":str(exc)}),500
    return jsonify({"success":True,"message":"Saved","bytes":len(encoded)})

@app.route("/server/<name>/workspace/create", methods=["POST"])
@login_required
def workspace_create(name):
    cfg, base, err = _owned_project(name)
    if err: return err
    payload=request.get_json(silent=True) or {}
    rel=payload.get("path","")
    kind=payload.get("type","file")
    target=_safe_project_path(base,rel)
    if target is None or not rel or target.exists() or kind not in ("file","dir"):
        return jsonify({"success":False,"error":"Invalid path or item already exists"}),400
    try:
        target.parent.mkdir(parents=True,exist_ok=True)
        if kind=="dir": target.mkdir()
        else: target.write_text("",encoding="utf-8")
    except OSError as exc: return jsonify({"success":False,"error":str(exc)}),400
    return jsonify({"success":True})

@app.route("/server/<name>/workspace/delete", methods=["POST"])
@login_required
def workspace_delete(name):
    cfg, base, err = _owned_project(name)
    if err: return err
    rel=(request.get_json(silent=True) or {}).get("path","")
    target=_safe_project_path(base,rel)
    if target is None or target==base or not target.exists(): return jsonify({"success":False,"error":"Item not found"}),404
    if target.is_dir():
        # Record regular files individually before directory removal.
        for child in target.rglob("*"):
            if child.is_file() and not child.is_symlink(): _record_file_history(name,base,child)
        shutil.rmtree(target)
    else:
        _record_file_history(name,base,target)
        target.unlink()
    return jsonify({"success":True})

@app.route("/server/<name>/workspace/search", methods=["POST"])
@login_required
def workspace_search(name):
    cfg, base, err = _owned_project(name)
    if err: return err
    query=(request.get_json(silent=True) or {}).get("query","").strip()
    if not query: return jsonify({"success":False,"error":"Enter search text"}),400
    results=[]
    for p in base.rglob("*"):
        if len(results)>=200: break
        if not p.is_file() or p.is_symlink() or p.stat().st_size>MAX_EDIT_BYTES: continue
        try:
            for line_no,line in enumerate(p.read_text(encoding="utf-8").splitlines(),1):
                if query.casefold() in line.casefold():
                    results.append({"path":p.relative_to(base).as_posix(),"line":line_no,"text":line[:300]})
                    if len(results)>=200: break
        except (UnicodeDecodeError,OSError): continue
    return jsonify({"success":True,"results":results})

@app.route("/server/<name>/workspace/history")
@login_required
def workspace_history(name):
    cfg, base, err = _owned_project(name)
    if err: return err
    rel=request.args.get("path","")
    folder=_meta_dir(name)/"history"
    items=[]
    for p in sorted(folder.glob("*.json"),key=lambda x:x.stat().st_mtime,reverse=True):
        try:
            rec=json.loads(p.read_text(encoding="utf-8"))
            if rec.get("path")==rel:
                items.append({"id":p.stem,"created":rec.get("created","")})
        except Exception: continue
    return jsonify({"success":True,"items":items[:HISTORY_LIMIT]})

@app.route("/server/<name>/workspace/history/restore", methods=["POST"])
@login_required
def workspace_restore_history(name):
    cfg, base, err = _owned_project(name)
    if err: return err
    payload=request.get_json(silent=True) or {}
    hid=str(payload.get("id",""))
    if not re.fullmatch(r"[0-9]+_[a-f0-9]{32}",hid): return jsonify({"success":False,"error":"Invalid history entry"}),400
    hp=_meta_dir(name)/"history"/(hid+".json")
    if not hp.is_file(): return jsonify({"success":False,"error":"History entry not found"}),404
    try:
        rec=json.loads(hp.read_text(encoding="utf-8"))
        target=_safe_project_path(base,rec.get("path",""))
        content=base64.b64decode(rec.get("content",""),validate=True)
        if target is None or len(content)>MAX_EDIT_BYTES: raise ValueError("Invalid history data")
        _record_file_history(name,base,target)
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(content)
    except Exception as exc: return jsonify({"success":False,"error":str(exc)}),400
    return jsonify({"success":True})

@app.route("/server/<name>/workspace/backup")
@login_required
def workspace_backup(name):
    cfg, base, err = _owned_project(name)
    if err: return err
    import io
    memory=io.BytesIO()
    with zipfile.ZipFile(memory,"w",zipfile.ZIP_DEFLATED) as archive:
        for p in base.rglob("*"):
            if p.is_file() and not p.is_symlink():
                archive.write(p,p.relative_to(base).as_posix())
    from flask import send_file
    memory.seek(0)
    return send_file(memory,mimetype="application/zip",as_attachment=True,
                     download_name=f"{name}-backup-{datetime.now().strftime('%Y%m%d-%H%M%S')}.zip")

@app.route("/server/<name>/workspace/restore", methods=["POST"])
@login_required
def workspace_restore_backup(name):
    cfg, base, err = _owned_project(name)
    if err: return err
    uploaded=request.files.get("backup")
    if not uploaded or not uploaded.filename.lower().endswith(".zip"):
        return jsonify({"success":False,"error":"Choose a ZIP backup"}),400
    import io
    try:
        raw=uploaded.read(100*1024*1024+1)
        if len(raw)>100*1024*1024: return jsonify({"success":False,"error":"Backup exceeds 100 MB"}),413
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            members=archive.infolist()
            if len(members)>5000 or sum(m.file_size for m in members)>500*1024*1024:
                return jsonify({"success":False,"error":"Backup exceeds extraction limits"}),400
            validated=[]
            for member in members:
                parts=[x for x in member.filename.replace("\\\\","/").split("/") if x not in ("",".")]
                mode=(member.external_attr>>16)&0o170000
                if not parts or member.filename.startswith("/") or ".." in parts or mode==0o120000:
                    return jsonify({"success":False,"error":"Unsafe ZIP entry"}),400
                target=_safe_project_path(base,"/".join(parts))
                if target is None: return jsonify({"success":False,"error":"Unsafe backup path"}),400
                validated.append((member,target))
            # Take history snapshots before replacing existing files.
            for _,target in validated:
                if target.is_file(): _record_file_history(name,base,target)
            for member,target in validated:
                if member.is_dir(): target.mkdir(parents=True,exist_ok=True)
                else:
                    target.parent.mkdir(parents=True,exist_ok=True)
                    with archive.open(member) as inp, open(target,"wb") as out_file:
                        shutil.copyfileobj(inp,out_file)
    except (zipfile.BadZipFile,OSError,ValueError,RuntimeError) as exc:
        return jsonify({"success":False,"error":f"Restore failed: {exc}"}),400
    return jsonify({"success":True,"message":"Backup restored"})

@app.route("/server/<name>/workspace/resources")
@login_required
def workspace_resources(name):
    cfg, base, err = _owned_project(name)
    if err: return err
    pid=cfg.get("pid")
    process=None
    try:
        if pid and is_process_alive(pid):
            process=psutil.Process(int(pid))
            cpu=process.cpu_percent(interval=0.1)
            memory=process.memory_info().rss
            threads=process.num_threads()
        else: cpu=0; memory=0; threads=0
        return jsonify({"success":True,"running":bool(process),"cpu_percent":cpu,
                        "memory_bytes":memory,"threads":threads,
                        "host_ram_percent":psutil.virtual_memory().percent,
                        "disk_percent":psutil.disk_usage(str(base)).percent})
    except (psutil.Error,ValueError,OSError) as exc:
        return jsonify({"success":False,"error":str(exc)}),200


@app.route("/server/<name>/packages/remove", methods=["POST"])
@login_required
def remove_package(name):
    data = load_data()
    cfg = data["servers"].get(name)
    if not cfg or cfg.get("owner") != session["username"]:
        return jsonify({"success": False, "error": "Access denied"}), 403

    payload = request.get_json() or {}
    pkg_name = payload.get("name", "").strip()

    if not pkg_name:
        return jsonify({"success": False, "error": "Package name is required"}), 400

    runtime = cfg.get("runtime", "python")
    extract_dir = SERVERS_DIR / name / "extracted"

    try:
        if runtime == "node":
            cmd = ["npm", "uninstall", pkg_name]
            res = subprocess.run(cmd, cwd=str(extract_dir), env=safe_project_base_env(extract_dir), capture_output=True, text=True)
            if res.returncode != 0:
                return jsonify({"success": False, "error": res.stderr or "Failed to remove NPM package"})
        else:
            req_file = extract_dir / "requirements.txt"
            if req_file.exists():
                lines = req_file.read_text().splitlines()
                lines = [l for l in lines if not l.startswith(pkg_name + "==") and l != pkg_name]
                req_file.write_text("\n".join(lines))

        return jsonify({"success": True, "message": f"Package {pkg_name} removed successfully!"})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
