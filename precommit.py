import re
import sys
from pathlib import Path
from urllib.parse import urlparse, parse_qsl

try:
    import pathspec
except ImportError:
    pathspec = None

# -------- Configuración --------
SUPPRESS_FILE_NAME = ".secretignore"

NAME_PATTERNS = [
    r"password",
    r"passwd",
    r"db[_\-]?password",
    r"db[_\-]?pass",
    r"pwd",
    r"pass",
    r"clave",
    r"api[_\-]?key",
    r"apikey",
    r"token",
    r"secret",
    r"auth",
    r"key",
]

ASSIGN_RE = re.compile(
    rf"""(?ix)
    (                             # nombre de variable sospechosa
        (?:{'|'.join(NAME_PATTERNS)})
    )
    \s*
    (?:[:=]\s*|["']\s*:\s*)
    (["']?)
    ([^\s"']{{3,}})
    \2?
    """,
    re.MULTILINE,
)

URL_SECRET_RE = re.compile(
    r"""(?ix)
    (https?://[^\s'"]+?(?:\?|&)(?:token|api[_\-]?key|key|auth|secret)=([^&\s'"]+))
    """
)

ENV_RE = re.compile(
    rf"""(?ix)
    ^\s*
    (?:export\s+)?                 
    (?:{'|'.join(NAME_PATTERNS)})  
    \s*=\s*
    (["']?)([^\s"']{{3,}})\1
    \s*$
    """,
    re.MULTILINE,
)

# -------- Utilidades --------
def _normalize_id(s: str) -> str:
    # lower + strip + colapsar whitespace interno (maneja CRLF y tabs)
    return " ".join(s.strip().lower().split())

def _basefile(p: Path) -> str:
    return p.name.replace(".", "_").lower()

def _norm_var(name: str) -> str:
    return name.strip().lower().replace("-", "_")

def fingerprint_assign_env_readable(file_path: Path, var_name: str) -> str:
    return f"{_basefile(file_path)}_{_norm_var(var_name)}"

def _canonicalize_url_for_param(url: str) -> str:
    params = dict(parse_qsl(urlparse(url).query, keep_blank_values=True))
    sus_names = {"token", "api_key", "apikey", "key", "auth", "secret"}
    for k in params.keys():
        nk = _norm_var(k)
        if nk in sus_names:
            return nk
    return "secret"

def fingerprint_url_readable(file_path: Path, url: str) -> str:
    return f"{_basefile(file_path)}_url_{_canonicalize_url_for_param(url)}"

def looks_like_env_file(file_path: Path) -> bool:
    # Consideramos archivos .env, .env.*, y sin extensión con 'env' en el nombre.
    name = file_path.name.lower()
    return (
        name.startswith(".env")
        or name.endswith(".env")
        or ".env" in name
        or (file_path.suffix == "" and "env" in name)
    )

def find_repo_root(start: Path) -> Path:
    cur = start.resolve()
    for parent in [cur] + list(cur.parents):
        if (parent / ".git").exists():
            return parent
    # fallback: si no hay .git, usar el primer ancestro con .gitignore
    for parent in [cur] + list(cur.parents):
        if (parent / ".gitignore").exists():
            return parent
    return Path.cwd()

def load_gitignore_spec(repo_root: Path):
    if pathspec is None:
        print("[INFO] pathspec no está instalado. No se aplicará filtrado por .gitignore.", file=sys.stderr)
        return None
    gi_path = repo_root / ".gitignore"
    if not gi_path.is_file():
        print(f"[INFO] No se encontró .gitignore en {repo_root}.", file=sys.stderr)
        return None
    try:
        patterns = gi_path.read_text(encoding="utf-8").splitlines()
        spec = pathspec.PathSpec.from_lines("gitwildmatch", patterns)
        return spec
    except Exception as e:
        print(f"[WARN] Error leyendo .gitignore: {e}", file=sys.stderr)
        return None

def is_path_ignored_by_git(rel_path: Path, spec) -> bool:
    if spec is None:
        return False
    try:
        return spec.match_file(rel_path.as_posix())
    except Exception:
        return False

def load_suppress_set(repo_root: Path):
    sup_path = repo_root / SUPPRESS_FILE_NAME
    suppressed = set()
    if not sup_path.is_file():
        print(f"[INFO] No se encontró {SUPPRESS_FILE_NAME} en {repo_root}", file=sys.stderr)
        return suppressed
    try:
        for raw in sup_path.read_text(encoding="utf-8").splitlines():
            norm = _normalize_id(raw)
            if not norm or norm.startswith("#"):
                continue
            suppressed.add(norm)
    except Exception as e:
        print(f"[WARN] Error leyendo {SUPPRESS_FILE_NAME}: {e}", file=sys.stderr)
    return suppressed

def append_suppress_ids(repo_root: Path, ids):
    sup_path = repo_root / SUPPRESS_FILE_NAME
    sup_path.touch(exist_ok=True)
    current = load_suppress_set(repo_root)
    normalized = [_normalize_id(h) for h in ids]
    new = [h for h in normalized if h and h not in current]
    if not new:
        return 0
    with sup_path.open("a", encoding="utf-8") as f:
        for h in new:
            f.write(h + "\n")
    return len(new)

# -------- Escaneo --------
def scan_text(text: str, file_path: Path, restrict_env_to_env_files: bool = True):
    findings = []

    # Asignaciones sospechosas
    for m in ASSIGN_RE.finditer(text):
        name = m.group(1)
        value = m.group(3)
        if value.lower() in {"true", "false", "none", "null"}:
            continue
        fid = fingerprint_assign_env_readable(file_path, name)
        findings.append((str(file_path), f"{name} = {value[:8]}...", fid))

    # URLs con secretos
    for m in URL_SECRET_RE.finditer(text):
        full_url = m.group(1)
        fid = fingerprint_url_readable(file_path, full_url)
        findings.append((str(file_path), f"URL con secreto: {full_url[:60]}...", fid))

    # Variables estilo .env (opcionalmente solo en archivos que parecen .env)
    if not restrict_env_to_env_files or looks_like_env_file(file_path):
        for m in ENV_RE.finditer(text):
            line = m.group(0)
            var_name = line.split("=")[0].strip()
            if var_name.lower().startswith("export "):
                var_name = var_name[7:].strip()
            val = m.group(2)
            fid = fingerprint_assign_env_readable(file_path, var_name)
            findings.append((str(file_path), f"ENV sospechoso: {var_name} = {val[:8]}...", fid))

    return findings

# -------- CLI --------
def parse_args(argv):
    """
    Flags:
      --ignore ID [ID ...]         añade IDs a .secretignore y termina
      --ignore-file PATH           añade IDs desde archivo (uno por línea)
      --debug                      modo depuración: imprime root, suppress y filtrado
      --env-in-all-files           aplica detección ENV también en archivos de código (no solo .env)
    Retorna (args, files)
    """
    ignore_ids = []
    ignore_file = None
    debug = False
    env_in_all_files = False
    files = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--ignore":
            j = i + 1
            while j < len(argv) and not argv[j].startswith("--"):
                ignore_ids.append(argv[j])
                j += 1
            i = j
        elif a == "--ignore-file":
            if i + 1 < len(argv):
                ignore_file = argv[i + 1]
                i += 2
            else:
                print("--ignore-file requiere una ruta", file=sys.stderr)
                sys.exit(2)
        elif a == "--debug":
            debug = True
            i += 1
        elif a == "--env-in-all-files":
            env_in_all_files = True
            i += 1
        else:
            files.append(a)
            i += 1
    return {
        "ignore_ids": ignore_ids,
        "ignore_file": ignore_file,
        "debug": debug,
        "env_in_all_files": env_in_all_files,
    }, files

def main(argv):
    args, files = parse_args(argv)

    if not files and not (args["ignore_ids"] or args["ignore_file"]):
        print("Sin archivos para analizar (configura pass_filenames: true).", file=sys.stderr)
        return 0

    # Raíz del repo y .gitignore
    ref_path = Path(files[0]) if files else Path.cwd()
    repo_root = find_repo_root(ref_path if ref_path.exists() else Path.cwd())
    spec = load_gitignore_spec(repo_root)

    # Añadir supresiones y salir
    add_ids = list(args["ignore_ids"])
    if args["ignore_file"]:
        try:
            extra = Path(args["ignore_file"]).read_text(encoding="utf-8").splitlines()
            add_ids.extend([x for x in extra if x.strip() and not x.strip().startswith("#")])
        except Exception as e:
            print(f"[WARN] No se pudo leer --ignore-file: {e}", file=sys.stderr)
    if add_ids:
        added = append_suppress_ids(repo_root, add_ids)
        print(f"Añadidas {added} supresiones a {SUPPRESS_FILE_NAME} en {repo_root}", file=sys.stderr)
        return 0

    suppressed = load_suppress_set(repo_root)

    if args["debug"]:
        print(f"[DEBUG] Repo root: {repo_root}", file=sys.stderr)
        print(f"[DEBUG] .secretignore path: {(repo_root / SUPPRESS_FILE_NAME)}", file=sys.stderr)
        print(f"[DEBUG] Suprimidos cargados ({len(suppressed)}): {sorted(suppressed)}", file=sys.stderr)
        if spec is None:
            print("[DEBUG] .gitignore NO se está aplicando (instala pathspec para habilitarlo).", file=sys.stderr)
        else:
            print("[DEBUG] .gitignore cargado y aplicado.", file=sys.stderr)

    suspicious = []
    for pth in files:
        try:
            path = Path(pth)
            if not path.is_file():
                continue
            # ignorar por .gitignore
            try:
                rel = path.resolve().relative_to(repo_root.resolve())
            except Exception:
                if args["debug"]:
                    print(f"[DEBUG] Saltando archivo fuera del repo: {path}", file=sys.stderr)
                continue
            if is_path_ignored_by_git(rel, spec):
                if args["debug"]:
                    print(f"[DEBUG] Ignorado por .gitignore: {rel}", file=sys.stderr)
                continue

            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except Exception as e:
                if args["debug"]:
                    print(f"[DEBUG] No se pudo leer {path}: {e}", file=sys.stderr)
                continue

            findings = scan_text(text, path, restrict_env_to_env_files=not args["env_in_all_files"])

            # Evitar duplicados de ID en un mismo archivo
            seen_ids = set()

            for fpath, msg, fid in findings:
                nf = _normalize_id(fid)
                if nf in suppressed:
                    if args["debug"]:
                        print(f"[DEBUG] Suprimido (por .secretignore): {nf} ({fpath})", file=sys.stderr)
                    continue
                if nf in seen_ids:
                    if args["debug"]:
                        print(f"[DEBUG] Duplicado suprimido (mismo ID): {nf} ({fpath})", file=sys.stderr)
                    continue
                seen_ids.add(nf)
                suspicious.append((fpath, msg, nf))
        except Exception as e:
            print(f"[WARN] Error analizando {pth}: {e}", file=sys.stderr)

    if suspicious:
        print("Posibles secretos detectados:", file=sys.stderr)
        for fpath, msg, fid in suspicious[:50]:
            print(f" - {fpath}: {msg}  [id:{fid}]", file=sys.stderr)
        if len(suspicious) > 50:
            print(f" ... y {len(suspicious)-50} más", file=sys.stderr)
        print("\nPara marcar falsos positivos, ejecute:", file=sys.stderr)
        if len(suspicious) <= 50:
            ids = " ".join(fid for _, _, fid in suspicious)
            print(f"  python {Path(sys.argv[0]).name} --ignore {ids}", file=sys.stderr)
        return 1

    print("Sin hallazgos de secretos.", file=sys.stderr)
    return 0

if __name__ == "__main__":
    bad = main(sys.argv[1:])
    sys.exit(1 if bad else 0)
