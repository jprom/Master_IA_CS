import re
import sys
import hashlib
from pathlib import Path
from urllib.parse import urlparse, parse_qsl, urlunparse

try:
    import pathspec
except ImportError:
    pathspec = None

# Patrones de nombres y asignaciones sospechosas
NAME_PATTERNS = [
    r"password",
    r"passwd",
    r"pwd",
    r"pass",
    r"clave",
    r"api[_\-]?key",
    r"apikey",
    r"api",
    r"token",
    r"secret",
    r"auth",
    r"key",
]

# Regex para detectar asignaciones sospechosas
ASSIGN_RE = re.compile(
    rf"""(?ix)
    (                             # grupo 1: nombre de variable o campo
        (?:{'|'.join(NAME_PATTERNS)})
    )
    \s*
    (?:[:=]\s*|["']\s*:\s*)       # =, :, o json-like
    (["']?)
    ([^\s"']{{3,}})
    \2?
    """,
    re.MULTILINE,
)

# URLs con parámetros sospechosos
URL_SECRET_RE = re.compile(
    r"""(?ix)
    (https?://[^\s'"]+?(?:\?|&)(?:token|api[_\-]?key|key|auth|secret)=([^&\s'"]+))
    """
)

# Variables estilo .env o export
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

def load_gitignore_spec(repo_root: Path):
    if pathspec is None:
        return lambda p: False
    gi_path = repo_root / ".gitignore"
    if not gi_path.is_file():
        return lambda p: False
    try:
        patterns = gi_path.read_text(encoding="utf-8").splitlines()
        spec = pathspec.PathSpec.from_lines("gitwildmatch", patterns)
    except Exception:
        return lambda p: False
    def is_ignored(p: Path) -> bool:
        try:
            rel = p.resolve().relative_to(repo_root.resolve())
        except Exception:
            return False
        return spec.match_file(rel.as_posix())
    return is_ignored

def find_repo_root(start: Path) -> Path:
    cur = start.resolve()
    for parent in [cur] + list(cur.parents):
        if (parent / ".git").exists() or (parent / ".gitignore").exists():
            return parent
    return Path.cwd()

# ---------- Gestión de falsos positivos ----------
SUPPRESS_FILE_NAME = ".secretignore"

# Lista estática opcional
SUPPRESSED_IDS_STATIC = [
    # "ejemplo_id_estatico",
]

def _normalize_id(s: str) -> str:
    # normaliza IDs para evitar fallos por espacios/CRLF/caso
    return " ".join(s.strip().lower().split())

def load_suppress_set(repo_root: Path):
    sup_path = repo_root / SUPPRESS_FILE_NAME
    suppressed = set(_normalize_id(x) for x in SUPPRESSED_IDS_STATIC)
    if not sup_path.is_file():
        print(f"[INFO] No se encontró {SUPPRESS_FILE_NAME} en {repo_root}", file=sys.stderr)
        return suppressed
    try:
        content = sup_path.read_text(encoding="utf-8")
        for raw in content.splitlines():
            line = _normalize_id(raw)
            if not line or line.startswith("#"):
                continue
            suppressed.add(line)
    except Exception as e:
        print(f"[WARN] Error leyendo {SUPPRESS_FILE_NAME}: {e}", file=sys.stderr)
    return suppressed

def append_suppress_hashes(repo_root: Path, hashes):
    sup_path = repo_root / SUPPRESS_FILE_NAME
    sup_path.touch(exist_ok=True)
    current = load_suppress_set(repo_root)
    normalized = [_normalize_id(h) for h in hashes]
    new = [h for h in normalized if h and h not in current]
    if not new:
        return 0
    with sup_path.open("a", encoding="utf-8") as f:
        for h in new:
            f.write(h + "\n")
    return len(new)

# ---------- IDs legibles y ULTRA ESTABLES ----------

def _basefile(p: Path) -> str:
    # nombre de archivo base sin puntos, minúsculas
    return p.name.replace(".", "_").lower()

def _norm_var(name: str) -> str:
    return name.strip().lower().replace("-", "_")

def fingerprint_assign_env_readable(file_path: Path, var_name: str) -> str:
    # id: <basefile>_<var>
    return f"{_basefile(file_path)}_{_norm_var(var_name)}"

def _canonicalize_url_for_param(url: str) -> str:
    parsed = urlparse(url)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    sus_names = {"token", "api_key", "apikey", "key", "auth", "secret"}
    for k in params.keys():
        if _norm_var(k) in sus_names:
            return _norm_var(k)
    return "secret"

def fingerprint_url_readable(file_path: Path, url: str) -> str:
    # id: <basefile>_url_<param>
    param = _canonicalize_url_for_param(url)
    return f"{_basefile(file_path)}_url_{param}"

# ---------- Escaneo ----------

def scan_text(text, path, repo_root: Path):
    findings = []
    p = Path(path)

    # Asignaciones
    for m in ASSIGN_RE.finditer(text):
        name = m.group(1)
        value = m.group(3)
        if value.lower() in {"true", "false", "none", "null"}:
            continue
        fid = fingerprint_assign_env_readable(p, name)
        snippet = f"{name} = {value[:8]}..."
        findings.append((path, snippet, fid))

    # URLs con secretos
    for m in URL_SECRET_RE.finditer(text):
        full_url = m.group(1)
        fid = fingerprint_url_readable(p, full_url)
        url_part = full_url[:60] + "..."
        findings.append((path, f"URL con secreto: {url_part}", fid))

    # Variables de entorno estilo .env
    for m in ENV_RE.finditer(text):
        line = m.group(0)
        var_name = line.split("=")[0].strip()
        if var_name.lower().startswith("export "):
            var_name = var_name[7:].strip()
        val = m.group(2)
        fid = fingerprint_assign_env_readable(p, var_name)
        snippet = f"{var_name} = {val[:8]}..."
        findings.append((path, f"ENV sospechoso: {snippet}", fid))

    return findings

# ---------- CLI ----------

def parse_args(argv):
    """
    Flags:
      --ignore ID [ID ...]         añade IDs a .secretignore y sale con 0
      --ignore-file PATH           lee IDs (uno por línea) y los añade
      --debug-suppress             imprime repo root y los IDs suprimidos cargados
    Retorna (args, files) donde files son los paths a analizar.
    """
    ignore_ids = []
    ignore_file = None
    debug_suppress = False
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
            continue
        elif a == "--ignore-file":
            if i + 1 < len(argv):
                ignore_file = argv[i + 1]
                i += 2
                continue
            else:
                print("--ignore-file requiere una ruta", file=sys.stderr)
                sys.exit(2)
        elif a == "--debug-suppress":
            debug_suppress = True
            i += 1
            continue
        else:
            files.append(a)
            i += 1
    return {"ignore_hashes": ignore_ids, "ignore_file": ignore_file, "debug_suppress": debug_suppress}, files

def main(argv):
    args, files = parse_args(argv)

    if not files and not (args["ignore_hashes"] or args["ignore_file"]):
        print("Sin archivos para analizar (pass_filenames: true recomendado).", file=sys.stderr)
        return 0

    # Determina raíz del repo a partir del primer archivo
    ref_path = Path(files[0]) if files else Path.cwd()
    repo_root = find_repo_root(ref_path if ref_path.exists() else Path.cwd())

    # Modo añadir supresiones y salir
    add_ids = list(args["ignore_hashes"])
    if args["ignore_file"]:
        try:
            extra = Path(args["ignore_file"]).read_text(encoding="utf-8").splitlines()
            add_ids.extend([h for h in extra if h.strip() and not h.strip().startswith("#")])
        except Exception as e:
            print(f"[WARN] No se pudo leer --ignore-file: {e}", file=sys.stderr)
    if add_ids:
        added = append_suppress_hashes(repo_root, add_ids)
        print(f"Añadidas {added} supresiones a {SUPPRESS_FILE_NAME} en {repo_root}", file=sys.stderr)
        return 0

    is_ignored = load_gitignore_spec(repo_root)
    suppressed = load_suppress_set(repo_root)

    if args["debug_suppress"]:
        print(f"[DEBUG] Repo root: {repo_root}", file=sys.stderr)
        print(f"[DEBUG] Suprimidos cargados ({len(suppressed)}): {sorted(suppressed)}", file=sys.stderr)

    suspicious = []
    for pth in files:
        try:
            path = Path(pth)
            if not path.is_file():
                continue
            if is_ignored(path):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            findings = scan_text(text, str(path), repo_root)
            for fpath, msg, fid in findings:
                nf = _normalize_id(fid)
                if nf in suppressed:
                    continue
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
