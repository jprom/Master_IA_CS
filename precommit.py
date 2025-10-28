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

# Construye un regex para detectar asignaciones o usos sospechosos
ASSIGN_RE = re.compile(
    rf"""(?ix)
    (                             # grupo 1: nombre de variable o campo
        (?:{'|'.join(NAME_PATTERNS)})
    )
    \s*                           # espacios
    (?:[:=]\s*|["']\s*:\s*)       # separador tipo =, :, o json "key":
    (["']?)                       # posible comilla de apertura
    ([^\s"']{{3,}})               # valor (al menos 3 chars no espacio/quote)
    \2?                           # posible cierre de comilla
    """,
    re.MULTILINE,
)

URL_SECRET_RE = re.compile(
    r"""(?ix)
    (https?://[^\s'"]+?(?:\?|&)(?:token|api[_\-]?key|key|auth|secret)=([^&\s'"]+))
    """
)

# También detecta export/set/env estilo .env
ENV_RE = re.compile(
    rf"""(?ix)
    ^\s*
    (?:export\s+)?                 # export opcional
    (?:{'|'.join(NAME_PATTERNS)})  # nombre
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

# Lista estática de IDs a suprimir siempre (además de .secretignore)
SUPPRESSED_IDS_STATIC = [
    # "abcd1234ef567890",  # ejemplo
]

def load_suppress_set(repo_root: Path):
    """Carga hashes suprimidos desde .secretignore (un hash por línea)."""
    sup_path = repo_root / SUPPRESS_FILE_NAME
    suppressed = set(SUPPRESSED_IDS_STATIC)  # base: estáticos en el script
    if not sup_path.is_file():
        return suppressed
    try:
        for line in sup_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            suppressed.add(line)
    except Exception:
        pass
    return suppressed

def append_suppress_hashes(repo_root: Path, hashes):
    """Agrega hashes a .secretignore, evitando duplicados."""
    sup_path = repo_root / SUPPRESS_FILE_NAME
    sup_path.touch(exist_ok=True)
    current = load_suppress_set(repo_root)
    new = [h for h in hashes if h not in current]
    if not new:
        return 0
    with sup_path.open("a", encoding="utf-8") as f:
        for h in new:
            f.write(h + "\n")
    return len(new)

# ---------- Huellas ESTABLES ----------

def _stable_relpath(repo_root: Path, file_path: Path) -> str:
    try:
        return file_path.resolve().relative_to(repo_root.resolve()).as_posix()
    except Exception:
        return file_path.as_posix()

def _hash16(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()[:16]

def fingerprint_assign(repo_root: Path, file_path: Path, var_name: str) -> str:
    rel = _stable_relpath(repo_root, file_path)
    key = f"assign|{rel}|{var_name.strip().lower()}"
    return _hash16(key)

def fingerprint_env(repo_root: Path, file_path: Path, var_name: str) -> str:
    rel = _stable_relpath(repo_root, file_path)
    key = f"env|{rel}|{var_name.strip().lower()}"
    return _hash16(key)

def _canonicalize_url_for_fp(url: str):
    """
    Retorna (base_url_sin_query, nombre_parametro_sospechoso_normalizado)
    No incluye el valor del secreto.
    """
    parsed = urlparse(url)
    base_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    sus_names = ["token", "api_key", "apikey", "key", "auth", "secret"]
    sus_param = ""
    for k in params.keys():
        norm = k.lower().replace("-", "_")
        if norm in sus_names:
            sus_param = norm
            break
    return base_url, sus_param

def fingerprint_url(repo_root: Path, file_path: Path, url: str) -> str:
    rel = _stable_relpath(repo_root, file_path)
    base_url, sus_param = _canonicalize_url_for_fp(url)
    key = f"url|{rel}|{base_url.lower()}|{sus_param}"
    return _hash16(key)

def scan_text(text, path, repo_root: Path):
    findings = []
    p = Path(path)

    # Asignaciones sospechosas (no uses el valor para el ID)
    for m in ASSIGN_RE.finditer(text):
        name = m.group(1)
        value = m.group(3)
        if value.lower() in {"true", "false", "none", "null"}:
            continue
        fid = fingerprint_assign(repo_root, p, name)
        # Mensaje informativo sin incluir el valor completo
        snippet = f"{name} = {value[:8]}..."
        findings.append((path, snippet, fid))

    # URLs con secretos
    for m in URL_SECRET_RE.finditer(text):
        full_url = m.group(1)
        fid = fingerprint_url(repo_root, p, full_url)
        url_part = full_url[:60] + "..."
        findings.append((path, f"URL con secreto: {url_part}", fid))

    # Variables de entorno estilo .env
    for m in ENV_RE.finditer(text):
        line = m.group(0)
        var_name = line.split("=")[0].strip()
        # limpia posible 'export ' inicial
        if var_name.lower().startswith("export "):
            var_name = var_name[7:].strip()
        fid = fingerprint_env(repo_root, p, var_name)
        val = m.group(2)
        snippet = f"{var_name} = {val[:8]}..."
        findings.append((path, f"ENV sospechoso: {snippet}", fid))

    return findings

def parse_args(argv):
    """
    Flags:
      --ignore HASH [HASH ...]     añade hashes a .secretignore y sale con 0
      --ignore-file PATH           lee hashes (uno por línea) y los añade
    Retorna (args, files) donde files son los paths a analizar.
    """
    ignore_hashes = []
    ignore_file = None
    files = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--ignore":
            j = i + 1
            while j < len(argv) and not argv[j].startswith("--"):
                ignore_hashes.append(argv[j])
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
        else:
            files.append(a)
            i += 1
    return {"ignore_hashes": ignore_hashes, "ignore_file": ignore_file}, files

def main(argv):
    args, files = parse_args(argv)

    if not files and not (args["ignore_hashes"] or args["ignore_file"]):
        print("Sin archivos para analizar (pass_filenames: true recomendado).", file=sys.stderr)
        return 0

    # Determina raíz del repo
    ref_path = Path(files[0]) if files else Path.cwd()
    repo_root = find_repo_root(ref_path if ref_path.exists() else Path.cwd())

    # Modo añadir supresiones y salir
    add_hashes = list(args["ignore_hashes"])
    if args["ignore_file"]:
        try:
            extra = Path(args["ignore_file"]).read_text(encoding="utf-8").splitlines()
            add_hashes.extend([h.strip() for h in extra if h.strip() and not h.strip().startswith("#")])
        except Exception as e:
            print(f"[WARN] No se pudo leer --ignore-file: {e}", file=sys.stderr)
    if add_hashes:
        added = append_suppress_hashes(repo_root, add_hashes)
        print(f"Añadidas {added} supresiones a {SUPPRESS_FILE_NAME} en {repo_root}", file=sys.stderr)
        return 0

    is_ignored = load_gitignore_spec(repo_root)
    suppressed = load_suppress_set(repo_root)

    suspicious = []
    for p in files:
        try:
            path = Path(p)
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
                if fid in suppressed:
                    continue
                suspicious.append((fpath, msg, fid))
        except Exception as e:
            print(f"[WARN] Error analizando {p}: {e}", file=sys.stderr)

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
