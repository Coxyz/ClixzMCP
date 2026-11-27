"""Lecteur autonome de l'infrastructure clixz (lecture seule).

Ne dépend pas du paquet ``clixz`` : il relit directement
``/etc/clixz/config.yaml`` puis parcourt ``root_dir`` pour découvrir les
catégories, les services et leur configuration NON sensible
(``service.yaml`` + ``compose.yaml``).

Garde-fous « secrets » :
- les ``.env`` ne sont jamais lus (et, en conteneur, le FS l'interdit déjà) ;
- le résumé de ``compose.yaml`` (``compose``) ne donne que les NOMS des
  variables d'environnement ; le texte brut (``compose_text``, pour
  service_compose) les donne aussi, par décision de l'opérateur : toute valeur
  importante est dans le .env (règle de l'hôte).
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG_PATHS = ("/etc/clixz/config.yaml",)
SERVICE_FILENAME = "service.yaml"
COMPOSE_FILENAME = "compose.yaml"

# Détails reconnus dans service.yaml (alignés sur clixz/meta.py).
_KNOWN_DETAIL_KEYS = {"summary", "features", "ports", "depends_on", "tech", "notes", "links"}

# Montages qui donnent la main sur l'hôte (en plus de tout `*docker.sock`).
_SENSITIVE_SOURCES = {"/", "/proc", "/sys", "/dev", "/etc", "/root", "/home", "/boot",
                      "/run", "/var/run", "/var/lib/docker"}
_SENSITIVE_PREFIXES = ("/proc/", "/sys/", "/etc/", "/root/", "/boot/", "/var/lib/docker/")
# Options de journalisation dont la valeur n'est jamais un secret.
_LOG_OPTIONS = {"max-size", "max-file", "compress", "mode", "max-buffer-size"}
# service_compose : borne de taille, et caractères de contrôle retirés (C0 sauf
# \t et \n, DEL, C1) avant d'atteindre le modèle — \r compris (un CRLF devient LF).
_MAX_COMPOSE_BYTES = 256 * 1024
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


class ClixzReader:
    """Vue lecture seule de l'arborescence des services clixz."""

    def __init__(self, config_path: str | None = None, root_override: str | None = None):
        self.config_path = Path(config_path) if config_path else self._find_config()
        self.raw = self._load_yaml(self.config_path) if self.config_path else {}
        self.root = Path(root_override or self.raw.get("root_dir", "/srv/docker"))
        self.categories_cfg = self.raw.get("categories") or {}
        self.exclude = [str(p) for p in (self.raw.get("exclude") or [])]
        api = self.raw.get("api") or {}
        if isinstance(api, dict) and api.get("manifest"):
            self.manifest_path = Path(str(api["manifest"]))
        else:
            # Depuis clixz 2.2 le manifeste est généré à côté de la config.
            base = self.config_path.parent if self.config_path else Path("/etc/clixz")
            self.manifest_path = base / "manifest.json"

    # ─── config ──────────────────────────────────────────────────────────
    @staticmethod
    def _find_config() -> Path | None:
        for p in DEFAULT_CONFIG_PATHS:
            if Path(p).is_file():
                return Path(p)
        return None

    @staticmethod
    def _load_yaml(path: Path) -> dict:
        try:
            data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            return {}
        return data if isinstance(data, dict) else {}

    # ─── exclusions ──────────────────────────────────────────────────────
    def _rel(self, path: Path) -> str:
        try:
            return path.resolve().relative_to(self.root.resolve()).as_posix()
        except ValueError:
            return path.as_posix()

    def _excluded(self, path: Path) -> bool:
        rel, ab = self._rel(path), path.as_posix()
        for pattern in self.exclude:
            pat = pattern.strip()
            if not pat:
                continue
            if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(ab, pat):
                return True
            if pat.endswith("/"):
                dir_pat = pat.rstrip("/")
                for cand in [path, *path.parents]:
                    if fnmatch.fnmatch(self._rel(cand), dir_pat) or fnmatch.fnmatch(cand.as_posix(), dir_pat):
                        return True
        return False

    # ─── découverte ──────────────────────────────────────────────────────
    def _service_dirs(self, category: str) -> list[Path]:
        cat_dir = self.root / category
        if not cat_dir.is_dir():
            return []
        try:
            entries = sorted(cat_dir.iterdir())
        except OSError:
            # Catégorie illisible (GID manquant côté conteneur) : on la traite
            # comme vide plutôt que de faire échouer tout l'inventaire à cause
            # d'une seule catégorie inaccessible.
            return []
        # Un dossier de service en lien symbolique est ignoré : clixz ne le traite
        # pas comme un service, et il pourrait mener hors de la catégorie.
        return [e for e in entries if e.is_dir() and not e.is_symlink() and not self._excluded(e)]

    def categories(self) -> list[dict]:
        """Catégories présentes sur disque ∩ config, avec leurs services."""
        out: list[dict] = []
        if not self.root.is_dir():
            return out
        for entry in sorted(self.root.iterdir()):
            if not (entry.is_dir() and entry.name in self.categories_cfg and not self._excluded(entry)):
                continue
            svcs = self._service_dirs(entry.name)
            cfg = self.categories_cfg.get(entry.name) or {}
            out.append({
                "name": entry.name,
                "owner": cfg.get("user"),
                "group": cfg.get("group"),
                "service_count": len(svcs),
                "services": [s.name for s in svcs],
            })
        return out

    def list_service_paths(self, category: str | None = None) -> list[tuple[str, str, Path]]:
        # La catégorie vient du MCP : seule une catégorie configurée ouvre un dossier
        # (« .. » ou « /etc » listeraient sinon des dossiers hors de root_dir).
        if category and category not in self.categories_cfg:
            return []
        cats = [category] if category else [c["name"] for c in self.categories()]
        out: list[tuple[str, str, Path]] = []
        for c in cats:
            for p in self._service_dirs(c):
                out.append((c, p.name, p))
        return out

    def resolve(self, name: str) -> tuple[str, str, Path]:
        """Résout ``categorie/service`` ou un nom simple (doit être unique).

        On cherche le nom parmi les services découverts, jamais on ne construit
        un chemin à partir de lui : ``apps/../ia/x`` ou ``/apps/x`` sortiraient
        sinon de la catégorie, voire de root_dir, et service_compose rend le
        fichier tel quel.
        """
        if "/" in name:
            c, s = name.split("/", 1)
            for found in self.list_service_paths(c) if c else []:
                if found[1] == s:
                    return found
            raise ValueError(f"Service introuvable : {name}")
        matches = [t for t in self.list_service_paths() if t[1] == name]
        if not matches:
            raise ValueError(f"Service introuvable : {name}")
        if len(matches) > 1:
            locs = ", ".join(f"{c}/{s}" for c, s, _ in matches)
            raise ValueError(f"Nom ambigu '{name}' (présent dans : {locs}). Utilise 'categorie/service'.")
        return matches[0]

    # ─── service.yaml ────────────────────────────────────────────────────
    def descriptor(self, category: str, service: str, path: Path) -> dict:
        f = path / SERVICE_FILENAME
        if not f.is_file():
            return {
                "key": service, "category": category, "name": service,
                "has_descriptor": False, "public": False, "kind": "infra",
                "container": service, "details": {},
            }
        try:
            raw = yaml.safe_load(f.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            return {"key": service, "category": category, "name": service,
                    "has_descriptor": True, "_descriptor_error": str(exc), "details": {}}
        if not isinstance(raw, dict):
            raw = {}
        url = raw.get("url")
        kind = raw.get("kind") or ("app" if url else "infra")
        details = raw.get("details") if isinstance(raw.get("details"), dict) else {}
        details = {k: v for k, v in (details or {}).items() if k in _KNOWN_DETAIL_KEYS}
        return {
            "key": service,
            "category": category,
            "name": raw.get("name") or service,
            "icon": raw.get("icon"),
            "description": raw.get("description"),
            "public": bool(raw.get("public", False)),
            "kind": kind,
            "container": raw.get("container") or service,
            "url": url,
            "tags": raw.get("tags") or [],
            "details": details,
            "has_descriptor": True,
        }

    # ─── compose.yaml, tel qu'il est écrit ───────────────────────────────
    def compose_text(self, path: Path) -> dict:
        """Le compose.yaml de ``path`` (dossier rendu par ``resolve``), texte exact.

        Rien n'est masqué : par la règle de l'hôte, toute valeur importante est
        dans le .env, que ce conteneur ne peut pas lire. Les erreurs ne portent
        jamais de contenu.
        """
        f = path / COMPOSE_FILENAME
        try:
            st = f.lstat()
        except FileNotFoundError:
            return {"present": False}
        except OSError as exc:
            return {"error": f"compose.yaml illisible : {exc.strerror}"}
        # Un lien n'est pas suivi : il pourrait viser un .env, et un plan
        # remplacerait le lien, pas sa cible.
        if stat.S_ISLNK(st.st_mode):
            return {"error": "compose.yaml est un lien symbolique : refusé"}
        if not stat.S_ISREG(st.st_mode):
            return {"error": "compose.yaml n'est pas un fichier ordinaire"}
        # O_NOFOLLOW et fstat sur le descripteur ouvert : un lien posé entre le
        # lstat et la lecture est refusé, et c'est bien ce fichier-là qu'on mesure.
        try:
            fd = os.open(f, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            return {"error": f"compose.yaml illisible : {exc.strerror}"}
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                return {"error": "compose.yaml n'est pas un fichier ordinaire"}
            if st.st_size > _MAX_COMPOSE_BYTES:
                return {"error": f"compose.yaml fait {st.st_size} octets, plus que {_MAX_COMPOSE_BYTES}"}
            try:
                data = fh.read(_MAX_COMPOSE_BYTES + 1)
            except OSError as exc:
                return {"error": f"compose.yaml illisible : {exc.strerror}"}
        if len(data) > _MAX_COMPOSE_BYTES:
            return {"error": f"compose.yaml fait plus que {_MAX_COMPOSE_BYTES} octets"}
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return {"error": "compose.yaml n'est pas en UTF-8"}
        return {"present": True, "bytes": len(data), "text": _CONTROL.sub("", text)}

    # ─── compose.yaml (résumé non sensible) ──────────────────────────────
    def compose(self, path: Path) -> dict:
        f = path / COMPOSE_FILENAME
        info: dict[str, Any] = {"present": f.is_file()}
        if not f.is_file():
            return info
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            info["_error"] = str(exc)
            return info
        if not isinstance(data, dict):
            return info
        services = data.get("services") or {}
        info["services"] = {
            name: self._compose_service(sdef)
            for name, sdef in services.items()
            if isinstance(sdef, dict)
        }
        info["networks"] = list((data.get("networks") or {}).keys())
        info["named_volumes"] = list((data.get("volumes") or {}).keys())
        return info

    @staticmethod
    def _env_keys(env: Any) -> list[str]:
        """NOMS des variables d'env uniquement — valeurs masquées (secrets possibles)."""
        if isinstance(env, dict):
            return list(env.keys())
        if isinstance(env, list):
            keys = []
            for item in env:
                if isinstance(item, str):
                    keys.append(item.split("=", 1)[0])
            return keys
        return []

    @staticmethod
    def _as_list(val: Any) -> list[str]:
        if val is None:
            return []
        if isinstance(val, list):
            return [str(v) for v in val]
        return [str(val)]

    @staticmethod
    def _depends_on(val: Any) -> list[str]:
        if isinstance(val, dict):
            return list(val.keys())
        if isinstance(val, list):
            return [str(v) for v in val]
        return []

    @staticmethod
    def _build_info(val: Any) -> Any:
        if val is None:
            return None
        if isinstance(val, str):
            return {"context": val}
        if isinstance(val, dict):
            return {k: val.get(k) for k in ("context", "dockerfile", "target") if val.get(k)}
        return None

    @staticmethod
    def _volume(val: Any) -> tuple[str, str] | None:
        """``(source, "source:target[:mode]")`` pour la forme courte comme la longue."""
        if isinstance(val, str):
            return val.split(":", 1)[0], val
        if isinstance(val, dict) and val.get("target"):
            source = str(val.get("source") or "")
            text = f"{source}:{val['target']}" if source else str(val["target"])
            if val.get("read_only"):
                text += ":ro"
            return source, text
        return None

    @staticmethod
    def _sensitive(source: str) -> bool:
        if source.endswith("docker.sock"):
            return True
        source = source.rstrip("/") or "/"
        return source in _SENSITIVE_SOURCES or source.startswith(_SENSITIVE_PREFIXES)

    @staticmethod
    def _devices(val: Any) -> list[str]:
        out = []
        for item in val if isinstance(val, list) else []:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, dict) and item.get("source"):
                out.append(f"{item['source']}:{item.get('target') or item['source']}")
        return out

    @staticmethod
    def _sysctl_keys(val: Any) -> list[str]:
        if isinstance(val, dict):
            return [str(k) for k in val]
        if isinstance(val, list):
            return [str(s).split("=", 1)[0] for s in val]
        return []

    @staticmethod
    def _logging(val: Any) -> dict | None:
        """Pilote et options de rotation ; le nom seul pour les autres options.

        Une option de pilote peut être un secret (``splunk-token``, adresse
        d'un collecteur avec identifiants) : sa valeur n'est pas renvoyée.
        """
        if not isinstance(val, dict):
            return None
        options = val.get("options") if isinstance(val.get("options"), dict) else {}
        return {
            "driver": val.get("driver"),
            "options": {str(k): (str(v) if k in _LOG_OPTIONS else "[masqué]")
                        for k, v in options.items()},
        }

    def _compose_service(self, sdef: dict) -> dict:
        ef = sdef.get("env_file")
        hc = sdef.get("healthcheck") if isinstance(sdef.get("healthcheck"), dict) else None
        volumes = [v for v in map(self._volume, sdef.get("volumes") or []) if v]
        out = {
            "image": sdef.get("image"),
            "build": self._build_info(sdef.get("build")),
            "container_name": sdef.get("container_name"),
            "restart": sdef.get("restart"),
            "expose": self._as_list(sdef.get("expose")),
            "ports": self._as_list(sdef.get("ports")),
            "volumes": [text for _, text in volumes],
            # Ce qui donne la main sur l'hôte. Le lint le signale aussi, mais un
            # résumé d'audit doit le montrer sans qu'on ait à le deviner (#49).
            "sensitive_mounts": [{"source": src, "mount": text}
                                 for src, text in volumes if self._sensitive(src)],
            "networks": self._depends_on(sdef.get("networks")),
            "depends_on": self._depends_on(sdef.get("depends_on")),
            "env_file": self._as_list(ef),
            # NOMS uniquement — valeurs jamais exposées. `command` et
            # `entrypoint` ne sont pas renvoyés : ils portent parfois un secret.
            "environment_keys": self._env_keys(sdef.get("environment")),
            "user": sdef.get("user"),
            "group_add": self._as_list(sdef.get("group_add")),
            "privileged": sdef.get("privileged"),
            "read_only": sdef.get("read_only"),
            "cap_drop": self._as_list(sdef.get("cap_drop")),
            "cap_add": self._as_list(sdef.get("cap_add")),
            "security_opt": self._as_list(sdef.get("security_opt")),
            "devices": self._devices(sdef.get("devices")),
            "network_mode": sdef.get("network_mode"),
            "pid": sdef.get("pid"),
            "ipc": sdef.get("ipc"),
            "userns_mode": sdef.get("userns_mode"),
            "sysctls": self._sysctl_keys(sdef.get("sysctls")),
            "mem_limit": sdef.get("mem_limit"),
            "memswap_limit": sdef.get("memswap_limit"),
            "mem_reservation": sdef.get("mem_reservation"),
            "cpus": sdef.get("cpus"),
            "pids_limit": sdef.get("pids_limit"),
            "logging": self._logging(sdef.get("logging")),
            "healthcheck_test": hc.get("test") if hc else None,
        }
        return {k: v for k, v in out.items() if v not in (None, [], {})}

    # ─── manifest agrégé ─────────────────────────────────────────────────
    def manifest(self) -> dict | None:
        f = self.manifest_path
        if not f.is_file():
            return None
        try:
            return json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
