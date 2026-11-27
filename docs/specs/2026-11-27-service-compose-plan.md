# service_compose Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** un outil MCP `service_compose` qui rend le `compose.yaml` d'un service tel qu'il est écrit, et `service_read` sans sa clé `compose`.

**Architecture:** la lecture vit dans `ClixzReader` (`app/clixz_reader.py`), qui lit déjà `/srv/docker` en lecture seule dans le conteneur ; `app/server.py` expose l'outil. Aucun appel à clixz-mcpd : rien de nouveau ne traverse une frontière de privilèges. Avant de rendre un fichier brut, `resolve()` est confiné aux services réels (il acceptait `../`).

**Tech Stack:** Python 3.12, FastMCP (`mcp>=1.8,<2`), PyYAML, unittest.

**Spec:** `docs/specs/2026-11-27-service-compose.md`

## Global Constraints

- Messages et descriptions d'outils en français, comme les outils existants ; préfixe `service_`.
- Annotation `READ` sur le nouvel outil.
- Taille rendue : 256 Kio au plus (`262144` octets), sinon refus sans contenu.
- Caractères de contrôle retirés du texte rendu, sauf `\n` et `\t`.
- Aucun masquage du compose (décision de l'opérateur) ; les `.env` ne sont jamais lus.
- Pas de nouvelle dépendance. Ruff, `line-length = 110`.
- umask 007 dans le shell de l'agent : chaque fichier créé ou réécrit sous `app/`, `tests/`, `docs/` repasse en `0644` (`chmod 644`), sinon l'image ne démarre pas (voir 32f7b9a).
- Tests : `uv run --no-project --with 'mcp>=1.8,<2' --with PyYAML --with 'pyjwt[crypto]' --with cryptography python -m unittest discover -s tests` depuis `/opt/images/mcp-clixz`.
- Pas de commit sans la demande de l'opérateur ; avant le commit, `/security-review` sur ce diff et une ligne `Security review: …`.

## Review Focus

1. Un nom `categorie/../autre` ou `../../etc` doit être « introuvable », jamais un dossier hors de `root/<catégorie configurée>/<service>` → Task 1.
2. Un `compose.yaml` qui est un lien symbolique (vers un `.env`, par exemple) doit être refusé, pas suivi → Task 2.
3. Un compose en CRLF : les `\r` sont retirés (caractère de contrôle) ; le texte rendu reste un compose valide → Task 2.
4. Un service exclu (`exclude:` de config.yaml) n'est pas lisible par son nom complet → Task 1.
5. `service_read` d'un service sans compose garde le descripteur et ne renvoie pas `compose` → Task 3.

---

### Task 1: confiner `resolve()` aux services réels

**Files:**
- Modify: `app/clixz_reader.py:134-148` (`resolve`)
- Test: `tests/test_reader.py` (nouvelle classe `ResolveTests`)

**Interfaces:**
- Produces: `ClixzReader.resolve(name: str) -> tuple[str, str, Path]`, inchangée, qui lève `ValueError("Service introuvable : <name>")` pour tout ce qui n'est pas dans `list_service_paths()`.

- [ ] **Step 1: Write the failing tests** — fixture : un dossier temporaire `root` avec `apps/web/`, `ia/mcp/`, `secret/x/` (catégorie absente de la config), et un `config.yaml` temporaire (`root_dir`, `categories: {apps: …, ia: …}`, `exclude: [<root>/apps/hidden]`) avec `apps/hidden/`.

```python
def test_full_name_resolves(self):
    self.assertEqual(("apps", "web"), self.reader.resolve("apps/web")[:2])

def test_traversal_is_not_found(self):
    for name in ("apps/../ia/mcp", "../apps/web", "apps/web/..", "apps/./web", "apps/web/sub"):
        with self.subTest(name=name), self.assertRaisesRegex(ValueError, "introuvable"):
            self.reader.resolve(name)

def test_unknown_category_is_not_found(self):
    with self.assertRaisesRegex(ValueError, "introuvable"):
        self.reader.resolve("secret/x")

def test_excluded_service_is_not_found(self):
    with self.assertRaisesRegex(ValueError, "introuvable"):
        self.reader.resolve("apps/hidden")
```

- [ ] **Step 2: Run them, expect `test_traversal_is_not_found` and `test_unknown_category_is_not_found` to FAIL** (le chemin existe sur disque, `resolve` le rend).
- [ ] **Step 3: Implement** — la branche `"/"` cherche `(c, s)` parmi `list_service_paths(c)` si `c` est une catégorie configurée (`self.categories_cfg`), sinon `ValueError` ; plus aucune construction de chemin à partir du nom.
- [ ] **Step 4: Run the whole suite, expect PASS.**

### Task 2: `ClixzReader.compose_text()`

**Files:**
- Modify: `app/clixz_reader.py` (nouvelle méthode, près de `compose()`)
- Test: `tests/test_reader.py` (nouvelle classe `ComposeTextTests`)

**Interfaces:**
- Produces: `ClixzReader.compose_text(path: Path) -> dict` ; `path` est le dossier du service rendu par `resolve()`. Retours :
  - `{"present": False}` si `compose.yaml` n'existe pas ;
  - `{"error": "<raison>"}` si c'est un lien symbolique, pas un fichier ordinaire, plus de 262144 octets, pas en UTF-8, ou illisible — jamais de contenu dans l'erreur ;
  - sinon `{"present": True, "bytes": <taille sur disque>, "text": <texte nettoyé>}`.
- Constante de module `_MAX_COMPOSE_BYTES = 256 * 1024`.

- [ ] **Step 1: Write the failing tests** (avec `reader = ClixzReader.__new__(ClixzReader)`, comme `ComposeSummaryTests`) :

```python
def test_text_is_returned_as_written(self):
    # commentaires, command, environment avec valeur : rien n'est masqué
    text = "# en tête\nservices:\n  app:\n    command: [\"--x\"]\n    environment:\n      TZ: Europe/Paris  # défaut\n"
    (self.svc / "compose.yaml").write_text(text, encoding="utf-8")
    self.assertEqual({"present": True, "bytes": len(text.encode()), "text": text},
                     self.reader.compose_text(self.svc))

def test_missing_compose(self):
    self.assertEqual({"present": False}, self.reader.compose_text(self.svc))

def test_symlink_is_refused(self):
    (self.svc / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (self.svc / "compose.yaml").symlink_to(self.svc / ".env")
    out = self.reader.compose_text(self.svc)
    self.assertIn("error", out)
    self.assertNotIn("SECRET", str(out))

def test_too_big_is_refused_without_content(self):
    (self.svc / "compose.yaml").write_text("# x\n" + "a" * 262144, encoding="utf-8")
    out = self.reader.compose_text(self.svc)
    self.assertEqual({"error"}, set(out))
    self.assertNotIn("aaaa", out["error"])

def test_control_characters_are_removed(self):
    (self.svc / "compose.yaml").write_bytes(b"services:\r\n  a:\x1b[31m\x00\n\timage: x\n")
    self.assertEqual("services:\n  a:[31m\n\timage: x\n", self.reader.compose_text(self.svc)["text"])

def test_non_utf8_is_refused(self):
    (self.svc / "compose.yaml").write_bytes(b"services: \xff\n")
    self.assertIn("error", self.reader.compose_text(self.svc))
```

- [ ] **Step 2: Run them, expect FAIL** (`AttributeError: compose_text`).
- [ ] **Step 3: Implement** — `lstat()` d'abord (lien ou non-fichier → erreur, taille > max → erreur), puis `read_bytes()`, `decode("utf-8")` (erreur si `UnicodeDecodeError`), puis suppression de `[\x00-\x08\x0b-\x1f\x7f-\x9f]`.
- [ ] **Step 4: Run the whole suite, expect PASS.**

### Task 3: l'outil `service_compose`, `service_read` sans `compose`, la documentation

**Files:**
- Modify: `app/server.py` (`_get_service` l.265-273, `service_read`, `service_update`, `INSTRUCTIONS`, nouvel outil après `service_read`)
- Modify: `README.md` (tableau des outils, l.33)
- Test: `tests/test_service_tools.py` (nouveau)

**Interfaces:**
- Consumes: `ClixzReader.resolve()` (Task 1), `ClixzReader.compose_text()` (Task 2).
- Produces: outil MCP `service_compose(service: str) -> dict` ; succès `{"service": "<categorie>/<service>", "present": …, "bytes": …, "text": …}`, échec `{"error": …}` (message de `resolve()` ou de `compose_text()`).

- [ ] **Step 1: Write the failing tests** — fixture : `root` temporaire avec `apps/web/compose.yaml` (avec un commentaire et `image: nginx:stable` + `ports: ["127.0.0.1:8080:80"]`) et `apps/web/service.yaml`, un `config.yaml` temporaire, et `mock.patch.object(server, "_reader", lambda: ClixzReader(config_path=…, root_override=…))`. Appels par `asyncio.run(server.mcp.call_tool(...))` comme `test_container_tools.py`.

```python
def test_service_compose_returns_the_file(self):
    out = self._tool("service_compose", service="web")
    self.assertEqual(("apps/web", COMPOSE), (out["service"], out["text"]))

def test_service_compose_refuses_traversal(self):
    self.assertIn("introuvable", self._tool("service_compose", service="apps/../../etc")["error"])

def test_service_read_has_no_compose_key(self):
    out = self._tool("service_read", service="web")
    self.assertEqual("web", out["key"])
    self.assertNotIn("compose", out)

def test_service_list_keeps_image_and_ports(self):
    [item] = self._tool("service_list")
    self.assertEqual(("nginx:stable", ["127.0.0.1:8080:80"]), (item["image"], item["ports"]))
```

(`_tool` décode le résultat de `call_tool` en dict ; regarder la forme rendue par `mcp` 1.x et l'écrire une fois.)

- [ ] **Step 2: Run them, expect FAIL** (outil inconnu ; clé `compose` présente).
- [ ] **Step 3: Implement**
  - `_get_service` ne pose plus `d["compose"]`.
  - `service_compose` : `resolve()` puis `compose_text()`, erreurs rendues en `{"error": …}`.
  - Descriptions, mot pour mot dans l'esprit des existantes :
    - `service_read` : le descripteur (`service.yaml`) seulement ; pour la configuration docker, `service_compose` ; pour ce qui tourne, `container_read`.
    - `service_compose` : « Le compose.yaml d'un service, tel qu'il est écrit : commentaires, ordre et valeurs compris. C'est le texte à modifier puis à passer ENTIER à `service_update`. Les secrets sont dans le `.env`, jamais lu. »
    - `service_update` : « Relis d'abord le compose avec `service_compose` ».
    - `INSTRUCTIONS` : `service_compose` dans la liste `service_*` (lecture du compose brut ; le `.env` jamais).
  - README : une ligne `service_compose`, et `service_read` → descripteur.
- [ ] **Step 4: Run the whole suite and ruff, expect PASS** ; `chmod 644` sur les fichiers touchés, `command ls -l app tests docs/specs`.
- [ ] **Step 5: À la demande de l'opérateur seulement** : `/security-review` sur le diff, puis un commit `feat(service_compose): …` avec la ligne `Security review: …`.
