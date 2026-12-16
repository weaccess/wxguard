# wxguard v0.3.4 (development)

Prototype **encodeur + loader** pour scripts PHP protégés, dans l'esprit d'un produit à la SourceGuardian :
- encodeur hors ligne `PHP -> PHP protégé`
- extension PHP `wxguard` chargée via `extension=wxguard`
- **licence globale simple unique** `.wxl`
- chiffrement **AES-256-GCM**
- signatures de licence **Ed25519**
- contraintes **date / domaine / IP**

## Modèle de protection

Les fichiers protégés gardent l'extension **`.php`**.

Chaque fichier de sortie est un **stub PHP valide** qui :
1. vérifie si la fonction `wxguard_load()` est disponible ;
2. affiche un message clair si l'extension `wxguard` n'est pas chargée ;
3. appelle `wxguard_load('<payload_base64>', __FILE__)` quand le loader est présent.

Le payload protégé embarqué dans chaque stub contient un `file_id` aléatoire utilisé uniquement pour la dérivation de clé de contenu. La **licence n'est plus liée à un fichier précis** : un seul fichier de licence signé autorise toute l'application.

## Ce que fait cette v0.3

- Chaque fichier protégé reçoit un `file_id` aléatoire.
- Le contenu PHP (sans `<?php`) est chiffré avec une clé dérivée du `master_key` et du `file_id`.
- Le blob binaire protégé est encodé en base64 et embarqué dans le stub PHP.
- Une **licence globale** est générée une seule fois et signée avec une clé privée Ed25519.
- Le loader vérifie la signature, la période de validité, le domaine et l'IP avant de déchiffrer puis exécuter n'importe quel fichier protégé du projet.

## Limites de cette v0.3

C'est un **squelette réaliste**, pas encore un produit commercial robuste.

Points simplifiés :
- dérivation de clé via `HMAC-SHA256(master_key, file_id || label)` plutôt qu'un KDF plus complet ;
- matching domaine/IP minimal (`*`, exact, et wildcard `*.example.com`) ;
- récupération du domaine/IP via variables d'environnement (`SERVER_NAME`, `HTTP_HOST`, `REMOTE_ADDR`, etc.) ;
- exécution du code protégé via `wxguard_load()` ;
- pas d'anti-debug, pas d'obfuscation VM, pas de cache sécurisé, pas d'anti-replay avancé.

## Arborescence

```text
common/
  wxguard_format.h
encoder/
  wxguard_encoder.c
licenses/
  wxguard_license_tool.c
loader/
  config.m4
  php_wxguard.h
  wxguard.c
examples/
  hello.php
  php.ini.sample
```

## Dépendances

- PHP dev headers / `phpize`
- OpenSSL dev (`libcrypto`)
- compilateur C (`cc` ou `gcc`)

## 1) Générer une paire de clés Ed25519

```bash
mkdir -p keys licenses/out
openssl genpkey -algorithm ed25519 -out keys/ed25519_private.pem
openssl pkey -in keys/ed25519_private.pem -pubout -out keys/ed25519_public.pem
```

## 2) Compiler l'encodeur et l'outil de licence

Depuis la racine du projet :

```bash
cc -O2 -Wall -Wextra -o encoder/wxguard_encoder encoder/wxguard_encoder.c -lcrypto
cc -O2 -Wall -Wextra -o licenses/wxguard_license_tool licenses/wxguard_license_tool.c -lcrypto
```

## 3) Compiler l'extension loader

```bash
cd loader
phpize
./configure --enable-wxguard
make
sudo make install
cd ..
```

## 4) Encoder un script PHP ou un projet complet

### Mode fichier unique

```bash
./encoder/wxguard_encoder examples/hello.php protected/hello.php change-this-dev-secret
```

### Mode projet récursif

```bash
./encoder/wxguard_encoder /path/to/project /path/to/project_protected change-this-dev-secret
```

Dans ce mode, l'encodeur parcourt récursivement les sous-répertoires, préserve l'arborescence de sortie et n'encode **que** les fichiers se terminant par `.php`.

Chaque fichier encodé garde son **nom et son extension `.php`** dans le répertoire de sortie.

Les autres fichiers sont ignorés par l'encodeur.

Un fichier `wxguard_manifest.txt` est généré à la racine du répertoire de sortie avec ce format :

```text
# relative_input_path|output_path|file_id_hex
app/Http/Kernel.php|/abs/protected/app/Http/Kernel.php|...
routes/web.php|/abs/protected/routes/web.php|...
```

Ce manifeste sert uniquement au **suivi de build/debug**. Il n'est plus utilisé pour générer une licence par fichier.

## 5) Générer la licence globale

Une seule licence suffit pour tout le projet :

```bash
./licenses/wxguard_license_tool   licenses/out/wxguard.wxl   keys/ed25519_private.pem   "ACME Demo"   "example.test"   "203.0.113.10"   1735689600   1767225599
```

Tu peux utiliser `*` pour domaine ou IP sans restriction :

```bash
./licenses/wxguard_license_tool   licenses/out/wxguard.wxl   keys/ed25519_private.pem   "Local Dev"   "*"   "*"   0   0
```

## 6) Configurer l'extension

Dans `php.ini` :

```ini
extension=wxguard
wxguard.master_key="change-this-dev-secret"
wxguard.license_file="/absolute/path/to/licenses/out/wxguard.wxl"
wxguard.public_key="/absolute/path/to/keys/ed25519_public.pem"
wxguard.debug_allow_decode=0
```

## 7) Exécuter le script protégé

En CLI pour un test simple :

```bash
export WXGUARD_SERVER_NAME=example.test
export WXGUARD_REMOTE_ADDR=203.0.113.10
php protected/hello.php
```

Sans extension `wxguard`, le stub PHP affichera un message d'installation.
Avec l'extension chargée, le stub appellera `wxguard_load()` qui vérifiera la **licence globale**, déchiffrera le payload puis exécutera le code protégé en mémoire.

## Debug local

Pour diagnostiquer un problème de licence ou de déchiffrement, active temporairement :

```ini
wxguard.debug_allow_decode=1
```

Puis :

```php
<?php
var_dump(wxguard_decode_file('/absolute/path/to/protected/hello.php'));
```

## Ce qui a changé par rapport à la v0.2

- suppression de la logique `une licence par fichier` ;
- suppression du lookup `<license_dir>/<file_id>.wxl` ;
- ajout d'un seul paramètre `wxguard.license_file` ;
- l'outil de licence ne dépend plus d'un fichier encodé en entrée ;
- le manifeste projet reste utile pour tracer les fichiers encodés, mais n'est plus une entrée de licence.

## Points à renforcer ensuite

- vrai KDF type HKDF + rotation de clés ;
- récupération domaine/IP directement depuis le SAPI / `$_SERVER` côté requête ;
- cache licence déjà vérifiée ;
- exécution plus proche d'un `include` natif pour les cas frameworks complexes ;
- cache binaire interne ;
- anti-tamper et anti-patch loader ;
- vérification plus fine des environnements.

## Nouveautés v0.3.4

Les liens symboliques rencontrés pendant le parcours sont ignorés (y compris les liens cassés et les boucles). Ils ne sont ni copiés ni suivis. Utiliser un répertoire de sortie distinct, hors du projet source.

```bash
./encoder/wxguard_encoder projet projet_protected secret --exclude=vendor --exclude=tests
```

Le fichier `.wxguardignore` à la racine du projet source accepte un motif par ligne, les lignes vides et les commentaires commençant par `#`. Exemple :

```text
.git/
vendor/
public/lib/PHPMailer/test/
*.test.php
```

Les motifs sans `/` correspondent aux noms à tous les niveaux ; les autres aux chemins relatifs. Les jokers POSIX `fnmatch` sont pris en charge, sans négation ni sémantique gitignore complète. Les exclusions ne sont pas copiées dans la sortie. Les fichiers non-PHP restent ignorés.

GitHub Actions compile les outils C et le loader pour PHP 8.2–8.5, teste le parcours et effectue un test simple de licence et d'exécution PHP. La compatibilité reste à confirmer par les résultats CI.
