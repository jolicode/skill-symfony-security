# Check-list : sécuriser une application Symfony

Tous les points de la série « Sécuriser Symfony à l'ère de l'IA », à cocher. Chaque partie détaille le pourquoi et le comment ; le code complet est dans le dossier [`examples/`](examples/). Pour tout vérifier automatiquement, utilisez le [skill d'audit](skills/symfony-security-audit/) (`npx skills add jolicode/skill-symfony-security`).

## Partie 1 : ne faites confiance à aucune entrée

<!-- TODO: lien vers la partie 1 -->

### Entrées
- [ ] Chaque entrée passe par un DTO validé (`#[MapRequestPayload]`, `#[MapQueryString]`, `#[MapUploadedFile]`).
- [ ] Chaque champ a une limite : `Range` pour les nombres (taille de page, offset), `Choice` pour les valeurs connues, `Count` pour les tableaux, `Length` pour les chaînes.
- [ ] La profondeur des inclusions de ressources liées est limitée.
- [ ] La taille du corps de requête est limitée au niveau du serveur Web et de PHP.
- [ ] Le tri et les filtres passent par une liste blanche, jamais un nom de champ brut vers Doctrine ou SQL.
- [ ] Le HTML riche est nettoyé avec le composant HtmlSanitizer.
- [ ] Les uploads sont vérifiés sur leur contenu, ré-encodés et stockés hors de la racine Web, avec un nom généré.
- [ ] Les URLs fournies par les utilisateurs passent par `NoPrivateNetworkHttpClient`, avec timeouts et limite de redirections, et la réponse brute n'est jamais renvoyée.

### Contrôle d'accès et exposition
- [ ] Chaque objet est vérifié par un voter, y compris dans les listes, recherches, exports et sous-ressources.
- [ ] Aucune entité n'est désérialisée directement depuis la requête (pas de *mass assignment*).
- [ ] Aucune entité n'est sérialisée telle quelle : DTO de sortie ou groupes de sérialisation.
- [ ] `access_control` se termine par une règle attrape-tout qui exige une authentification.

### Énumération
- [ ] La connexion, l'inscription et la réinitialisation donnent la même réponse que le compte existe ou non (`expose_security_errors: none`).
- [ ] Elles répondent aussi dans le même temps : hash factice pour un utilisateur inconnu (natif depuis Symfony 8.2), emails envoyés en asynchrone.
- [ ] Les secrets (tokens, signatures, codes) sont comparés avec `hash_equals()`.
- [ ] Les identifiants publics sont des ULID, et les ressources interdites répondent 404.
- [ ] Pas de source maps en production.
- [ ] La documentation d'API et l'introspection GraphQL ne sont publiques que si l'API l'est.
- [ ] `debug:router --env=prod` ne montre aucune route oubliée (anciennes versions, routes de test).

### Réglages
- [ ] CORS limité aux origines de votre front, sur les seuls chemins d'API, jamais n'importe quelle origine avec `allow_credentials`.
- [ ] Des pages d'erreur génériques, et des erreurs d'API sans stack trace.
- [ ] Protection CSRF sur toutes les actions qui modifient des données, cookies `SameSite`.
- [ ] En-têtes de sécurité et CSP (NelmioSecurityBundle).

## Partie 2 : freiner les bots et protéger les comptes

<!-- TODO: lien vers la partie 2 -->

### Rate limiting
- [ ] `symfony/rate-limiter` est installé, avec une limite globale sur l'API.
- [ ] Des limites strictes protègent l'inscription, la réinitialisation, le changement d'email, les formulaires de contact et de signalement.
- [ ] `login_throttling` est activé sur chaque firewall avec une connexion par mot de passe.
- [ ] `trusted_proxies` ne contient que vos propres proxies.
- [ ] Le stockage des limiters et leur verrou sont partagés entre les serveurs (Redis).
- [ ] Les refus renvoient une `429` avec `Retry-After`.
- [ ] Les clients qui insistent après une `429` sont bannis temporairement.
- [ ] Les limites s'appliquent avant le firewall, donc aux requêtes non authentifiées.

### Authentification
- [ ] La MFA est disponible pour tous et obligatoire pour les administrateurs.
- [ ] La vérification des codes MFA est limitée en débit.
- [ ] Changer d'email, de mot de passe ou désactiver la MFA redemande le mot de passe ou un second facteur (mode sudo de Symfony 8.2 : `IS_AUTHENTICATED_RECENTLY`, `IS_AUTHENTICATED_VERY_RECENTLY`).
- [ ] Les JWT ont une durée de vie courte, avec des refresh tokens stockés côté serveur.
- [ ] Les JWT utilisent des clés asymétriques, gardées hors du dépôt, et ne contiennent rien de sensible.
- [ ] Les clients navigateur stockent leur token dans un cookie `HttpOnly`, pas dans le `localStorage`.
- [ ] Les intégrations serveur à serveur signent leurs requêtes (HMAC, timestamp, nonce), avec un secret par client.
- [ ] Les webhooks reçus sont vérifiés avant tout traitement.

### Challenges
- [ ] Un challenge (captcha ou preuve de travail) protège les endpoints critiques au-delà d'une limite souple.

### Réglages
- [ ] Aucun identifiant par défaut : fixtures en `require-dev`, pas de mot de passe par défaut, outils annexes protégés.
- [ ] Hasher `auto` et `PasswordUpgraderInterface` pour mettre à jour les anciens hashs.
- [ ] Les secrets sont dans le coffre de Symfony, pas dans des `.env` versionnés.

## Partie 3 : voir venir l'attaque et filtrer en amont

<!-- TODO: lien vers la partie 3 -->

### Observabilité
- [ ] Un canal Monolog `abuse` reçoit les limites dépassées, bannissements, signatures invalides, challenges échoués, connexions bloquées et honeypots déclenchés.
- [ ] Ces événements partent sur Slack (ou équivalent) avec déduplication.
- [ ] Les logs d'abus ont une durée de conservation définie (les IPs sont des données personnelles).
- [ ] Les formulaires publics ont un honeypot, invisible aussi pour les lecteurs d'écran.
- [ ] Un audit trail enregistre les actions sensibles, hors d'atteinte de l'application.
- [ ] Aucun secret n'est loggé, et les arguments sensibles portent `#[\SensitiveParameter]`.
- [ ] Un outil de suivi d'erreurs centralise les exceptions.
- [ ] Aucune vérification de sécurité n'échoue ouvert (pas de `catch (\Throwable)` suivi d'un « on continue »).
- [ ] Un tableau de bord suit les taux de 4xx, 5xx et 429.

### Chaîne d'approvisionnement
- [ ] `composer audit` tourne en CI et échoue sur les paquets vulnérables ou abandonnés.
- [ ] Les dépendances JS sont auditées (`importmap:audit` ou `npm audit`).
- [ ] Les fichiers de verrouillage sont versionnés, et la CI installe à partir d'eux.
- [ ] Les mises à jour automatiques attendent quelques jours (`minimumReleaseAge`, `cooldown`).
- [ ] `config.allow-plugins` est une liste courte et relue ; côté npm, les scripts d'installation sont limités à une liste `npm approve-scripts` courte et versionnée (npm 12+), ou désactivés avec `--ignore-scripts` (npm 11 et avant).

### Infrastructure
- [ ] Les requêtes des scanners (`/.env`, `/.git`, `/wp-admin`…) sont écartées avant PHP.
- [ ] Le back-office est restreint (IP, VPN ou nom de domaine séparé).
- [ ] Une procédure d'urgence existe pour bloquer une IP.

### Réglages
- [ ] `APP_ENV=prod` et `APP_DEBUG=0` en production ; `APP_SECRET` changé s'il a fuité.
- [ ] API et administration sur des domaines séparés, utilisateur de base de données sans droits `DROP` ni `ALTER`, services internes hors du réseau public.
- [ ] Un `/.well-known/security.txt` avec une adresse de contact.
