Instance unique uniquement (`multi_instance = false`) : le paquet gère des
ressources globales à la machine (fragments nginx par domaine, une carte
partagée des IP clientes) et des ports loopback fixes (8923/8924/9090).

### Interface web

Ouvrez la tuile Anubis dans le portail YunoHost (ou https://votre-domaine/ si
installé à la racine) en tant qu'administrateur : cochez les domaines à
protéger, réglez la difficulté du défi et appuyez sur **Apply**. Nginx est
testé (`nginx -t`) et rechargé automatiquement ; si un fragment devait casser
nginx, la modification est annulée et l'interface affiche l'erreur.

Le domaine qui héberge l'interface elle-même ne peut pas être protégé (vous
vous enfermeriez vous-même derrière le défi).

Pour changer la difficulté sans l'interface :

    sudo yunohost app config get anubis
    sudo yunohost app config set anubis -a "difficulty=5"

### Compatibilité avec les applications et les clients

Anubis ne défile que les **chargements de page** : requêtes GET ou HEAD
dont l'en-tête `Accept` demande du HTML, et dont `Sec-Fetch-Dest` (si le
navigateur l'envoie) vaut `document`. Toutes les autres requêtes passent
sans défi : images, CSS, JS, polices, flux, JSON, méthodes WebDAV et git,
clients d'API, clients de calendrier, et les mandataires d'images des
logiciels de messagerie. Ces requêtes passent quand même par Anubis, donc
les listes de blocage de robots continuent de fonctionner.

Compromis : un client qui demande une page sans en-tête `Accept` HTML et
sans identité de navigateur n'est pas défié. Anubis autorise déjà cette
classe de clients par défaut.

Ce compromis se restreint par chemin ou par domaine. `gate.lua` envoie
l'URL servie dans `X-Original-URI` et la requête de contrôle porte
`Host` : les règles `path_regex` et les `expression` CEL voient donc la
vraie URL. Ajoutez les règles dans l'interface : l'éditeur simple couvre
`path_regex`, `user_agent_regex`, `headers_regex` et les plages IP ; la
vue YAML ajoute `expression`.

Exemples, action **ALLOW** :

    path_regex: '^/wp-content/uploads/'
    path_regex: '[.]ics$'
    path_regex: '[.]git/info/refs$'                   # git via HTTP
    expression: 'host == "cloud.example.com" && path.startsWith("/remote.php/dav/")'

`X-Original-URI` rend aussi effectives les règles de chemin des paquets
fournis (`robots.txt`, `favicon.ico`, `/.well-known/`, `sitemap.xml`) :
elles ne correspondaient jamais auparavant.

Une mise à jour conserve votre fichier de politique tel quel.
**Restaurer les valeurs par défaut** remet celle fournie par le paquet.

### Fail2ban

Le paquet fournit une prison fail2ban `[anubis]` : 5 refus explicites
d'une même IP en 10 minutes la bannissent une heure. Seules les règles
`DENY` l'alimentent, jamais un défi. Anubis écrit dans le journal, donc le
filtre cherche `SYSLOG_IDENTIFIER=anubis` et `"msg":"explicit deny"`.

    sudo fail2ban-client status anubis
    sudo fail2ban-client set anubis unbanip 203.0.113.9

### Fonctionnement

```
 browser ──HTTPS──> nginx vhost (per protected domain)
                      │  rewrite_by_lua gate (gate.lua)
                      │     ├─ cosocket -> 127.0.0.1:8923 /api/check
                      │     │     X-Real-IP <- CF-Connecting-IP / $remote_addr
                      │     ├─ 401 -> 307 /.within.website/?redir=...  (challenge)
                      │     ├─ 403 -> blocked (explicit DENY rule)
                      │     └─ other -> continue to ssowat access phase -> app
                      └─ /.within.website/ -> Anubis challenge UI
```

Points clés :

- Le contrôle s'exécute dans la phase **rewrite** de nginx, c'est-à-dire
  *avant* la phase access de ssowat : les robots sont défiés avant d'atteindre
  la connexion SSO.
- `gate.lua` appelle le point de contrôle via une **cosocket** Lua, et non
  `ngx.location.capture` - ce dernier lève « http2 requests not supported yet »
  dans les connexions HTTP/2, que les vhosts YunoHost utilisent, et une erreur
  enveloppée dans pcall laisse la porte ouverte silencieusement.
- Un fichier de politique géré (`policy.yaml`, fourni par le paquet) définit
  explicitement `status_codes: {CHALLENGE: 401, DENY: 403}`. Sans lui, l'API
  de contrôle d'Anubis répond DENY avec HTTP 200 et la porte ne peut pas
  distinguer un robot bloqué d'un visiteur autorisé. La politique autorise
  aussi les plages privées/loopback, donc les outils locaux ne sont jamais
  filtrés.
- Par domaine protégé, un fragment géré
  `/etc/nginx/conf.d/<domain>.d/zz-anubis.conf` est écrit ; désactiver la
  protection le supprime. Une `map` globale pour l'IP cliente réelle derrière
  Cloudflare se trouve dans `/etc/nginx/conf.d/anubis-client-ip.conf`.
- `/.well-known/*`, `/yunohost/*` et l'hôte de l'interface ne sont jamais
  défiés ; si Anubis tombe, les requêtes **passent** (fail open).
- Les paramètres (`protected_domains`, `difficulty`, `hs512_secret`) vivent
  dans les settings de l'application ; l'aide root
  `/usr/local/bin/anubis-ynh-apply` génère tout (l'interface Flask l'appelle
  via une règle sudoers étroite).
- L'interface elle-même est derrière le SSO : nginx n'y accède qu'après
  authentification ssowat ; l'en-tête `YNH_USER` de ssowat est re-transmis par
  le fragment vhost sous le nom `Ynh-User` car le serveur waitress abandonne
  silencieusement les en-têtes contenant un souligné. L'unité webui n'a
  délibérément pas les options de sandbox NoNewPrivileges/seccomp pour que son
  appel sudo fonctionne.

### Ligne de commande

    sudo anubis-ynh-apply status      # current state as JSON
    sudo anubis-ynh-apply render      # re-render fragments + reload nginx
    sudo anubis-ynh-apply set --domains "a.example.com,b.example.com"
