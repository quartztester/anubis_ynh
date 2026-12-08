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
