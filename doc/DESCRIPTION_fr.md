Anubis est un bouclier anti-bot à preuve de travail qui se place devant vos
domaines YunoHost. Les robots reçoivent un défi JavaScript avant d'atteindre vos
applications (ou même la page de connexion SSO) ; les vrais visiteurs ne le
résolvent qu'une fois et reçoivent un cookie.

Ce paquet exécute le binaire Go en amont nativement (sans Docker) et ajoute une
petite interface web, accessible depuis le portail YunoHost, où vous cochez
exactement quels domaines/sous-domaines doivent être protégés - par exemple
protéger `captcha.example.com` tout en laissant votre blog ouvert.

Comportements notables :

- Le contrôle a lieu dans la phase *rewrite* de nginx, donc Anubis défie les
  robots **avant** la phase access de ssowat - la page de connexion SSO est
  elle aussi protégée.
- `/.well-known/*`, `/yunohost/*` et l'emplacement de l'interface Anubis ne
  sont jamais défiés, donc les certificats et le portail continuent de
  fonctionner.
- Si Anubis tombe, les requêtes **passent** (fail open, les sites restent
  accessibles).
- L'interface est protégée par permission (admins par défaut) et ne permet de
  gérer que les domaines qui existent sur le serveur (`yunohost domain list`).
