[English](README.md) | **Français**

# PacketLens

Un lecteur de paquets interactif, un apprentissage des protocoles et un simulateur réseau qui tourne entièrement dans votre navigateur. Ouvrez un fichier pcap ou pcapng, parcourez les couches de chaque paquet, voyez exactement quels octets chaque champ utilise, filtrez avec un langage proche de Wireshark, construisez vos propres paquets, regardez des leçons animées, répondez à un quiz, et bâtissez un réseau virtuel de switchs, routeurs, PC et serveurs que vous configurez depuis une ligne de commande proche d'IOS.

En ligne : https://ryadlagdim.github.io/packetlens/

Aucune donnée ne quitte votre appareil. Il n'y a ni serveur ni pistage.

## Langue

Toute l'interface et la bibliothèque de protocoles existent en anglais et en français. Le bouton **FR / EN** dans l'en-tête change la langue : le choix est mémorisé, et sans choix enregistré la langue du navigateur décide, avec le français par défaut. Le contenu technique (noms de protocoles, champs d'en-tête, sorties du simulateur) reste en anglais, comme sur le matériel réel.

## Ce qu'il fait

- **Analyze** : ouvrez un fichier `.pcap` / `.pcapng` (petit ou grand boutiste, horodatages en micro ou nanosecondes), collez un vidage hexadécimal, ou ouvrez l'un des 9 exemples intégrés. Liste des paquets, arbre des couches, vue hexadécimale et ASCII. Sélectionner un champ met ses octets en évidence, et cliquer sur un octet sélectionne son champ.
- **Dissection** : Ethernet, VLAN 802.1Q, ARP, IPv4, IPv6 (avec en-têtes d'extension), ICMP, ICMPv6, UDP, TCP, DNS, DHCP, HTTP/1.x et les enregistrements de poignée de main TLS (ClientHello, ServerHello, extensions comme SNI et ALPN, versions supportées). Les sommes de contrôle IPv4, TCP, UDP et ICMP sont vérifiées et signalées.
- **Analyse TCP** : flux, numéros de séquence et d'acquittement relatifs, indication de retransmission, suivi de flux (charge utile paquet par paquet, sans réassemblage).
- **Filtres** : `tcp.port == 80 && ip.addr == 10.0.0.0/8`, `dns.qry.name contains "example"`, `tcp.flags.syn == 1`, `ip.ttl in {64 128}`, `!`, `||`, parenthèses. Les erreurs de syntaxe et les champs inconnus sont expliqués. « Utiliser comme filtre » en construit un à partir du champ sélectionné.
- **Statistiques** : hiérarchie des protocoles, conversations, paquets dans le temps. Export des paquets affichés en pcap.
- **Build** : partez d'un modèle ou réglez chaque champ d'Ethernet, VLAN, IPv4/IPv6, TCP, UDP, ICMP, ARP, DNS, HTTP, DHCP et TLS, avec la dissection en direct à côté des champs. Les sommes de contrôle sont calculées, et vous pouvez les casser exprès. Téléchargement en pcap ou ajout à la capture ouverte.
- **Learn** : trois parties. La **bibliothèque de protocoles** contient plus de 270 protocoles (d'Ethernet à BGP, TLS, QUIC, MQTT, WireGuard et d'autres), chacun avec un résumé en langage simple, son fonctionnement, un paquet animé qui montre où il se situe, un schéma binaire de l'en-tête, un flux de messages animé, des faits rapides, une note de sécurité, des protocoles liés et un lien vers un vrai paquet quand un exemple existe. La recherche, les filtres par thème et 10 parcours d'apprentissage aident à s'y retrouver. **Charts** montre la carte des couches, les allers-retours avant le premier octet, la taille des en-têtes, le surcoût total d'un paquet, les plages de ports et une chronologie. Les **leçons pas à pas** comptent 6 leçons animées qui ouvrent le vrai paquet dans le lecteur. Ce n'est pas tous les protocoles du monde (il y en a des milliers) : ce sont ceux que l'on rencontre le plus, et d'autres peuvent être ajoutés dans `src/proto/`. Les 60 protocoles les plus courants ont leur article en français ; les autres restent en anglais pour l'instant, sans mélange à l'intérieur d'un article.
- **L'image d'abord** : chaque protocole a une icône colorée, une mini-animation en boucle sur sa carte et un schéma « En une image » (qui parle à qui, étapes numérotées, paquet qui avance). Chaque onglet a une bannière illustrée, la page de départ d'Analyze a des étapes en images, les champs binaires sont colorés et les onglets portent des icônes. Toute l'illustration est du SVG original intégré dans `src/art.js` (aucune photo, aucun fichier image).
- **Recherche globale** : une barre toujours visible (`/` ou Ctrl/Cmd+K) qui cherche protocoles, ports, leçons, graphiques et outils pendant la frappe, tolère les fautes, et se combine avec un filtre de zone et de type. Les flèches et Entrée fonctionnent.
- **Démarrage facile** : un guide de bienvenue à la première visite, des étapes « Commencer ici » sur la page Analyze, et des info-bulles sur les onglets, les boutons et les en-têtes de tableau.
- **Quiz** : 25 questions fixes plus des questions générées à partir des paquets de la capture ouverte. Toutes les questions et toutes les explications existent en français.

## Simulateur (laboratoire virtuel)

Placez des PC, serveurs, switchs, routeurs et points d'accès Wi-Fi sur un plan de travail, reliez-les par des câbles, cliquez sur un appareil pour ouvrir son terminal, sa configuration enregistrée et ses ports. Les paquets avancent le long des câbles, et chaque trame est une vraie trame Ethernet que vous pouvez ouvrir dans l'onglet Analyze avec la dissection complète et la vue hexadécimale.

- **Switch** : apprentissage des MAC, diffusion du broadcast et de l'unicast inconnu, VLAN (ports d'accès, trunks 802.1Q avec liste autorisée et VLAN natif). Un port dans un VLAN qui n'existe pas sur le switch est bloqué, comme sur un vrai switch.
- **Routeur** : interfaces (fermées par défaut, comme sur un vrai routeur), routes connectées et statiques, ARP, gestion du TTL, réponses ICMP time exceeded et destination unreachable, sous-interfaces avec `encapsulation dot1q` (routeur sur un bras), pools DHCP avec adresses exclues.
- **PC et serveur** : `ipconfig`, `ipconfig /renew` (DHCP), `ping`, `tracert`, `arp -a`, `nslookup`, adressage statique. Un serveur répond au DNS (`dns add name ip`).
- **Ligne de commande** (proche d'IOS, les abréviations fonctionnent) : `enable`, `configure terminal`, `hostname`, `interface`, `ip address`, `shutdown` / `no shutdown`, `vlan`, `switchport mode|access vlan|trunk allowed vlan|trunk native vlan`, `encapsulation dot1q`, `ip route`, `ip dhcp pool`, `ip dhcp excluded-address`, `write memory`, `reload`, `erase startup-config`, `ping`, `traceroute`, et `show running-config`, `show startup-config`, `show ip interface brief`, `show interfaces status`, `show vlan brief`, `show mac address-table`, `show ip route`, `show ip arp`, `show ip dhcp binding`. Tapez `?` pour les commandes du mode courant.
- **Stockage** : running-config et startup-config (les changements non enregistrés sont perdus à la coupure), table MAC, table ARP, table de routage, baux DHCP. Les configurations peuvent être collées, appliquées et téléchargées en texte. Une configuration exportée se réimporte à l'identique (testé).
- **Travaux pratiques** : 5 laboratoires d'exemple dont les objectifs sont vérifiés en direct (bases du switch, routeur, VLAN avec routeur sur un bras, DHCP et DNS, dépannage avec deux pannes). Les laboratoires sont enregistrés automatiquement dans votre navigateur, et peuvent être sauvegardés et rouverts depuis un fichier.

**Icônes et vue en baie.** Les appareils sont des dessins SVG originaux (routeur, switch, PC, serveur, point d'accès Wi-Fi) avec des voyants de port qui suivent l'état du lien (vert allumé, orange fermé, éteint non câblé) ; les extrémités des câbles portent les mêmes voyants. L'onglet Rack montre les routeurs, switchs et serveurs comme des panneaux avant montés en baie. Aucun logo ni visuel de constructeur n'est utilisé.

**ACL.** Les routeurs acceptent des listes numérotées (1 à 99 standard, 100 à 199 étendues) et nommées, avec `permit`/`deny`, `ip access-group <liste> in|out` par interface, un refus implicite à la fin, des compteurs de correspondance dans `show access-lists` et des réponses ICMP « administratively prohibited ». Sans état uniquement : pas d'option `established`, pas de plages de ports, pas de journalisation.

**Ce que le simulateur n'est pas.** C'est une simulation de comportement d'un sous-ensemble, pas un micrologiciel d'appareil ni une machine virtuelle qui exécute un vrai IOS. La syntaxe et les sorties imitent Cisco IOS mais ne sont pas identiques, et beaucoup de commandes, de valeurs par défaut et de cas limites manquent. Le temps est simulé (une milliseconde par câble traversé, sans file d'attente ni perte). Non simulés : spanning tree (une boucle de commutation est coupée au bout d'un nombre fixe de trames au lieu d'être bloquée), protocoles de routage (OSPF, RIP, EIGRP), NAT, routage IPv6, radio et sécurité Wi-Fi réelles (un point d'accès est modélisé comme un pont), VTP, sécurité de port, QoS. Une configuration qui fonctionne ici a passé un modèle petit et simplifié. Vérifiez toujours sur du matériel réel ou un émulateur avant de l'utiliser en production.

## Limites

- **Il ne capture pas le trafic en direct.** Les navigateurs n'autorisent pas l'accès brut au réseau. Capturez avec Wireshark ou `tcpdump -w`, puis ouvrez le fichier ici.
- Pas de réassemblage des fragments IP ni des flux TCP. Le suivi de flux montre les segments dans l'ordre. Un enregistrement TLS réparti sur plusieurs segments n'est pas recollé.
- Pas de déchiffrement TLS. Vous voyez la poignée de main, pas le contenu.
- Pas de HTTP/2, HTTP/3 ni QUIC dans la dissection : ils apparaissent comme charge utile TCP ou UDP.
- Les exemples intégrés sont générés par ce projet, pas enregistrés sur un vrai réseau. Les détails de poignée de main sont réalistes mais synthétiques.
- Validé sur quelques vraies captures d'exemple de Wireshark (dns.cap, teardrop.cap) et des pcapng faits à la main, pas sur un grand corpus. Attendez-vous à des manques sur du trafic inhabituel. Les protocoles inconnus sont affichés en données brutes, pas cachés.
- Les gros fichiers sont analysés en mémoire. 20 000 paquets s'analysent en environ 2 secondes sur la machine de test. Les fichiers de plusieurs centaines de Mo seront lents ou échoueront.
- Seuls les protocoles listés plus haut sont disséqués. Les types de lien autres qu'Ethernet et IP brut ne sont pas pris en charge.

## Développement

```
npm install
npm run build     # regroupe src/app.js dans docs/app.js
npm test          # tests unitaires, node:test
npm run test:ui   # tests navigateur avec Puppeteer (Chrome requis, CHROME si ailleurs qu'en /usr/bin/google-chrome)
```

Les tests unitaires couvrent l'analyse des fichiers (pcap, pcapng, fichiers abîmés et tronqués), la dissection de chaque exemple, les allers-retours construction et dissection, les sommes de contrôle fausses, une passe de fuzzing sur des entrées aléatoires et tronquées, les boucles de compression DNS, les filtres, les leçons, le quiz, un test d'échelle à 20 000 paquets, et la couverture française (leçons, quiz, protocoles les plus courants, et l'absence de tiret cadratin). Les tests du simulateur couvrent l'apprentissage des MAC et la diffusion, l'isolation des VLAN, le routeur sur un bras avec des trames étiquetées, le routage statique entre deux routeurs, le TTL et les réponses unreachable, DHCP et DNS, les modes et abréviations de la ligne de commande, les allers-retours de configuration, l'enregistrement et le chargement, la protection contre les boucles, et le fait que chaque trame simulée se dissèque sans erreur. Chaque laboratoire d'exemple est résolu par un script dans un test. Les tests navigateur couvrent toute l'interface sur un écran d'ordinateur et sur une fenêtre de téléphone de 390 px, y compris une vérification de débordement horizontal.

`docs/` contient le site construit, servi par GitHub Pages. Aucune dépendance à l'exécution.

## Licence

MIT
