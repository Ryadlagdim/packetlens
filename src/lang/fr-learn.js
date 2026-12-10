// French for the lessons and the quiz. Lessons are keyed by lesson id, quiz
// questions by their English question text; anything missing stays English.
export const FRL = {
  'tcp-handshake': {
    title: 'La poignée de main TCP en trois temps',
    intro: "Avant que la moindre donnée circule, TCP fait accorder les deux côtés sur un numéro de séquence de départ. Cela prend trois paquets.",
    actors: ['Client', 'Serveur'],
    steps: [
      ['SYN seq=x', "Le client tire un numéro de séquence initial x au hasard et envoie un segment avec seulement le drapeau SYN. Il propose aussi des options comme MSS et l'échelle de fenêtre."],
      ['SYN, ACK seq=y ack=x+1', 'Le serveur choisit son propre numéro y, acquitte x+1 (le SYN consomme un numéro de séquence) et met SYN et ACK ensemble.'],
      ['ACK ack=y+1', 'Le client acquitte y+1. Les deux côtés sont maintenant ESTABLISHED et les données peuvent circuler dans les deux sens.'],
    ],
    takeaway: "Pourquoi trois paquets ? Chaque côté doit envoyer son numéro et le faire acquitter. Le paquet du milieu fait le travail de deux (SYN + ACK).",
  },
  'tcp-close': {
    title: "La fermeture d'une connexion TCP",
    intro: "Chaque sens d'une connexion TCP se ferme séparément avec un FIN. C'est pourquoi une fermeture normale prend quatre paquets (ou trois quand le second FIN voyage avec un ACK).",
    actors: ['Client', 'Serveur'],
    steps: [
      ['FIN, ACK', "Le serveur n'a plus rien à envoyer et met FIN. Un FIN consomme un numéro de séquence."],
      ['FIN, ACK', "Le client acquitte le FIN et, comme il a fini lui aussi, met son propre FIN dans le même segment."],
      ['ACK', "Le serveur acquitte le FIN du client. Il attend ensuite (TIME-WAIT) au cas où cet ACK se perdrait et où le client renverrait son FIN."],
    ],
    takeaway: "Un RST à la place d'un FIN est une fermeture brutale : la connexion tombe d'un coup, sans acquittement.",
  },
  dns: {
    title: 'DNS : résoudre un nom',
    intro: "Votre ordinateur interroge un résolveur récursif, qui descend la hiérarchie DNS à sa place : racine, puis domaine de premier niveau, puis serveur de noms du domaine.",
    actors: ['Votre appareil', 'Résolveur', 'Racine', 'TLD .com', 'NS de example.com'],
    steps: [
      ['A www.example.com ?', "L'appareil envoie une requête UDP à son résolveur et demande la récursion (drapeau RD)."],
      ['A www.example.com ?', "Si la réponse n'est pas en cache, le résolveur interroge un serveur racine. Les racines ne connaissent pas la réponse mais savent qui gère .com."],
      ['Renvoi : demandez aux serveurs .com', "La racine répond avec les enregistrements NS de .com et leurs adresses. Pas encore de réponse, juste une direction."],
      ['A www.example.com ?', 'Le résolveur pose la même question à un serveur .com.'],
      ['Renvoi : demandez aux NS de example.com', 'Le serveur du TLD indique les serveurs de noms responsables de example.com.'],
      ['A www.example.com ?', 'Enfin, le résolveur interroge le serveur faisant autorité.'],
      ['Réponse : 93.184.216.34 TTL 300', 'Le serveur faisant autorité répond. Le TTL dit combien de secondes la réponse peut rester en cache.'],
      ['Réponse : 93.184.216.34', "Le résolveur renvoie la réponse finale, avec RA (récursion disponible). Les requêtes suivantes pour ce nom sortiront du cache jusqu'à la fin du TTL."],
    ],
    takeaway: "Seul le premier et le dernier message sont visibles sur votre propre réseau. Les étapes du milieu se passent entre le résolveur et Internet.",
  },
  tls13: {
    title: 'La poignée de main TLS 1.3',
    intro: "TLS 1.3 met en place un canal chiffré en un aller-retour. Après le Server Hello, tout est chiffré, certificat compris.",
    actors: ['Client', 'Serveur'],
    steps: [
      ['Client Hello (+ échange de clés, SNI)', "Le client liste les versions et les suites de chiffrement qu'il accepte, envoie le nom du serveur voulu (SNI, en clair) et joint déjà sa valeur publique d'échange de clés."],
      ['Server Hello (+ échange de clés)', 'Le serveur choisit TLS 1.3 et une suite de chiffrement, puis envoie sa propre valeur. Les deux côtés peuvent maintenant calculer les mêmes clés.'],
      ['{Extensions chiffrées, Certificat, Vérification, Finished}', "Les accolades veulent dire chiffré. Le serveur prouve son identité avec un certificat et une signature, puis envoie Finished. Sur le fil, cela ressemble à des données applicatives."],
      ['{Finished}', 'Le client vérifie la chaîne de certificats et envoie son propre Finished. La poignée de main est terminée.'],
      ['{Données applicatives}', "HTTP (ou n'importe quel protocole) chiffré circule. Un observateur ne voit que les tailles et le rythme."],
    ],
    takeaway: 'TLS 1.2 demande deux allers-retours et montre le certificat en clair. TLS 1.3 en demande un seul et le cache.',
  },
  arp: {
    title: "ARP : de l'adresse IP à l'adresse MAC",
    intro: "Sur un réseau Ethernet, les trames se livrent par adresse MAC. ARP est le moyen pour une machine d'apprendre l'adresse MAC qui va avec une adresse IPv4 de son propre sous-réseau.",
    actors: ['Hôte A 192.168.1.10', 'Tout le réseau local', 'Passerelle 192.168.1.1'],
    steps: [
      ['Qui a 192.168.1.1 ? Répondez à .10', "L'hôte A veut joindre la passerelle mais ne connaît que son IP. Il diffuse (ff:ff:ff:ff:ff:ff) une demande ARP."],
      ['(diffusion reçue)', "Chaque appareil du segment reçoit la diffusion. Seul le propriétaire de 192.168.1.1 répond. Les autres ignorent le message."],
      ['192.168.1.1 est à 52:54:00:12:35:02', "La passerelle répond directement à l'hôte A (en unicast) avec son adresse MAC. L'hôte A garde la paire en cache quelques minutes."],
    ],
    takeaway: "ARP n'a aucune authentification : n'importe quelle machine peut revendiquer n'importe quelle adresse. C'est la base de l'usurpation ARP. IPv6 remplace ARP par la découverte de voisins.",
  },
  dhcp: {
    title: 'DHCP : DORA',
    intro: "Un appareil qui vient d'arriver sur un réseau n'a pas d'adresse IP. DHCP lui permet d'en demander une en quatre messages.",
    actors: ['Nouvel appareil', 'Serveur DHCP'],
    steps: [
      ['DISCOVER (0.0.0.0 → 255.255.255.255)', "L'appareil diffuse depuis l'adresse 0.0.0.0, faute d'autre adresse."],
      ['OFFER yiaddr=192.168.1.57', 'Un serveur propose une adresse, une durée de bail, une passerelle et un serveur DNS.'],
      ['REQUEST 192.168.1.57', "L'appareil choisit une offre et demande cette adresse. C'est encore une diffusion, pour que les autres serveurs sachent qu'ils n'ont pas été retenus."],
      ['ACK bail 86400 s', "Le serveur confirme. L'appareil peut configurer sa pile réseau avec l'adresse et les options reçues."],
    ],
    takeaway: "DHCP utilise les ports UDP 67 (serveur) et 68 (client). Le bail est renouvelé à la moitié de sa durée.",
  },
};

// Quiz questions, keyed by the English question. Options keep their order so the
// correct answer index still works.
export const FRQ = {
  'Which TCP flags are set on the first packet of a connection?': {
    q: "Quels drapeaux TCP sont positionnés sur le premier paquet d'une connexion ?",
    opts: ['SYN', 'SYN et ACK', 'ACK', 'FIN'],
    why: "Celui qui ouvre envoie seulement SYN. SYN+ACK est le deuxième paquet.",
  },
  'The server replies to a SYN with ack = x+1. Why +1?': {
    q: 'Le serveur répond à un SYN avec ack = x+1. Pourquoi +1 ?',
    opts: ['Un SYN consomme un numéro de séquence', 'TCP compte à partir de 1', "L'en-tête a un octet de plus", "C'est la taille de la fenêtre"],
    why: "SYN et FIN consomment chacun un numéro de séquence, même s'ils ne portent aucune donnée.",
  },
  'What does a RST in answer to a SYN usually mean?': {
    q: 'Que veut dire un RST en réponse à un SYN ?',
    opts: ['Rien n\'écoute sur ce port', 'Le serveur est surchargé', 'La connexion se ferme normalement', 'Le paquet était trop gros'],
    why: "Un port fermé répond à un SYN par RST/ACK. Un port ouvert répond par SYN/ACK.",
  },
  'How many packets make up the normal TCP handshake?': {
    q: 'Combien de paquets compte la poignée de main TCP normale ?',
    opts: ['3', '2', '4', '1'],
    why: 'SYN, SYN/ACK, ACK.',
  },
  'Which transport does DNS normally use for a small query?': {
    q: 'Quel transport DNS utilise-t-il normalement pour une petite requête ?',
    opts: ['UDP port 53', 'TCP port 80', 'UDP port 67', 'ICMP'],
    why: "DNS utilise UDP 53 et bascule sur TCP 53 pour les grandes réponses ou les transferts de zone.",
  },
  'A DNS reply has reply code 3 (NXDOMAIN). What happened?': {
    q: 'Une réponse DNS porte le code 3 (NXDOMAIN). Que s\'est-il passé ?',
    opts: ['Le nom n\'existe pas', 'Le serveur a refusé', 'Le serveur a planté', 'La réponse a été tronquée'],
    why: "NXDOMAIN veut dire que le nom de domaine n'existe pas.",
  },
  'What does the TTL on a DNS record control?': {
    q: "Que contrôle le TTL d'un enregistrement DNS ?",
    opts: ['Combien de temps il peut rester en cache', 'Combien de sauts la requête peut faire', 'La vitesse de réponse du serveur', "La priorité de l'enregistrement"],
    why: 'Les résolveurs gardent la réponse pendant TTL secondes.',
  },
  'Which record type maps a name to an IPv6 address?': {
    q: 'Quel type d\'enregistrement associe un nom à une adresse IPv6 ?',
    opts: ['AAAA', 'A', 'MX', 'PTR'],
    why: 'AAAA (« quad A ») contient une adresse de 128 bits. A contient une adresse IPv4 de 32 bits.',
  },
  'What is the IPv4 TTL field for?': {
    q: 'À quoi sert le champ TTL d\'IPv4 ?',
    opts: ['Limiter le nombre de routeurs qu\'un paquet peut traverser', 'Mesurer le temps aller-retour', 'Compter les octets', 'Choisir le protocole'],
    why: "Chaque routeur le décrémente. À zéro, le paquet est jeté et un ICMP Time Exceeded repart. Traceroute s'appuie dessus.",
  },
  'Which ICMP type is an echo request (ping)?': {
    q: 'Quel type ICMP est une demande d\'écho (ping) ?',
    opts: ['8', '0', '3', '11'],
    why: 'Le type 8 est la demande, le type 0 la réponse.',
  },
  'What does an ARP request ask?': {
    q: 'Que demande une requête ARP ?',
    opts: ['Quelle adresse MAC possède cette adresse IP ?', 'Quelle est l\'IP de ce nom ?', 'Ce port est-il ouvert ?', 'Qui est le routeur ?'],
    why: 'ARP associe les adresses IPv4 aux adresses MAC sur le réseau local.',
  },
  'Why is an ARP request sent to ff:ff:ff:ff:ff:ff?': {
    q: 'Pourquoi une requête ARP part-elle vers ff:ff:ff:ff:ff:ff ?',
    opts: ['Celui qui demande ne connaît pas encore la MAC cible', 'Pour atteindre Internet', 'Parce qu\'elle est chiffrée', 'Pour éviter les routeurs'],
    why: "C'est une diffusion vers tous les appareils du segment.",
  },
  'What is the size of the Ethernet MAC address?': {
    q: "Quelle est la taille d'une adresse MAC Ethernet ?",
    opts: ['48 bits', '32 bits', '64 bits', '128 bits'],
    why: 'Six octets, écrits aa:bb:cc:dd:ee:ff.',
  },
  'Which part of TLS is sent in clear text and tells the network which site you want?': {
    q: 'Quelle partie de TLS part en clair et indique au réseau quel site vous voulez ?',
    opts: ['Le SNI dans le Client Hello', 'Le chemin HTTP', 'Le cookie', 'La clé privée du certificat'],
    why: "Le SNI (Server Name Indication) est visible, sauf si Encrypted Client Hello est utilisé.",
  },
  'How many round trips does a TLS 1.3 full handshake need?': {
    q: 'Combien d\'allers-retours demande une poignée de main TLS 1.3 complète ?',
    opts: ['1', '2', '3', '0'],
    why: 'TLS 1.2 en demande deux. TLS 1.3 un seul.',
  },
  'In a capture, which TLS record content type is encrypted application data?': {
    q: 'Dans une capture, quel type de contenu TLS correspond aux données applicatives chiffrées ?',
    opts: ['23', '22', '20', '21'],
    why: '22 est la poignée de main, 20 le changement de suite, 21 l\'alerte, 23 les données applicatives.',
  },
  'DHCP DORA stands for:': {
    q: 'DORA, dans DHCP, veut dire :',
    opts: ['Discover, Offer, Request, Acknowledge', 'Detect, Open, Route, Assign', 'Delegate, Offer, Renew, Accept', 'Discover, Open, Release, Allocate'],
    why: "L'échange en quatre messages pour obtenir une adresse.",
  },
  'What source IP does a DHCP Discover use?': {
    q: 'Quelle adresse IP source utilise un Discover DHCP ?',
    opts: ['0.0.0.0', '255.255.255.255', '192.168.1.1', '127.0.0.1'],
    why: "Le client n'a pas encore d'adresse.",
  },
  'What does the IPv4 header checksum cover?': {
    q: "Que couvre la somme de contrôle de l'en-tête IPv4 ?",
    opts: ["Seulement l'en-tête IP", 'Tout le paquet', 'Seulement les données', 'La trame Ethernet'],
    why: "TCP et UDP ont leurs propres sommes de contrôle, qui couvrent leurs données et un pseudo-en-tête.",
  },
  'A packet is 1514 bytes in a capture with snaplen 96. How many bytes are stored?': {
    q: 'Un paquet fait 1514 octets dans une capture avec snaplen 96. Combien d\'octets sont enregistrés ?',
    opts: ['96', '1514', '1418', '0'],
    why: 'Le snaplen est le nombre maximal d\'octets gardés par paquet. La longueur d\'origine reste notée.',
  },
  'Why can a live capture of your own machine show bad TCP checksums?': {
    q: 'Pourquoi une capture en direct sur votre propre machine montre-t-elle de mauvaises sommes de contrôle TCP ?',
    opts: ['Le déport de calcul les remplit plus tard dans la carte réseau', 'Le réseau est attaqué', 'TCP est cassé', 'Le Wi-Fi les abîme'],
    why: "Le système remet à la carte un paquet avec une somme provisoire, et le matériel la termine après le point de capture.",
  },
  'Which flag combination (FIN, PSH, URG together) is the "Xmas" scan?': {
    q: 'Quelle combinaison de drapeaux (FIN, PSH, URG ensemble) correspond au scan « Xmas » ?',
    opts: ['FIN, PSH, URG', 'SYN, ACK', 'RST, ACK', 'SYN only'],
    why: 'Le paquet est « illuminé comme un sapin de Noël ». Les vraies piles ne l\'envoient jamais.',
  },
  'What is the maximum TCP port number?': {
    q: 'Quel est le numéro de port TCP maximal ?',
    opts: ['65535', '1024', '32767', '255'],
    why: 'Les ports sont des valeurs de 16 bits.',
  },
  'Which well-known port does HTTPS use?': {
    q: 'Quel port bien connu HTTPS utilise-t-il ?',
    opts: ['443', '80', '8080', '22'],
    why: '80 est le HTTP en clair, 22 le SSH.',
  },
  'IPv6 replaces ARP with:': {
    q: 'IPv6 remplace ARP par :',
    opts: ['La découverte de voisins (ICMPv6)', 'DHCPv6', 'DNS', 'BGP'],
    why: 'Neighbor Solicitation et Advertisement font le même travail avec ICMPv6.',
  },
};
