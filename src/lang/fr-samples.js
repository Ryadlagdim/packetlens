// French for the built-in sample captures: the one-line description under each
// card, and the "what to notice" note attached to each packet. Keyed by sample
// id and packet index; anything missing stays English.
export const FR_SAMPLES = {
  http: {
    blurb: "Une connexion TCP complète vers un serveur web : poignée de main en trois temps, une requête GET, la réponse et une fermeture propre.",
    notes: {
      0: "SYN : le client demande à ouvrir une connexion et annonce ses options (MSS, échelle de fenêtre, SACK).",
      1: "SYN/ACK : le serveur accepte. Son Ack vaut le numéro de séquence du client plus un.",
      2: "ACK : la poignée de main est terminée. Chaque côté connaît maintenant le numéro de départ de l'autre.",
      3: "Les premiers octets utiles : une requête HTTP. La charge utile TCP commence juste après l'en-tête TCP.",
      4: "Le serveur acquitte les octets de la requête. Ack = Seq de la requête + longueur de la requête.",
      5: "La réponse HTTP. Le Seq de ce paquet vaut le dernier Seq du serveur plus le SYN qui a consommé un numéro.",
      6: "Le client acquitte les octets de la réponse.",
      7: "FIN : le serveur a fini d'envoyer (Connection: close). Un FIN consomme un numéro de séquence.",
      8: "Le client ferme son côté aussi, et acquitte le FIN du serveur en même temps.",
      9: "Dernier ACK. La connexion est fermée dans les deux sens.",
    },
  },
  dns: {
    blurb: "Un client qui pose six questions à son résolveur : enregistrements, chaînes de CNAME, TTL, une réponse d'erreur et des recherches inverses.",
    notes: {
      0: "Une question : « quelle est l'adresse IPv4 de www.example.com ? ». Envoyée en UDP vers le port 53. L'identifiant de transaction relie la réponse à cette question.",
      1: "La réponse contient deux enregistrements : un CNAME (un alias) et l'enregistrement A vers lequel il pointe. Chacun a son propre TTL, la durée de mise en cache.",
      2: "Les clients demandent aussi en général l'adresse IPv6 (AAAA).",
      3: "Les enregistrements d'adresse IPv6 font 16 octets.",
      4: "MX : quels serveurs acceptent le courrier de ce domaine ?",
      5: "Deux serveurs de messagerie. La préférence la plus basse gagne (10 avant 20).",
      6: "Un nom qui n'existe pas.",
      7: "Code de réponse 3 (NXDOMAIN) : le nom n'existe pas. L'enregistrement SOA dit aux résolveurs combien de temps retenir cette absence.",
      8: "Recherche inverse : une adresse IP transformée en nom sous in-addr.arpa, avec les octets inversés.",
      9: "Réponse PTR : le nom associé à cette adresse.",
      10: "Les enregistrements TXT contiennent du texte libre, souvent du SPF ou des jetons de vérification.",
      11: "La valeur TXT est une chaîne précédée de sa longueur.",
    },
  },
  'arp-icmp': {
    blurb: "Trouver la passerelle avec ARP, trois pings, une sonde traceroute dont le TTL expire, et une erreur de port injoignable.",
    notes: {
      0: "Requête ARP. Elle part en diffusion vers ff:ff:ff:ff:ff:ff parce qu'on ne connaît pas encore l'adresse MAC de la passerelle. Le champ MAC cible est à zéro.",
      1: "Réponse ARP, envoyée directement à celui qui demande. Le client peut maintenant construire des trames Ethernet vers la passerelle.",
      2: "Demande d'écho ICMP (« ping »). ICMP voyage directement dans IP, sans TCP ni UDP.",
      3: "Réponse d'écho : même identifiant, même numéro de séquence et mêmes données que la demande.",
      8: "Une sonde traceroute : UDP avec TTL = 1. Le premier routeur qui la reçoit doit la jeter.",
      9: "Time Exceeded. Le routeur qui a jeté le paquet se signale et cite le début du paquet d'origine. Traceroute s'en sert pour découvrir chaque saut.",
      10: "Un paquet UDP vers un port où personne n'écoute.",
      11: "Destination unreachable, code 3 (port injoignable). UDP n'a pas de poignée de main : c'est par ICMP que l'hôte dit « rien ici ».",
    },
  },
  tls13: {
    blurb: "Poignée de main en un aller-retour, avec le certificat caché. Construite par cette application : formats réels, contenu de remplissage là où il y aurait du chiffrement.",
    notes: {
      0: "D'abord la poignée de main TCP : TLS tourne toujours au-dessus d'une connexion TCP établie.",
      3: "Client Hello : le client liste les versions de TLS et les suites de chiffrement qu'il accepte, et le nom du serveur voulu (SNI). Le SNI part en clair.",
      5: "Server Hello choisit TLS 1.3 et une suite de chiffrement. Ensuite le reste de la poignée de main (certificat, vérification) est chiffré et ressemble à des données applicatives. Les octets ici sont du remplissage, pas un vrai certificat.",
      7: "Le message Finished du client (chiffré) et un Change Cipher Spec de compatibilité. La poignée de main est finie en un aller-retour.",
      8: "Données applicatives : une requête HTTP chiffrée. Seules la taille et le rythme sont visibles.",
      9: "Données applicatives du serveur : la réponse chiffrée.",
      10: "Un vrai TLS enverrait d'abord une alerte close_notify, chiffrée en 1.3. Elle est omise ici pour garder l'exemple court.",
    },
  },
  tls12: {
    blurb: "Poignée de main en deux allers-retours, avec le certificat visible. Construite par cette application : formats réels, contenu de remplissage là où il y aurait du chiffrement.",
    notes: {
      0: "D'abord la poignée de main TCP : TLS tourne toujours au-dessus d'une connexion TCP établie.",
      3: "Client Hello : le client liste les versions de TLS et les suites de chiffrement qu'il accepte, et le nom du serveur voulu (SNI). Le SNI part en clair.",
      5: "Server Hello (TLS 1.2), le message Certificate et Server Hello Done dans un seul segment. En TLS 1.2 le certificat est visible. Les octets du certificat ici sont du remplissage.",
      7: "Client Key Exchange, Change Cipher Spec et un Finished chiffré. L'enregistrement de 40 octets est du remplissage qui remplace le Finished chiffré.",
      8: "Le serveur répond avec son propre Change Cipher Spec et son Finished. Deux allers-retours en tout pour TLS 1.2.",
      9: "Données applicatives, chiffrées.",
      10: "Un vrai TLS enverrait d'abord une alerte close_notify, chiffrée en 1.3. Elle est omise ici pour garder l'exemple court.",
    },
  },
  ipv6: {
    blurb: "La découverte de voisins remplace ARP, un ping ICMPv6, une sollicitation de routeur et une poignée de main TCP en IPv6.",
    notes: {
      0: "Neighbor Solicitation : IPv6 n'a pas d'ARP. Ce message multicast demande qui possède une adresse lien local. La limite de sauts à 255 prouve qu'il n'a traversé aucun routeur.",
      1: "Neighbor Advertisement : la réponse porte l'adresse de couche 2. Les drapeaux S (sollicité) et O (écrasement) sont positionnés.",
      2: "Ping IPv6. La somme de contrôle ICMPv6 inclut un pseudo-en-tête avec les deux adresses IPv6.",
      6: "Router Solicitation : « y a-t-il des routeurs ? » envoyé au groupe multicast de tous les routeurs.",
      7: "TCP sur IPv6 ressemble à TCP sur IPv4. Seuls l'en-tête IP et le pseudo-en-tête de la somme de contrôle changent.",
    },
  },
  scan: {
    blurb: "À quoi ressemble un scanner sur le réseau : beaucoup de SYN vers des ports différents, suivis d'un SYN/ACK (ouvert) ou d'un RST (fermé).",
    notes: {
      0: "Un scan SYN : le scanner n'envoie que des SYN, avec une petite fenêtre de 1024, et ne termine jamais la poignée de main.",
      1: "SYN/ACK veut dire que le port est ouvert : quelque chose écoute.",
      2: "Le scanner réinitialise la connexion à moitié ouverte au lieu de la terminer, d'où le nom de scan « à moitié ouvert » ou « furtif ».",
      4: "Un RST/ACK en réponse à un SYN veut dire que le port est fermé et que rien n'y écoute.",
    },
  },
  dhcp: {
    blurb: "Discover, Offer, Request, Acknowledge : comment un nouvel appareil obtient une adresse, une passerelle et un serveur DNS.",
    notes: {
      0: "DISCOVER : une machine sans adresse crie vers tout le monde. IP source 0.0.0.0, destination 255.255.255.255 (diffusion), port UDP 68 vers 67.",
      1: "OFFER : un serveur propose une adresse (192.168.1.57), une durée de bail, une passerelle et un serveur DNS.",
      2: "REQUEST : le client accepte cette offre. C'est encore une diffusion, pour que les autres serveurs DHCP sachent que leurs offres sont refusées.",
      3: "ACK : le bail est confirmé. Le client peut utiliser 192.168.1.57. Ces quatre étapes forment DORA.",
    },
  },
  anomalies: {
    blurb: "Sommes de contrôle fausses, TTL à 1, drapeaux Xmas et NULL, une retransmission, des fragments IP, une étiquette VLAN et une capture tronquée.",
    notes: {
      0: "Somme de contrôle de l'en-tête IP volontairement fausse. Un vrai routeur jetterait ce paquet sans rien dire.",
      1: "Somme de contrôle TCP volontairement fausse. L'en-tête IP est correct, donc le paquet est routé, mais la pile TCP du destinataire le rejette.",
      2: "TTL à 1 : le prochain routeur le décrémente à 0 et jette le paquet.",
      3: "FIN, PSH et URG tous positionnés, la forme classique du « scan Xmas ». Aucune pile légitime n'envoie ça.",
      4: "Aucun drapeau : une sonde « scan NULL ». Les ports ouverts l'ignorent, les ports fermés répondent par un RST.",
      8: "Un segment de requête normal.",
      9: "Les mêmes octets encore une fois, avec le même numéro de séquence : une retransmission. L'analyseur la repère parce que des données à ce numéro ont déjà été vues.",
      10: "Premier fragment IP (More Fragments positionné, décalage 0). Ce lecteur montre les fragments mais ne les réassemble pas.",
      11: "Deuxième fragment, décalage 24. Seul le premier fragment porte l'en-tête UDP.",
      12: "Une étiquette VLAN 802.1Q ajoute 4 octets entre les adresses Ethernet et le vrai EtherType. Cette trame est sur le VLAN 20.",
      13: "Une trame coupée par la limite de capture : 90 octets sur 342 ont été enregistrés. Les sommes de contrôle ne peuvent pas être vérifiées sur un paquet tronqué.",
    },
  },
};

// The note for a sample packet, in French when we have it.
export function locNote(sampleId, index, note) {
  const s = FR_SAMPLES[sampleId];
  const fr = s && s.notes[index];
  return fr || note;
}

// The one-line description of a sample capture.
export function locBlurb(sampleId, blurb) {
  const s = FR_SAMPLES[sampleId];
  return (s && s.blurb) || blurb;
}
