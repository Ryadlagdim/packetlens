// French for the field names in the packet details tree. The decoder writes
// labels like "Source Port: 443 (https)" or "0100 .... = Version: 4", so this
// translates the name part and leaves every value exactly as it is.
export const FIELD_NAMES = {
  // Ethernet and link layer
  'Source': 'Source',
  'Destination': 'Destination',
  'Type': 'Type',
  'VLAN ID': 'ID de VLAN',
  'Priority': 'Priorité',
  'Drop eligible': 'Rejet possible',
  'Hardware type': 'Type de matériel',
  'Protocol type': 'Type de protocole',
  'Hardware size': 'Taille du matériel',
  'Hardware address length': 'Longueur d\'adresse matérielle',
  'Protocol size': 'Taille du protocole',
  'Opcode': 'Opcode',
  'Sender MAC address': 'Adresse MAC de l\'expéditeur',
  'Sender IP address': 'Adresse IP de l\'expéditeur',
  'Target MAC address': 'Adresse MAC cible',
  'Target IP address': 'Adresse IP cible',

  // IPv4 and IPv6
  'Version': 'Version',
  'Header Length': 'Longueur de l\'en-tête',
  'Differentiated Services Field': 'Champ de services différenciés',
  'DSCP': 'DSCP',
  'ECN': 'ECN',
  'Total Length': 'Longueur totale',
  'Identification': 'Identification',
  'Flags': 'Drapeaux',
  'Fragment Offset': 'Décalage de fragment',
  'Time to Live': 'Durée de vie',
  'Time to live': 'Durée de vie',
  'Protocol': 'Protocole',
  'Header Checksum': 'Somme de contrôle de l\'en-tête',
  'Source Address': 'Adresse source',
  'Destination Address': 'Adresse de destination',
  'Traffic Class': 'Classe de trafic',
  'Flow Label': 'Étiquette de flux',
  'Payload Length': 'Longueur des données',
  'Next Header': 'En-tête suivant',
  'Hop Limit': 'Limite de sauts',
  'Hops': 'Sauts',
  'Fragment data': 'Données du fragment',
  'More fragments': 'Fragments suivants',
  'Don\'t fragment': 'Ne pas fragmenter',
  'Reserved bit': 'Bit réservé',

  // TCP and UDP
  'Source Port': 'Port source',
  'Destination Port': 'Port de destination',
  'Source port': 'Port source',
  'Destination port': 'Port de destination',
  'Sequence Number': 'Numéro de séquence',
  'Sequence Number (raw)': 'Numéro de séquence (brut)',
  'Acknowledgment Number': 'Numéro d\'acquittement',
  'Acknowledgment Number (raw)': 'Numéro d\'acquittement (brut)',
  'Header Length ': 'Longueur de l\'en-tête ',
  'Window': 'Fenêtre',
  'Checksum': 'Somme de contrôle',
  'Urgent Pointer': 'Pointeur urgent',
  'Options': 'Options',
  'Fin': 'Fin',
  'Syn': 'Syn',
  'Reset': 'Réinitialisation',
  'Push': 'Push',
  'Acknowledgment': 'Acquittement',
  'Urgent': 'Urgent',
  'Congestion Window Reduced': 'Fenêtre de congestion réduite',
  'ECN-Echo': 'Écho ECN',
  'TCP payload': 'Données TCP',
  'Data': 'Données',
  'Data length': 'Longueur des données',
  'Length': 'Longueur',

  // ICMP and ICMPv6
  'Code': 'Code',

  // DNS
  'Transaction ID': 'ID de transaction',
  'Questions': 'Questions',
  'Answer RRs': 'Réponses',
  'Authority RRs': 'Autorités',
  'Additional RRs': 'Compléments',
  'Queries': 'Requêtes',
  'Answers': 'Réponses',
  'Authoritative nameservers': 'Serveurs de noms faisant autorité',
  'Additional records': 'Enregistrements complémentaires',
  'Recursion desired': 'Récursion demandée',
  'Recursion available': 'Récursion disponible',
  'Truncated': 'Tronquée',
  'Authoritative': 'Faisant autorité',
  'Reply code': 'Code de réponse',
  'Name': 'Nom',
  'Class': 'Classe',
  'Time to live ': 'Durée de vie ',
  'Address': 'Adresse',
  'AAAA Address': 'Adresse AAAA',
  'CNAME': 'CNAME',
  'Random': 'Aléatoire',

  // DHCP
  'Message type': 'Type de message',
  'Magic cookie': 'Cookie magique',
  'Your (client) IP address': 'Votre adresse IP (client)',
  'Next server IP address': 'Adresse IP du serveur suivant',
  'Relay agent IP address': 'Adresse IP de l\'agent relais',
  'Client MAC address': 'Adresse MAC du client',
  'Client IP address': 'Adresse IP du client',
  'Option': 'Option',

  // TLS and HTTP
  'Content Type': 'Type de contenu',
  'Version ': 'Version ',
  'Handshake Type': 'Type de poignée de main',
  'Handshake Protocol': 'Protocole de poignée de main',
  'Length ': 'Longueur ',
  'Cipher Suites': 'Suites de chiffrement',
  'Cipher Suites Length': 'Longueur des suites de chiffrement',
  'Cipher Suite': 'Suite de chiffrement',
  'Compression Method': 'Méthode de compression',
  'Compression Methods Length': 'Longueur des méthodes de compression',
  'Extensions Length': 'Longueur des extensions',
  'Extension': 'Extension',
  'Session ID': 'ID de session',
  'Session ID Length': 'Longueur de l\'ID de session',
  'Server Name': 'Nom du serveur',
  'Supported Versions': 'Versions prises en charge',
  'Supported Groups': 'Groupes pris en charge',
  'Selected version': 'Version choisie',
  'Key Share': 'Échange de clés',
  'Key Share (client public keys)': 'Échange de clés (clés publiques du client)',
  'ALPN': 'ALPN',
  'Certificates Length': 'Longueur des certificats',
  'Encrypted Application Data': 'Données applicatives chiffrées',
  'Encrypted Handshake Message': 'Message de poignée de main chiffré',
  'Change Cipher Spec Message': 'Message Change Cipher Spec',
  'Request Method': 'Méthode de la requête',
  'Request URI': 'URI demandée',
  'Request Version': 'Version de la requête',
  'Response Version': 'Version de la réponse',
  'Status Code': 'Code de statut',
  'Response Phrase': 'Phrase de réponse',
  'File Data': 'Données du fichier',
  'Body': 'Corps',
  'Content-Length': 'Content-Length',
  'Content-Type': 'Content-Type',
  'Host': 'Host',
  'Connection': 'Connection',
  'Server': 'Serveur',
  'User-Agent': 'User-Agent',
  'Accept': 'Accept',
  'Original packet that triggered this message': 'Paquet d\'origine à l\'origine de ce message',
  'TCP Option - Maximum segment size': 'Option TCP - Taille maximale de segment',
  'TCP Option - Window scale': 'Option TCP - Facteur d\'échelle de fenêtre',
  'TCP Option - SACK permitted': 'Option TCP - SACK autorisé',
  'TCP Option - End of Option List (EOL)': 'Option TCP - Fin de liste (EOL)',
  'TCP Option - No-Operation (NOP)': 'Option TCP - Sans opération (NOP)',
  'ICMPv6 Option (Source link-layer address)': 'Option ICMPv6 (adresse de couche liaison source)',
  'ICMPv6 Option (Target link-layer address)': 'Option ICMPv6 (adresse de couche liaison cible)',
  'MSS option': 'Option MSS',
};

const PREFIX_RE = /^([A-Za-z][A-Za-z0-9 ()\/'.+-]*?)(\s*:\s*)([\s\S]*)$/;
const BIT_RE = /^([.0-9 ]+=\s*)([A-Za-z][A-Za-z0-9 ()\/'.+-]*?)(\s*:\s*)([\s\S]*)$/;

// Translate the name inside a decoder label. Unknown names stay as they are, so
// a field the app does not know about is never mangled.
export function locLabel(s) {
  if (typeof s !== 'string' || !s) return s;
  const bit = BIT_RE.exec(s);
  if (bit) {
    const name = FIELD_NAMES[bit[2].trim()];
    return name ? bit[1] + name + bit[3] + bit[4] : s;
  }
  const m = PREFIX_RE.exec(s);
  if (m) {
    const name = FIELD_NAMES[m[1].trim()];
    if (name) return name + m[2] + m[3];
  }
  const whole = FIELD_NAMES[s.trim()];
  return whole || s;
}
