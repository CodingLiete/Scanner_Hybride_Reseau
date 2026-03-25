"""
Détecteur Hybride - Network & Port Scanner
Ce script combine la découverte d'hôtes locaux (ARP) via Scapy
et un scan profond de ports TCP via les sockets natifs.
"""

import socket
import argparse
import sys
from scapy.all import ARP, Ether, srp

def parser_ports(argument_ports):
    """
    Analyse l'entrée utilisateur pour générer une liste de ports.
    Comprend les listes (80,443) et les plages (1-1024).
    Si rien n'est fourni, retourne le Top 20 des ports Nmap.
    """
    # Le Top 20 des ports les plus scannés par défaut
    top_20_nmap = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080]
    
    if not argument_ports:
        return top_20_nmap

    ports_finaux = set()
    
    try:
        parties = argument_ports.split(',')
        for partie in parties:
            partie = partie.strip()
            if '-' in partie:
                debut, fin = partie.split('-')
                ports_finaux.update(range(int(debut), int(fin) + 1))
            else:
                ports_finaux.add(int(partie))
                
        return sorted(list(ports_finaux))
    except ValueError:
        sys.stderr.write("[!] Erreur : Format de ports invalide. Utilisez -p 80,443 ou -p 1-1024\n")
        sys.exit(1)

def scan_tcp(ip_address, port):
    """Vérifie l'état d'un port TCP via connect_ex."""
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        result = sock.connect_ex((ip_address, port))
        
        if result == 0:
            print(f"[+] TCP {port:5} : OUVERT")
        else:
            print(f"[+] TCP {port:5} : FERMÉ")
    except Exception as e:
        pass
    finally:
        if sock:
            sock.close()

def decouverte_arp(cible):
    """Balaye le réseau pour trouver les machines actives."""
    print(f"[*] Balayage ARP en cours sur {cible}...")
    requete_arp = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cible)
    reponses, non_reponses = srp(requete_arp, timeout=2, verbose=False)
    return [recu.psrc for envoye, recu in reponses]

def main():
    parser = argparse.ArgumentParser(description="Le Détecteur Hybride - ARP + Scan TCP")
    parser.add_argument("ip_target", help="Le réseau à scanner (ex: 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", help="Ports à scanner (ex: 80,443 ou 1-100). Par défaut: Top 20 Nmap", default=None)
    args = parser.parse_args()

    cibles_trouvees = decouverte_arp(args.ip_target)
    
    if not cibles_trouvees:
        print("[-] Aucune machine trouvée sur ce réseau.")
        sys.exit(0)
        
    print(f"[+] {len(cibles_trouvees)} machine(s) découverte(s) !\n")

    liste_ports = parser_ports(args.ports)
    
    for cible in  cibles_trouvees:
        print(f"[*] Démarrage du Scan TCP sur : {cible}")
        print(f"[*] Nombre de ports à tester : {len(liste_ports)}")
        print("-" * 45)

        for port in liste_ports:
            scan_tcp(cible, port)
            print("\n")
        
    print("-" * 45)
    print("[*] Scan terminé.")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Scan interrompu par l'utilisateur. Fermeture propre.")
        sys.exit(0)