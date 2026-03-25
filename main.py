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

def decouverte_arp(cible):
    """Balaye le réseau pour trouver les machines actives."""
    print(f"[*] Balayage ARP en cours sur {cible}...")
    requete_arp = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cible)
    reponses, non_reponses = srp(requete_arp, timeout=2, verbose=False)
    return [recu.psrc for envoye, recu in reponses]

def scan_tcp(ip_address, port):
    """Vérifie l'état d'un port TCP. Retourne True si ouvert, False sinon."""
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        result = sock.connect_ex((ip_address, port))
        
        if result == 0:
            print(f"[+] TCP {port:5} : OUVERT")
            return True
        return False
    except Exception:
        return False
    finally:
        if sock:
            sock.close()

def scan_udp(ip_address, port):
    """Vérifie l'état d'un port UDP. Retourne True si ouvert/filtré, False sinon."""
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.5) 
        sock.sendto(b"", (ip_address, port))
        
        try:
            data, addr = sock.recvfrom(1024)
            print(f"[+] UDP {port:5} : OUVERT (Réponse reçue)")
            return True
        except socket.timeout:
            print(f"[~] UDP {port:5} : OUVERT / FILTRÉ")
            return True
        except ConnectionResetError:
            return False
            
    except Exception:
        return False
    finally:
        if sock:
            sock.close()

def main():
    parser = argparse.ArgumentParser(description="Le Détecteur Hybride - ARP + Scan TCP/UDP")
    parser.add_argument("ip_target", help="Le réseau à scanner (ex: 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", help="Ports à scanner (ex: 80,443 ou 1-100). Par défaut: Top 20", default=None)
    parser.add_argument("-U", "--udp", action="store_true", help="Activer le scan UDP au lieu du TCP")
    args = parser.parse_args()

    cibles_trouvees = decouverte_arp(args.ip_target)
    
    if not cibles_trouvees:
        print("[-] Aucune machine trouvée sur ce réseau.")
        sys.exit(0)
        
    print(f"[+] {len(cibles_trouvees)} machine(s) découverte(s) !\n")

    liste_ports = parser_ports(args.ports)
    
    for cible in cibles_trouvees:
        protocole = "UDP" if args.udp else "TCP"
        print(f"[*] Démarrage du Scan {protocole} sur : {cible}")
        print(f"[*] Nombre de ports à tester : {len(liste_ports)}")
        print("-" * 45)

        ports_ouverts_count = 0 

        for port in liste_ports:
            if args.udp:
                if scan_udp(cible, port):
                    ports_ouverts_count += 1
            else:
                if scan_tcp(cible, port):
                    ports_ouverts_count += 1
        
        if ports_ouverts_count == 0:
            print(f"[-] Aucun port {protocole} ouvert n'a été trouvé sur {cible}.")
            
        print("-" * 45)
        
    print("[*] Scan réseau terminé avec succès.")

if __name__ == '__main__':
    main()