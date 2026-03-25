"""
Détecteur Hybride - Network & Port Scanner
Ce script combine la découverte d'hôtes locaux (ARP) via Scapy
et un scan profond de ports (TCP/UDP) via les sockets natifs.
"""

import socket
import argparse
import sys

from scapy.all import ARP, Ether, srp

def scan_tcp(ip_address, port):
    """Vérifie l'état d'un port TCP via connect_ex."""
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.0) 
        result = sock.connect_ex((ip_address, port))
        
        if result == 0:
            print(f"[+] TCP {port:5} : OUVERT")
        else:
            print(f"[-] TCP {port:5} : FERMÉ (Code {result})")
    except Exception as e:
        sys.stderr.write(f"[!] Erreur TCP sur le port {port} : {e}\n")
    finally:
        if sock:
            sock.close()

def scan_udp(ip_address, port):
    """Vérifie l'état d'un port UDP en envoyant une charge vide."""
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2.0)
        sock.sendto(b"", (ip_address, port))
        
        try:
            data, addr = sock.recvfrom(1024)
            print(f"[+] UDP {port:5} : OUVERT (Réponse reçue !)")
        except socket.timeout:
            print(f"[~] UDP {port:5} : OUVERT / FILTRÉ (Timeout)")
        except ConnectionResetError:
            print(f"[-] UDP {port:5} : FERMÉ (Connexion refusée)")
    except Exception as e:
        sys.stderr.write(f"[!] Erreur UDP sur le port {port} : {e}\n")
    finally:
        if sock:
            sock.close()

def decouverte_arp(cible):
    """Balaye le réseau pour trouver les machines actives."""
    print(f"[*] Balayage ARP en cours sur {cible}...")
    requete_arp = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cible)
    
    reponses, non_reponses = srp(requete_arp, timeout=2, verbose=False)
    
    hôtes = [recu.psrc for envoye, recu in reponses]
    return hôtes

def main():
    parser = argparse.ArgumentParser(description="Le Détecteur Hybride - ARP + TCP/UDP")
    parser.add_argument("ip_target", help="Le réseau à scanner (ex: 192.168.1.0/24)")
    args = parser.parse_args()

    cibles_trouvees = decouverte_arp(args.ip_target)
    
    if not cibles_trouvees:
        print("[-] Aucune machine trouvée sur ce réseau.")
        sys.exit(0)
        
    print(f"[+] {len(cibles_trouvees)} machine(s) découverte(s) !\n")

    premiere_cible = cibles_trouvees[0]
    print(f"[*] Démarrage du Scan Profond sur la cible : {premiere_cible}")
    print("-" * 45)
    
    scan_tcp(premiere_cible, 22)
    scan_tcp(premiere_cible, 80)
    scan_udp(premiere_cible, 53)
    
    print("-" * 45)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Scan interrompu par l'utilisateur. Fermeture propre de l'outil.")
        sys.exit(0)