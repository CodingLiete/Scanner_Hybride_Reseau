# 🔍 Détecteur Hybride - Network & Port Scanner

Un outil d'audit réseau robuste développé en Python. Ce projet combine la découverte d'hôtes sur le réseau local via le protocole ARP
et un scan de ports profond en TCP et UDP.

Conçu comme un beta projet par passion, ce script illustre l'interaction bas niveau avec les sockets systèmes et la manipulation de paquets forgés.

## 🚀 Fonctionnalités
- **Balayage ARP (Stealth) :** Découverte silencieuse et rapide des hôtes actifs sur un sous-réseau donné.
- **Scan TCP :** Vérification fiable de l'état des ports de connexion classiques (ex: SSH, HTTP, HTTPS).
- **Scan UDP :** Capacité d'audit sur les protocoles sans connexion (ex: DNS) avec gestion avancée des timeouts.
- **Architecture Modulaire :** Code structuré pour faciliter l'ajout futur de nouveaux vecteurs d'analyse.

## 🛠️ Prérequis
- **Python 3.x**
- Privilèges **Administrateur / Root** (strictement requis par `scapy` pour forger des requêtes ARP).

## 📦 Installation

1. Cloner ou télécharger le dépôt.
2. Créer un environnement virtuel (recommandé) :
   ```bash
   python -m venv env
   source env/bin/activate  # Sur Windows : env\Scripts\activate
   ```
3. Installer les dépendances :
    `pip install -r requirements.txt`

## 💻 Utilisation

L'outil se pilote directement depuis l'interface en ligne de commande.
    `python main.py <IP_CIBLE_OU_RESEAU>`

Exemple concret :
    `python main.py 192.168.1.0/24`

## ⚠️ Avertissement

**Cet outil a été développé exclusivement à des fins éducatives et d'audit autorisé**. 
L'auteur décline toute responsabilité quant à l'utilisation de ce script sur des réseaux ou des systèmes sans le consentement explicite de leurs propriétaires. Ne scannez que les infrastructures qui vous appartiennent ou pour lesquelles vous avez une autorisation écrite.

## Auteur

Développé par Elite
[Mon Github](https://github.com/CodingLiete)