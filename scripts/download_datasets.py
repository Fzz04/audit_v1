"""
ÉTAPE 1 : Téléchargement des jeux de données OTRF Security Datasets.
Ce script télécharge 3 fichiers de logs publics (format ZIP contenant du JSON)
depuis le dépôt GitHub officiel OTRF/Security-Datasets et les extrait dans data/.
"""

import os
import zipfile
import requests

# Dossier où seront enregistrés les logs téléchargés
DOSSIER_DATA = "data"

# Liste des 3 datasets OTRF sélectionnés pour couvrir 3 grandes tactiques d'attaque :
# 1. Execution : lancement d'un script VBS et PowerShell
# 2. Credential Access : accès à la mémoire LSASS (Mimikatz) pour voler des mots de passe
# 3. Lateral Movement : déplacement vers une autre machine via PsExec / service Windows
DATASETS = {
    "01_execution_empire_launcher_vbs.zip": (
        "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/"
        "datasets/atomic/windows/execution/host/empire_launcher_vbs.zip"
    ),
    "02_credential_access_mimikatz_lsass.zip": (
        "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/"
        "datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip"
    ),
    "03_lateral_movement_psexec.zip": (
        "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/"
        "datasets/atomic/windows/lateral_movement/host/empire_psexec_dcerpc_tcp_svcctl.zip"
    ),
}


def telecharger_et_extraire():
    # On s'assure que le dossier data/ existe bien
    os.makedirs(DOSSIER_DATA, exist_ok=True)

    for nom_zip, url in DATASETS.items():
        chemin_zip = os.path.join(DOSSIER_DATA, nom_zip)
        print(f"Téléchargement de {nom_zip}...")

        # Envoi de la requête HTTP pour récupérer le fichier ZIP
        reponse = requests.get(url, timeout=60)
        reponse.raise_for_status()  # Arrête le script si le téléchargement échoue

        # Sauvegarde du fichier ZIP sur le disque
        with open(chemin_zip, "wb") as f:
            f.write(reponse.content)

        taille_ko = os.path.getsize(chemin_zip) / 1024
        print(f"  -> Enregistré ({taille_ko:.1f} Ko)")

        # Ouverture de l'archive ZIP et extraction du fichier JSON qu'elle contient
        with zipfile.ZipFile(chemin_zip, "r") as archive:
            fichiers_internes = archive.namelist()
            for fichier in fichiers_internes:
                archive.extract(fichier, DOSSIER_DATA)
                chemin_json = os.path.join(DOSSIER_DATA, fichier)
                taille_mo = os.path.getsize(chemin_json) / (1024 * 1024)
                print(f"  -> Extrait : {fichier} ({taille_mo:.2f} Mo)")


if __name__ == "__main__":
    telecharger_et_extraire()
    print("\nTéléchargement et extraction terminés avec succès !")
