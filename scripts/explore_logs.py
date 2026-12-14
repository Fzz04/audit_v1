"""
ÉTAPE 2 : Exploration des logs OTRF avec pandas.
Ce script charge les 3 fichiers JSON extraits dans data/, affiche :
- le nombre total d'événements et de colonnes par dataset,
- les journaux sources (Channel) disponibles (Sysmon, Security, PowerShell, etc.),
- les Event IDs les plus fréquents,
- un aperçu des champs importants : Image, CommandLine, ParentImage, User, Hostname.
"""

import glob
import os
import pandas as pd

# Liste des fichiers JSON présents dans le dossier data/
FICHIERS_JSON = sorted(glob.glob(os.path.join("data", "*.json")))

# Champs clés que l'on souhaite inspecter en priorité dans un audit SOC
CHAMPS_IMPORTANTS = ["Hostname", "User", "Image", "CommandLine", "ParentImage"]


def explorer_fichier(chemin_fichier):
    """Charge un fichier JSON Lines avec pandas et affiche ses statistiques clés."""
    nom_fichier = os.path.basename(chemin_fichier)
    print("=" * 80)
    print(f"FICHIER : {nom_fichier}")
    print("=" * 80)

    # Chaque ligne du fichier est un événement JSON indépendant (lines=True)
    df = pd.read_json(chemin_fichier, lines=True)

    # 1. Dimensions du tableau (nombre de lignes = événements, nombre de colonnes = champs)
    nb_evenements, nb_colonnes = df.shape
    print(f"Nombre total d'événements : {nb_evenements}")
    print(f"Nombre total de champs (colonnes) : {nb_colonnes}")

    # 2. Sources de logs (Channel) : d'où viennent ces événements ?
    if "Channel" in df.columns:
        print("\n--- Sources de logs (Channel) ---")
        print(df["Channel"].value_counts().head(10).to_string())

    # 3. Event IDs les plus fréquents (associés à leur Channel pour éviter toute confusion)
    if "EventID" in df.columns and "Channel" in df.columns:
        print("\n--- Top 10 des Event IDs les plus fréquents ---")
        top_events = (
            df.groupby(["Channel", "EventID"])
            .size()
            .reset_index(name="Nombre")
            .sort_values(by="Nombre", ascending=False)
            .head(10)
        )
        print(top_events.to_string(index=False))

    # 4. Vérification des champs importants demandés
    print("\n--- Présence des champs importants ---")
    for champ in CHAMPS_IMPORTANTS:
        if champ in df.columns:
            nb_remplis = df[champ].notna().sum()
            print(f"  - {champ:12s} : présent ({nb_remplis} valeurs non vides)")
        else:
            print(f"  - {champ:12s} : ABSENT de ce fichier")

    # 5. Exemple concret d'événements de création de processus (Sysmon EventID == 1)
    if "EventID" in df.columns and "Channel" in df.columns:
        masque_sysmon_proc = (
            (df["Channel"] == "Microsoft-Windows-Sysmon/Operational")
            & (df["EventID"] == 1)
        )
        proc_df = df[masque_sysmon_proc]

        if not proc_df.empty:
            print(f"\n--- Exemples de créations de processus (Sysmon EventID 1 : {len(proc_df)} au total) ---")
            colonnes_dispo = [c for c in ["UtcTime", "Hostname", "User", "ParentImage", "Image", "CommandLine"] if c in proc_df.columns]
            # On affiche 3 exemples intéressants (ex. powershell, cmd, wscript, mimikatz, etc. si présents)
            echantillon = proc_df[colonnes_dispo].head(3)
            for idx, ligne in echantillon.iterrows():
                print(f"\n  [Événement #{idx}]")
                for col in colonnes_dispo:
                    valeur = str(ligne[col])
                    if len(valeur) > 160:
                        valeur = valeur[:160] + "... [tronqué]"
                    print(f"    {col:12s}: {valeur}")

    return df


def main():
    if not FICHIERS_JSON:
        print("Aucun fichier JSON trouvé dans data/. Exécutez d'abord download_datasets.py.")
        return

    tous_les_dfs = []
    for chemin in FICHIERS_JSON:
        df = explorer_fichier(chemin)
        df["SourceDataset"] = os.path.basename(chemin)
        tous_les_dfs.append(df)
        print()

    # Vue globale consolidée sur l'ensemble des 3 datasets
    df_global = pd.concat(tous_les_dfs, ignore_index=True)
    print("=" * 80)
    print("RÉSUMÉ GLOBAL DES 3 DATASETS COMBINÉS")
    print("=" * 80)
    print(f"Total d'événements combinés : {len(df_global)}")
    if "Hostname" in df_global.columns:
        print("\nMachines (Hostname) observées :")
        print(df_global["Hostname"].value_counts().to_string())


if __name__ == "__main__":
    main()
