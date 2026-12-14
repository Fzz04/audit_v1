"""
ÉTAPE 4 : Moteur simple d'exécution de règles Sigma YAML sur nos logs JSON.
Ce script :
1. Charge les 3 fichiers JSON de data/ dans un DataFrame pandas.
2. Lit chaque règle .yml du dossier rules/ avec pyyaml.
3. Filtre les événements correspondant aux critères de chaque règle.
4. Affiche toutes les alertes générées et les sauvegarde dans results/alerts.csv.
"""

import glob
import os
import pandas as pd
import yaml


def charger_logs():
    """Charge tous les fichiers JSON de data/ et ajoute la provenance (SourceDataset)."""
    fichiers = sorted(glob.glob(os.path.join("data", "*.json")))
    tableaux = []
    for chemin in fichiers:
        df = pd.read_json(chemin, lines=True)
        df["SourceDataset"] = os.path.basename(chemin)
        tableaux.append(df)
    return pd.concat(tableaux, ignore_index=True)


def appliquer_regle_sigma(df, regle):
    """Applique le bloc 'detection.selection' d'une règle YAML sur le DataFrame."""
    selection = regle["detection"]["selection"]
    # Au départ, toutes les lignes sont candidates (masque à True partout)
    masque = pd.Series(True, index=df.index)

    for cle, valeur_attendue in selection.items():
        # On sépare le nom du champ et l'opérateur éventuel (ex. 'Image|endswith')
        if "|" in cle:
            champ, operateur = cle.split("|", 1)
        else:
            champ, operateur = cle, "equals"

        # Si le champ n'existe pas du tout dans les logs, aucune ligne ne correspond
        if champ not in df.columns:
            return df.iloc[0:0]

        # On normalise la valeur attendue sous forme de liste pour traiter un seul ou plusieurs cas pareil
        valeurs = valeur_attendue if isinstance(valeur_attendue, list) else [valeur_attendue]

        if operateur == "equals":
            masque = masque & df[champ].isin(valeurs)
        elif operateur == "endswith":
            colonne_texte = df[champ].fillna("").astype(str).str.lower()
            sous_masque = pd.Series(False, index=df.index)
            for v in valeurs:
                sous_masque = sous_masque | colonne_texte.str.endswith(str(v).lower())
            masque = masque & sous_masque
        elif operateur == "contains":
            colonne_texte = df[champ].fillna("").astype(str).str.lower()
            sous_masque = pd.Series(False, index=df.index)
            for v in valeurs:
                sous_masque = sous_masque | colonne_texte.str.contains(str(v).lower(), regex=False)
            masque = masque & sous_masque

    return df[masque].copy()


def construire_detail_alerte(ligne):
    """Construit un court résumé lisible de l'événement ayant déclenché l'alerte."""
    eid = ligne.get("EventID")
    if eid == 1:
        cmd = str(ligne.get("CommandLine", ""))
        if len(cmd) > 95:
            cmd = cmd[:95] + "..."
        return f"Parent={ligne.get('ParentImage')} | Image={ligne.get('Image')} | Cmd={cmd}"
    if eid == 10:
        return f"Source={ligne.get('SourceImage')} -> Target={ligne.get('TargetImage')} (Access={ligne.get('GrantedAccess')})"
    if eid in (7045, 4697):
        return f"ServiceName={ligne.get('ServiceName')} | ImagePath={str(ligne.get('ImagePath', ''))[:80]}"
    if eid == 3:
        return f"Image={ligne.get('Image')} -> {ligne.get('DestinationIp')}:{ligne.get('DestinationPort')}"
    return f"EventID={eid}"


def main():
    os.makedirs("results", exist_ok=True)
    df = charger_logs()
    fichiers_regles = sorted(glob.glob(os.path.join("rules", "*.yml")))

    toutes_les_alertes = []

    print("=" * 85)
    print(f"EXÉCUTION DE {len(fichiers_regles)} RÈGLES DE DÉTECTION SIGMA SUR {len(df)} LOGS")
    print("=" * 85)

    for chemin_regle in fichiers_regles:
        with open(chemin_regle, "r", encoding="utf-8") as f:
            regle = yaml.safe_load(f)

        matches = appliquer_regle_sigma(df, regle)
        tech_id = regle["mitre_attack"]["technique_id"]
        tactic = regle["mitre_attack"]["tactic"]

        print(f"\n[{regle['id']}] {regle['title']} ({tech_id} / {tactic}) - Niveau: {regle['level'].upper()}")
        print(f"  -> Alertes déclenchées : {len(matches)}")

        for _, ligne in matches.iterrows():
            horodatage = ligne.get("UtcTime") if pd.notna(ligne.get("UtcTime")) else ligne.get("@timestamp")
            detail = construire_detail_alerte(ligne)
            print(f"     * {horodatage} | {ligne.get('Hostname')} | {ligne.get('SourceDataset')} | {detail}")

            toutes_les_alertes.append({
                "RuleID": regle["id"],
                "RuleTitle": regle["title"],
                "Level": regle["level"],
                "Tactic": tactic,
                "TechniqueID": tech_id,
                "Timestamp": horodatage,
                "Hostname": ligne.get("Hostname"),
                "SourceDataset": ligne.get("SourceDataset"),
                "EventID": ligne.get("EventID"),
                "SourceOrImage": ligne.get("Image") if pd.notna(ligne.get("Image")) else ligne.get("SourceImage"),
                "Detail": detail,
            })

    df_alertes = pd.DataFrame(toutes_les_alertes)
    chemin_sortie = os.path.join("results", "alerts.csv")
    df_alertes.to_csv(chemin_sortie, index=False, encoding="utf-8-sig")

    print("\n" + "=" * 85)
    print(f"TOTAL D'ALERTES GÉNÉRÉES : {len(df_alertes)}")
    print(f"Alertes enregistrées dans : {chemin_sortie}")
    print("=" * 85)


if __name__ == "__main__":
    main()
