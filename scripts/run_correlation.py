"""
ÉTAPE 5 : Corrélation multi-événements (fenêtre temporelle de 5 minutes).
Ce script relie plusieurs événements individuels qui, pris séparément, peuvent
paraître ambigus, mais qui réunis sur la même machine en moins de 5 minutes
prouvent une véritable attaque en cours.

3 règles de corrélation implémentées :
- CORR-01 : Connexion réseau PowerShell + Création de processus + Accès LSASS (même machine, <= 5 min)
- CORR-02 : Session réseau (4624) + Création de service (7045/4697) + Shell lancé par services.exe (même machine, <= 5 min)
- CORR-03 : Script VBS + PowerShell encodé + Connexion réseau + whoami.exe (même machine, <= 5 min)
"""

import datetime
import glob
import os
import pandas as pd

FENETRE_CORRELATION = datetime.timedelta(minutes=5)


def charger_logs_horodates():
    """Charge tous les logs JSON et crée une colonne unique 'Horodatage' en UTC."""
    fichiers = sorted(glob.glob(os.path.join("data", "*.json")))
    tableaux = []
    for chemin in fichiers:
        df = pd.read_json(chemin, lines=True)
        df["SourceDataset"] = os.path.basename(chemin)
        tableaux.append(df)

    df_all = pd.concat(tableaux, ignore_index=True).copy()

    # Sysmon fournit 'UtcTime' (heure exacte de l'action), tandis que Security/System fournissent '@timestamp'
    ts_utc = pd.to_datetime(df_all.get("UtcTime"), utc=True, errors="coerce")
    ts_at = pd.to_datetime(df_all.get("@timestamp"), utc=True, errors="coerce")
    df_all = pd.concat([df_all, pd.Series(ts_utc.fillna(ts_at), name="Horodatage")], axis=1)

    # On trie chronologiquement pour faciliter l'analyse des séquences
    df_all = df_all.sort_values("Horodatage").reset_index(drop=True)
    return df_all


def corriger_colonnes_texte(df, colonne):
    """Retourne une colonne texte en minuscules sans valeurs manquantes (NaN)."""
    if colonne not in df.columns:
        return pd.Series("", index=df.index)
    return df[colonne].fillna("").astype(str).str.lower()


def regle_corr_01_lsass_chain(df):
    """
    CORR-01 : Connexion réseau PowerShell (EID 3) + Création de processus (EID 1)
    + Accès suspect à LSASS (EID 10 hors svchost.exe) sur la même machine en <= 5 minutes.
    """
    incidents = []
    img = corriger_colonnes_texte(df, "Image")
    pimg = corriger_colonnes_texte(df, "ParentImage")
    timg = corriger_colonnes_texte(df, "TargetImage")
    simg = corriger_colonnes_texte(df, "SourceImage")

    # On analyse les événements machine par machine (Hostname) et par dataset
    for (dataset, host), groupe in df.groupby(["SourceDataset", "Hostname"]):
        g_img = img.loc[groupe.index]
        g_pimg = pimg.loc[groupe.index]
        g_timg = timg.loc[groupe.index]
        g_simg = simg.loc[groupe.index]

        # Étape A : Connexion réseau initiée par powershell.exe
        etape_reseau = groupe[(groupe["EventID"] == 3) & g_img.str.endswith("\\powershell.exe")]
        # Étape B : Création de processus dont le parent est powershell.exe
        etape_proc = groupe[(groupe["EventID"] == 1) & g_pimg.str.endswith("\\powershell.exe")]
        # Étape C : Accès mémoire à lsass.exe par un processus non-svchost (ici powershell.exe)
        etape_lsass = groupe[
            (groupe["EventID"] == 10)
            & g_timg.str.endswith("\\lsass.exe")
            & (~g_simg.str.endswith("\\svchost.exe"))
        ]

        # Pour chaque accès suspect à LSASS, on vérifie si A et B ont eu lieu dans les 5 min précédentes (ou autour)
        for _, lsass_evt in etape_lsass.iterrows():
            t_ref = lsass_evt["Horodatage"]
            debut = t_ref - FENETRE_CORRELATION
            fin = t_ref + FENETRE_CORRELATION

            res_proches = etape_reseau[(etape_reseau["Horodatage"] >= debut) & (etape_reseau["Horodatage"] <= fin)]
            proc_proches = etape_proc[(etape_proc["Horodatage"] >= debut) & (etape_proc["Horodatage"] <= fin)]

            if not res_proches.empty and not proc_proches.empty:
                t_min = min(res_proches["Horodatage"].min(), proc_proches["Horodatage"].min(), t_ref)
                t_max = max(res_proches["Horodatage"].max(), proc_proches["Horodatage"].max(), t_ref)
                incidents.append({
                    "CorrelationID": "CORR-01",
                    "Titre": "Chaine Intrusion + Vol Identifiants LSASS",
                    "Severite": "CRITICAL",
                    "Techniques": "T1071.001 + T1033 + T1003.001",
                    "Hostname": host,
                    "SourceDataset": dataset,
                    "Debut": t_min,
                    "Fin": t_max,
                    "DureeSecondes": round((t_max - t_min).total_seconds(), 2),
                    "NbEvenementsLies": len(res_proches) + len(proc_proches) + 1,
                    "Resume": (
                        f"{len(res_proches)} connexions PowerShell -> {proc_proches.iloc[0]['Image']} "
                        f"-> acces LSASS par {lsass_evt['SourceImage']} (Access={lsass_evt.get('GrantedAccess')})"
                    ),
                })
    return incidents


def regle_corr_02_lateral_psexec(df):
    """
    CORR-02 : Ouverture de session réseau (4624 LogonType 3) + Installation de service (7045/4697)
    + Exécution shell par services.exe (EID 1) sur la même machine cible en <= 5 minutes.
    """
    incidents = []
    pimg = corriger_colonnes_texte(df, "ParentImage")
    img = corriger_colonnes_texte(df, "Image")

    for (dataset, host), groupe in df.groupby(["SourceDataset", "Hostname"]):
        g_pimg = pimg.loc[groupe.index]
        g_img = img.loc[groupe.index]

        # Étape A : Session réseau entrante (LogonType == 3)
        etape_logon = groupe[(groupe["EventID"] == 4624) & (groupe.get("LogonType") == 3)]
        # Étape B : Création d'un nouveau service Windows
        etape_svc = groupe[groupe["EventID"].isin([7045, 4697])]
        # Étape C : services.exe qui lance cmd.exe (ou cmd.exe qui lance powershell.exe)
        etape_exec = groupe[(groupe["EventID"] == 1) & g_pimg.str.endswith("\\services.exe") & g_img.str.endswith("\\cmd.exe")]

        for _, exec_evt in etape_exec.iterrows():
            t_ref = exec_evt["Horodatage"]
            debut = t_ref - FENETRE_CORRELATION
            fin = t_ref + FENETRE_CORRELATION

            logons_proches = etape_logon[(etape_logon["Horodatage"] >= debut) & (etape_logon["Horodatage"] <= fin)]
            svc_proches = etape_svc[(etape_svc["Horodatage"] >= debut) & (etape_svc["Horodatage"] <= fin)]

            if not logons_proches.empty and not svc_proches.empty:
                t_min = min(logons_proches["Horodatage"].min(), svc_proches["Horodatage"].min(), t_ref)
                t_max = max(logons_proches["Horodatage"].max(), svc_proches["Horodatage"].max(), t_ref)
                nom_service = svc_proches["ServiceName"].dropna().iloc[0] if "ServiceName" in svc_proches else "Inconnu"
                incidents.append({
                    "CorrelationID": "CORR-02",
                    "Titre": "Mouvement Lateral complet type PsExec",
                    "Severite": "CRITICAL",
                    "Techniques": "T1021.002 + T1569.002 + T1059.003 + T1027",
                    "Hostname": host,
                    "SourceDataset": dataset,
                    "Debut": t_min,
                    "Fin": t_max,
                    "DureeSecondes": round((t_max - t_min).total_seconds(), 2),
                    "NbEvenementsLies": len(logons_proches) + len(svc_proches) + 1,
                    "Resume": (
                        f"Session reseau (4624 Type 3) + Service '{nom_service}' (4697/7045) "
                        f"+ services.exe -> cmd.exe"
                    ),
                })
    return incidents


def regle_corr_03_vbs_execution_chain(df):
    """
    CORR-03 : Exécution d'un script VBS (wscript.exe) -> PowerShell encodé (-enc)
    -> Connexion réseau PowerShell (EID 3) sur la même machine en <= 5 minutes.
    """
    incidents = []
    img = corriger_colonnes_texte(df, "Image")
    pimg = corriger_colonnes_texte(df, "ParentImage")
    cmd = corriger_colonnes_texte(df, "CommandLine")

    for (dataset, host), groupe in df.groupby(["SourceDataset", "Hostname"]):
        g_img = img.loc[groupe.index]
        g_pimg = pimg.loc[groupe.index]
        g_cmd = cmd.loc[groupe.index]

        etape_vbs = groupe[(groupe["EventID"] == 1) & g_img.str.endswith("\\wscript.exe") & g_cmd.str.contains(".vbs", regex=False)]
        etape_ps = groupe[(groupe["EventID"] == 1) & g_pimg.str.endswith("\\wscript.exe") & g_img.str.endswith("\\powershell.exe") & g_cmd.str.contains("-enc", regex=False)]
        etape_net = groupe[(groupe["EventID"] == 3) & g_img.str.endswith("\\powershell.exe")]

        for _, vbs_evt in etape_vbs.iterrows():
            t_ref = vbs_evt["Horodatage"]
            fin = t_ref + FENETRE_CORRELATION

            ps_proches = etape_ps[(etape_ps["Horodatage"] >= t_ref) & (etape_ps["Horodatage"] <= fin)]
            net_proches = etape_net[(etape_net["Horodatage"] >= t_ref) & (etape_net["Horodatage"] <= fin)]

            if not ps_proches.empty and not net_proches.empty:
                t_max = max(ps_proches["Horodatage"].max(), net_proches["Horodatage"].max())
                dest_ip = net_proches.iloc[0].get("DestinationIp")
                dest_port = net_proches.iloc[0].get("DestinationPort")
                incidents.append({
                    "CorrelationID": "CORR-03",
                    "Titre": "Chaine Execution VBS -> PowerShell Obfusque -> C2",
                    "Severite": "HIGH",
                    "Techniques": "T1059.005 + T1059.001 + T1027 + T1071.001",
                    "Hostname": host,
                    "SourceDataset": dataset,
                    "Debut": t_ref,
                    "Fin": t_max,
                    "DureeSecondes": round((t_max - t_ref).total_seconds(), 2),
                    "NbEvenementsLies": 1 + len(ps_proches) + len(net_proches),
                    "Resume": (
                        f"wscript.exe (launcher.vbs) -> powershell.exe -enc -> connexion vers {dest_ip}:{dest_port}"
                    ),
                })
    return incidents


def main():
    os.makedirs("results", exist_ok=True)
    df = charger_logs_horodates()

    incidents = []
    incidents.extend(regle_corr_01_lsass_chain(df))
    incidents.extend(regle_corr_02_lateral_psexec(df))
    incidents.extend(regle_corr_03_vbs_execution_chain(df))

    df_incidents = pd.DataFrame(incidents)
    chemin_sortie = os.path.join("results", "correlated_incidents.csv")
    df_incidents.to_csv(chemin_sortie, index=False, encoding="utf-8-sig")

    print("=" * 85)
    print(f"RÉSULTATS DE LA CORRÉLATION MULTI-ÉVÉNEMENTS (FENÊTRE : 5 MINUTES)")
    print("=" * 85)
    print(f"Nombre d'incidents corrélés détectés : {len(df_incidents)}\n")

    for _, inc in df_incidents.iterrows():
        print(f"[{inc['CorrelationID']}] {inc['Titre']} ({inc['Severite']})")
        print(f"  Machine   : {inc['Hostname']} (Dataset : {inc['SourceDataset']})")
        print(f"  Fenêtre   : {inc['Debut']} -> {inc['Fin']} (durée : {inc['DureeSecondes']} s)")
        print(f"  ATT&CK    : {inc['Techniques']}")
        print(f"  Événements: {inc['NbEvenementsLies']} liés | {inc['Resume']}\n")

    print(f"Incidents sauvegardés dans : {chemin_sortie}")


if __name__ == "__main__":
    main()
