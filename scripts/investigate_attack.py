"""
ÉTAPE 7 : Investigation complète d'un incident (reconstitution de timeline).
Ce script part des alertes générées à l'étape 4 (results/alerts.csv) pour le
scénario de mouvement latéral PsExec, puis va fouiller dans les logs bruts
(data/empire_psexec_dcerpc_tcp_svcctl_2020-09-20121608.json) afin de :
1. Reconstituer la chronologie complète de l'attaque (avant, pendant et après l'alerte).
2. Décoder la commande PowerShell obfusquée en Base64 (-enc).
3. Exporter la timeline d'investigation dans results/investigation_timeline.csv.
"""

import base64
import os
import pandas as pd


FICHIER_BRUT = os.path.join("data", "empire_psexec_dcerpc_tcp_svcctl_2020-09-20121608.json")
FICHIER_ALERTES = os.path.join("results", "alerts.csv")


def decoder_base64_utf16(chaine_b64):
    """Décode une commande PowerShell encodée (-enc utilise UTF-16LE en Base64)."""
    try:
        donnees = base64.b64decode(chaine_b64)
        return donnees.decode("utf-16le", errors="ignore")
    except Exception:
        return ""


def main():
    os.makedirs("results", exist_ok=True)

    # 1. Point de départ de l'analyste SOC : quelles alertes ont sonné pour ce dataset ?
    df_alertes = pd.read_csv(FICHIER_ALERTES)
    alertes_incident = df_alertes[df_alertes["SourceDataset"] == os.path.basename(FICHIER_BRUT)]

    print("=" * 85)
    print("INVESTIGATION SOC — INCIDENT MOUVEMENT LATÉRAL PSEXEC (CORR-02)")
    print("=" * 85)
    print(f"Alertes initiales reçues pour ce scénario : {len(alertes_incident)}")
    for _, a in alertes_incident.iterrows():
        print(f"  - [{a['RuleID']}] {a['Timestamp']} | {a['Hostname']} | {a['TechniqueID']} | {a['RuleTitle']}")

    # 2. Chargement des logs bruts pour reconstituer tout le contexte autour de l'incident
    df = pd.read_json(FICHIER_BRUT, lines=True)
    ts_utc = pd.to_datetime(df.get("UtcTime"), utc=True, errors="coerce")
    ts_at = pd.to_datetime(df.get("@timestamp"), utc=True, errors="coerce")
    df = pd.concat([df, pd.Series(ts_utc.fillna(ts_at), name="Horodatage")], axis=1)
    df = df.sort_values("Horodatage").reset_index(drop=True)

    # Fenêtre d'investigation ciblée autour de l'alerte (16:16:50 -> 16:17:20 UTC)
    fenetre = df[
        (df["Horodatage"] >= "2020-09-20 16:16:50+00:00")
        & (df["Horodatage"] <= "2020-09-20 16:17:20+00:00")
    ]

    # On sélectionne les événements clés multi-machines (pivot WORKSTATION5, cible WORKSTATION6, DC MORDORDC)
    timeline = []
    for _, r in fenetre.iterrows():
        eid = r["EventID"]
        host = str(r.get("Hostname", ""))
        ch = str(r.get("Channel", ""))
        ts_str = r["Horodatage"].strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"
        img = str(r.get("Image", ""))

        # Sélection des événements pertinents pour la chronologie d'investigation
        if eid == 3 and "172.18.39." in str(r.get("DestinationIp", "")) and r.get("DestinationPort") in (135, 49726):
            timeline.append({
                "Horodatage": ts_str,
                "Machine": host,
                "Source": f"{ch} ({eid})",
                "VisibiliteSOC": "Log brut / Règle R7 (si PowerShell)",
                "Phase": "1. Connexion RPC distante",
                "Detail": f"{img} : {r.get('SourceIp')} -> {r.get('DestinationIp')}:{int(r.get('DestinationPort'))} (User={r.get('User')})",
            })
        elif eid == 4769 and str(r.get("ServiceName", "")) == "WORKSTATION6$":
            timeline.append({
                "Horodatage": ts_str,
                "Machine": host,
                "Source": f"{ch} ({eid})",
                "VisibiliteSOC": "Log brut (contexte AD)",
                "Phase": "2. Demande ticket Kerberos",
                "Detail": f"Demande de ticket TGS vers {r.get('ServiceName')} (TargetUser={r.get('TargetUserName')})",
            })
        elif eid == 4624 and r.get("LogonType") == 3 and "WORKSTATION6" in host:
            timeline.append({
                "Horodatage": ts_str,
                "Machine": host,
                "Source": f"{ch} ({eid})",
                "VisibiliteSOC": "Log brut + Corrélation CORR-02",
                "Phase": "3. Ouverture session réseau",
                "Detail": f"Connexion réseau (LogonType 3) de {r.get('TargetDomainName')}\\{r.get('TargetUserName')} depuis {r.get('IpAddress')}",
            })
        elif eid in (4697, 7045):
            timeline.append({
                "Horodatage": ts_str,
                "Machine": host,
                "Source": f"{ch} ({eid})",
                "VisibiliteSOC": "Alerte R6 (T1569.002)",
                "Phase": "4. Création du service malveillant",
                "Detail": f"Service='{r.get('ServiceName')}' installé (ImagePath={str(r.get('ImagePath', ''))[:70]}...)",
            })
        elif eid == 1 and "services.exe" in str(r.get("ParentImage", "")).lower():
            timeline.append({
                "Horodatage": ts_str,
                "Machine": host,
                "Source": f"{ch} ({eid})",
                "VisibiliteSOC": "Angle mort unitaire (T1059.003) / Corrélation CORR-02",
                "Phase": "5. Exécution par services.exe",
                "Detail": f"services.exe -> {img} en tant que {r.get('User')}",
            })
        elif eid == 1 and "powershell.exe" in img.lower():
            b64_part = str(r.get("CommandLine", "")).split()[-1]
            decode = decoder_base64_utf16(b64_part)
            resume_decode = "Contient bypass ScriptBlockLogging + amsiInitFailed + téléchargement C2" if "amsi" in decode.lower() else ""
            timeline.append({
                "Horodatage": ts_str,
                "Machine": host,
                "Source": f"{ch} ({eid})",
                "VisibiliteSOC": "Alertes R2 (T1027) + R3 (T1059.001)",
                "Phase": "6. Lancement PowerShell encodé",
                "Detail": f"cmd.exe -> powershell.exe -enc ... ({resume_decode})",
            })
        elif eid == 3 and "powershell.exe" in img.lower() and r.get("DestinationPort") == 80:
            timeline.append({
                "Horodatage": ts_str,
                "Machine": host,
                "Source": f"{ch} ({eid})",
                "VisibiliteSOC": "Angle mort unitaire (T1071.001)",
                "Phase": "7. Connexion vers serveur C2",
                "Detail": f"{img} -> {r.get('DestinationIp')}:{int(r.get('DestinationPort'))} (HTTP C2)",
            })
        elif eid == 4104 and "WORKSTATION6" in host:
            timeline.append({
                "Horodatage": ts_str,
                "Machine": host,
                "Source": f"{ch} ({eid})",
                "VisibiliteSOC": "Angle mort unitaire (T1562.001)",
                "Phase": "8. Contournement AMSI & IEX",
                "Detail": "ScriptBlockText : désactivation ScriptBlockLogging + amsiInitFailed=$true + requête /news.php + IEX",
            })
        elif eid == 1 and "whoami.exe" in img.lower():
            timeline.append({
                "Horodatage": ts_str,
                "Machine": host,
                "Source": f"{ch} ({eid})",
                "VisibiliteSOC": "Alerte R4 (T1033)",
                "Phase": "9. Vérification des privilèges",
                "Detail": f"{r.get('CommandLine')} exécuté sous {r.get('User')}",
            })

    df_timeline = pd.DataFrame(timeline)
    chemin_csv = os.path.join("results", "investigation_timeline.csv")
    df_timeline.to_csv(chemin_csv, index=False, encoding="utf-8-sig")

    print("\n--- TIMELINE COMPLÈTE RECONSTITUÉE (ALERTES + LOGS BRUTS) ---")
    for i, row in df_timeline.iterrows():
        print(f"\n{i+1:02d}. [{row['Horodatage']}] {row['Phase']} ({row['Machine']})")
        print(f"    Source     : {row['Source']} | {row['VisibiliteSOC']}")
        print(f"    Observation: {row['Detail']}")

    print(f"\nTimeline sauvegardée dans : {chemin_csv}")


if __name__ == "__main__":
    main()
