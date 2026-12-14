"""
ÉTAPE 3 : Cartographie MITRE ATT&CK des datasets OTRF.
Ce script vérifie automatiquement la présence d'indicateurs clés dans les logs
de data/ et génère le tableau de cartographie MITRE ATT&CK dans results/mitre_mapping.csv.
"""

import os
import glob
import pandas as pd


def charger_tous_les_logs():
    """Charge et fusionne les 3 fichiers JSON de data/ dans un seul DataFrame."""
    fichiers = sorted(glob.glob(os.path.join("data", "*.json")))
    dfs = []
    for f in fichiers:
        df = pd.read_json(f, lines=True)
        df["SourceDataset"] = os.path.basename(f)
        dfs.append(df)
    return pd.concat(dfs, ignore_index=True)


def verifier_techniques(df):
    """Vérifie par des requêtes simples si chaque technique ATT&CK est présente dans les logs."""
    cmd = df["CommandLine"].fillna("").astype(str) if "CommandLine" in df else pd.Series([""] * len(df))
    img = df["Image"].fillna("").astype(str) if "Image" in df else pd.Series([""] * len(df))
    target_img = df["TargetImage"].fillna("").astype(str) if "TargetImage" in df else pd.Series([""] * len(df))
    src_img = df["SourceImage"].fillna("").astype(str) if "SourceImage" in df else pd.Series([""] * len(df))
    dest_port = df["DestinationPort"] if "DestinationPort" in df else pd.Series([None] * len(df))

    # Liste des 12 techniques du périmètre d'audit CYBERCORP :
    # 9 techniques réellement observées dans les 3 datasets OTRF + 3 techniques hors périmètre (angles morts de collecte)
    catalogue = [
        {
            "Technique": "T1059.005 - Visual Basic (VBS)",
            "Tactique": "Execution",
            "LogSourceNecessaire": "Sysmon EventID 1 / Security 4688 (Process Creation)",
            "Presente": "oui" if ((df["EventID"] == 1) & img.str.contains("wscript.exe", case=False)).any() else "non",
        },
        {
            "Technique": "T1059.001 - PowerShell",
            "Tactique": "Execution",
            "LogSourceNecessaire": "Sysmon EventID 1 / PowerShell 4103, 4104, 800",
            "Presente": "oui" if ((df["EventID"] == 1) & img.str.contains("powershell.exe", case=False)).any() else "non",
        },
        {
            "Technique": "T1059.003 - Windows Command Shell (cmd.exe)",
            "Tactique": "Execution",
            "LogSourceNecessaire": "Sysmon EventID 1 / Security 4688",
            "Presente": "oui" if ((df["EventID"] == 1) & img.str.contains("cmd.exe", case=False)).any() else "non",
        },
        {
            "Technique": "T1027 - Obfuscated Files or Information (-enc Base64)",
            "Tactique": "Defense Evasion",
            "LogSourceNecessaire": "Sysmon EventID 1 (CommandLine) / PowerShell 4104",
            "Presente": "oui" if cmd.str.contains(r"-enc\b", case=False, regex=True).any() else "non",
        },
        {
            "Technique": "T1562.001 - Impair Defenses (Bypass AMSI / ScriptBlockLogging)",
            "Tactique": "Defense Evasion",
            "LogSourceNecessaire": "PowerShell Script Block Logging (EventID 4104) / Sysmon EventID 1",
            "Presente": "oui" if ((df["EventID"] == 4104) & df["ScriptBlockText"].fillna("").astype(str).str.contains("amsi", case=False)).any() or cmd.str.contains("SQBmACg", case=False).any() else "non",
        },
        {
            "Technique": "T1033 - System Owner/User Discovery (whoami)",
            "Tactique": "Discovery",
            "LogSourceNecessaire": "Sysmon EventID 1 / Security 4688",
            "Presente": "oui" if ((df["EventID"] == 1) & img.str.contains("whoami.exe", case=False)).any() else "non",
        },
        {
            "Technique": "T1003.001 - OS Credential Dumping: LSASS Memory",
            "Tactique": "Credential Access",
            "LogSourceNecessaire": "Sysmon EventID 10 (ProcessAccess sur lsass.exe)",
            "Presente": "oui" if ((df["EventID"] == 10) & target_img.str.contains("lsass.exe", case=False) & src_img.str.contains("powershell.exe", case=False)).any() else "non",
        },
        {
            "Technique": "T1569.002 - System Services: Service Execution (PsExec)",
            "Tactique": "Execution",
            "LogSourceNecessaire": "System EventID 7045 / Security 4697 / Sysmon EventID 1 (services.exe)",
            "Presente": "oui" if df["EventID"].isin([7045, 4697]).any() else "non",
        },
        {
            "Technique": "T1021.002 - Remote Services: SMB / Admin Shares & RPC",
            "Tactique": "Lateral Movement",
            "LogSourceNecessaire": "Security 4624 (LogonType 3), 5140/5145 / Sysmon EventID 3 (ports 135, 445)",
            "Presente": "oui" if ((df["EventID"] == 3) & (dest_port == 135)).any() and (df["EventID"] == 4624).any() else "non",
        },
        {
            "Technique": "T1071.001 - Application Layer Protocol: Web Protocols (C2 HTTP)",
            "Tactique": "Command and Control",
            "LogSourceNecessaire": "Sysmon EventID 3 (NetworkConnect) / Proxy Web",
            "Presente": "oui" if ((df["EventID"] == 3) & img.str.contains("powershell.exe", case=False) & (dest_port == 80)).any() else "non",
        },
        {
            "Technique": "T1110 - Brute Force (échecs d'authentification)",
            "Tactique": "Credential Access",
            "LogSourceNecessaire": "Security EventID 4625 (Failed Logon)",
            "Presente": "oui" if (df["EventID"] == 4625).any() else "non",
        },
        {
            "Technique": "T1053.005 - Scheduled Task/Job (persistance par tâche planifiée)",
            "Tactique": "Persistence",
            "LogSourceNecessaire": "Security EventID 4698 / TaskScheduler 106",
            "Presente": "oui" if (df["EventID"] == 4698).any() else "non",
        },
        {
            "Technique": "T1566.001 - Phishing: Spearphishing Attachment",
            "Tactique": "Initial Access",
            "LogSourceNecessaire": "Logs passerelle Email (SMTP/O365) / Proxy",
            "Presente": "non",
        },
    ]

    return pd.DataFrame(catalogue)


def main():
    os.makedirs("results", exist_ok=True)
    df = charger_tous_les_logs()
    tableau = verifier_techniques(df)
    chemin_csv = os.path.join("results", "mitre_mapping.csv")
    tableau.to_csv(chemin_csv, index=False, encoding="utf-8-sig")

    print("=== CARTOGRAPHIE MITRE ATT&CK (CYBERCORP) ===")
    print(tableau.to_string(index=False))
    print(f"\nTableau sauvegardé dans : {chemin_csv}")


if __name__ == "__main__":
    main()
