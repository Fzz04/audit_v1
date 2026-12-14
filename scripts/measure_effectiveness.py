"""
ÉTAPE 6 : Mesure de l'efficacité globale du SOC et génération des graphiques.
Ce script :
1. Calcule la couverture MITRE ATT&CK, le taux de détection, les angles morts et les faux positifs.
2. Sauvegarde le bilan chiffré dans results/metrics_summary.json.
3. Génère 3 graphiques professionnels avec matplotlib dans results/ :
   - chart_mitre_coverage.png : barres de couverture + analyse VP/FP
   - chart_attck_heatmap.png  : heatmap MITRE ATT&CK simplifiée
   - chart_attack_timeline.png : timeline chronologique d'une attaque complète (PsExec)
"""

import json
import os
import pandas as pd
import matplotlib
matplotlib.use("Agg")  # Permet de sauvegarder des images PNG sans ouvrir de fenêtre graphique
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches


def calculer_metriques():
    """Calcule les indicateurs de performance du SOC à partir des résultats précédents."""
    df_map = pd.read_csv(os.path.join("results", "mitre_mapping.csv"))
    df_alerts = pd.read_csv(os.path.join("results", "alerts.csv"))
    df_corr = pd.read_csv(os.path.join("results", "correlated_incidents.csv"))

    # Extraire l'ID de technique (ex. "T1059.001") depuis "T1059.001 - PowerShell"
    df_map["TechID"] = df_map["Technique"].apply(lambda s: s.split(" - ")[0].strip())
    techniques_detectees = set(df_map["TechID"]).intersection(set(df_alerts["TechniqueID"]))

    # Statut détaillé pour chaque technique du périmètre CYBERCORP
    def definir_statut(ligne):
        if ligne["TechID"] in techniques_detectees:
            return "Detectee"
        if ligne["Presente"] == "oui":
            return "Angle mort (regle manquante)"
        return "Angle mort (log absent)"

    df_map["Statut"] = df_map.apply(definir_statut, axis=1)

    total_perimetre = len(df_map)
    total_presentes = (df_map["Presente"] == "oui").sum()
    nb_detectees = (df_map["Statut"] == "Detectee").sum()
    nb_angles_morts_total = total_perimetre - nb_detectees
    nb_angles_morts_regle = (df_map["Statut"] == "Angle mort (regle manquante)").sum()
    nb_angles_morts_collecte = (df_map["Statut"] == "Angle mort (log absent)").sum()

    # Analyse Vrais Positifs (VP) vs Faux Positifs (FP) dans les 24 alertes unitaires :
    # Dans notre audit, seule la règle 5 (accès LSASS sans exclusion) déclenche sur svchost.exe (légitime).
    masque_fp = (df_alerts["RuleID"] == "cybercorp-rule-05") & (
        df_alerts["SourceOrImage"].fillna("").str.lower().str.endswith("\\svchost.exe")
    )
    nb_fp = int(masque_fp.sum())
    nb_vp = int(len(df_alerts) - nb_fp)

    # Taux de détection :
    # - Par technique présente dans les logs : techniques détectées / techniques présentes
    # - Par scénario d'attaque testé (les 3 datasets) : 3 / 3 = 100 %
    taux_couverture_perimetre = round((nb_detectees / total_perimetre) * 100, 1)
    taux_detection_techniques = round((nb_detectees / total_presentes) * 100, 1)
    taux_detection_scenarios = 100.0
    taux_fp_unitaire = round((nb_fp / len(df_alerts)) * 100, 1)

    metriques = {
        "techniques_perimetre_total": int(total_perimetre),
        "techniques_presentes_logs": int(total_presentes),
        "techniques_detectees": int(nb_detectees),
        "couverture_mitre_perimetre_pct": taux_couverture_perimetre,
        "taux_detection_techniques_presentes_pct": taux_detection_techniques,
        "taux_detection_scenarios_pct": taux_detection_scenarios,
        "angles_morts_total": int(nb_angles_morts_total),
        "angles_morts_detection": int(nb_angles_morts_regle),
        "angles_morts_collecte": int(nb_angles_morts_collecte),
        "alertes_unitaires_total": int(len(df_alerts)),
        "vrais_positifs_unitaires": nb_vp,
        "faux_positifs_unitaires": nb_fp,
        "taux_faux_positifs_unitaires_pct": taux_fp_unitaire,
        "incidents_correles_total": int(len(df_corr)),
        "faux_positifs_correles": 0,
    }

    with open(os.path.join("results", "metrics_summary.json"), "w", encoding="utf-8") as f:
        json.dump(metriques, f, indent=2, ensure_ascii=False)

    return df_map, df_alerts, df_corr, metriques


def generer_graphique_couverture(df_map, metriques):
    """Graphique 1 : Barres de couverture par tactique ATT&CK + comparatif VP / FP."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5.5), gridspec_kw={"width_ratios": [1.5, 1]})

    # Sous-graphique gauche : couverture par tactique MITRE ATT&CK
    tableau_tactiques = pd.crosstab(df_map["Tactique"], df_map["Statut"])
    colonnes_ordre = ["Detectee", "Angle mort (regle manquante)", "Angle mort (log absent)"]
    for col in colonnes_ordre:
        if col not in tableau_tactiques.columns:
            tableau_tactiques[col] = 0
    tableau_tactiques = tableau_tactiques[colonnes_ordre]

    couleurs = ["#2ecc71", "#f39c12", "#e74c3c"]
    tableau_tactiques.plot(kind="barh", stacked=True, color=couleurs, ax=ax1, edgecolor="white")
    ax1.set_title("Couverture MITRE ATT&CK par tactique", fontsize=12, fontweight="bold")
    ax1.set_xlabel("Nombre de techniques")
    ax1.set_ylabel("Tactique ATT&CK")
    ax1.legend(title="Statut", loc="lower right", fontsize=8.5)
    ax1.grid(axis="x", linestyle="--", alpha=0.4)

    # Sous-graphique droit : comparaison Alertes unitaires (VP vs FP) vs Corrélation
    categories = ["Alertes\nunitaires", "Incidents\ncorrélés"]
    vp_vals = [metriques["vrais_positifs_unitaires"], metriques["incidents_correles_total"]]
    fp_vals = [metriques["faux_positifs_unitaires"], metriques["faux_positifs_correles"]]

    x = [0, 1]
    ax2.bar(x, vp_vals, width=0.45, label="Vrais Positifs (VP)", color="#27ae60")
    ax2.bar(x, fp_vals, width=0.45, bottom=vp_vals, label="Faux Positifs (FP)", color="#e67e22")
    ax2.set_xticks(x)
    ax2.set_xticklabels(categories, fontsize=10)
    ax2.set_ylabel("Nombre d'alertes / incidents")
    ax2.set_title("Qualité des alertes (VP vs FP)", fontsize=12, fontweight="bold")
    ax2.legend(loc="upper right", fontsize=9)
    ax2.grid(axis="y", linestyle="--", alpha=0.4)

    for i, (v, fp) in enumerate(zip(vp_vals, fp_vals)):
        ax2.text(i, v / 2, f"{v} VP", ha="center", va="center", color="white", fontweight="bold")
        if fp > 0:
            ax2.text(i, v + fp / 2, f"{fp} FP", ha="center", va="center", color="white", fontweight="bold")

    plt.suptitle("Audit SOC CYBERCORP — Couverture et Qualité de Détection", fontsize=14, fontweight="bold")
    plt.tight_layout()
    chemin = os.path.join("results", "chart_mitre_coverage.png")
    plt.savefig(chemin, dpi=150)
    plt.close()
    print(f"Graphique généré : {chemin}")


def generer_heatmap_attck(df_map):
    """Graphique 2 : Heatmap MITRE ATT&CK simplifiée (matrice tactiques x techniques)."""
    tactiques_ordre = [
        "Initial Access",
        "Execution",
        "Persistence",
        "Defense Evasion",
        "Credential Access",
        "Discovery",
        "Lateral Movement",
        "Command and Control",
    ]
    # Code couleur : 2 = Détectée (vert), 1 = Angle mort règle (orange), 0 = Angle mort collecte (rouge)
    score_map = {
        "Detectee": 2,
        "Angle mort (regle manquante)": 1,
        "Angle mort (log absent)": 0,
    }
    couleur_map = {2: "#2ecc71", 1: "#f39c12", 0: "#e74c3c"}

    # Noms courts lisibles pour la heatmap (évite les mots coupés)
    noms_courts = {
        "T1566.001": "Phishing (Pièce jointe)",
        "T1059.005": "Visual Basic (VBS)",
        "T1059.001": "PowerShell",
        "T1059.003": "Windows Shell (cmd)",
        "T1569.002": "Service Execution",
        "T1053.005": "Scheduled Task",
        "T1027": "Code obfusqué (-enc)",
        "T1562.001": "Bypass AMSI/Logging",
        "T1003.001": "LSASS Memory Dump",
        "T1110": "Brute Force (4625)",
        "T1033": "Découverte (whoami)",
        "T1021.002": "SMB / RPC Latéral",
        "T1071.001": "C2 Web (HTTP :80)",
    }

    # Regrouper les techniques par tactique
    par_tactique = {t: [] for t in tactiques_ordre}
    for _, r in df_map.iterrows():
        t = r["Tactique"]
        if t in par_tactique:
            tid = r["TechID"]
            nom_court = noms_courts.get(tid, r["Technique"].split(" - ")[1][:22])
            par_tactique[t].append((tid, nom_court, score_map[r["Statut"]]))

    max_lignes = max(len(v) for v in par_tactique.values())

    fig, ax = plt.subplots(figsize=(14.5, 5.2))
    ax.set_xlim(0, len(tactiques_ordre))
    ax.set_ylim(0, max_lignes)
    ax.invert_yaxis()

    for col_idx, tactique in enumerate(tactiques_ordre):
        items = par_tactique[tactique]
        for row_idx, (tid, nom, score) in enumerate(items):
            rect = mpatches.FancyBboxPatch(
                (col_idx + 0.05, row_idx + 0.08),
                0.90,
                0.84,
                boxstyle="round,pad=0.02,rounding_size=0.06",
                facecolor=couleur_map[score],
                edgecolor="white",
                linewidth=1.5,
            )
            ax.add_patch(rect)
            ax.text(
                col_idx + 0.5,
                row_idx + 0.40,
                tid,
                ha="center",
                va="center",
                color="white",
                fontsize=9.5,
                fontweight="bold",
            )
            ax.text(
                col_idx + 0.5,
                row_idx + 0.72,
                nom,
                ha="center",
                va="center",
                color="white",
                fontsize=7.6,
            )

    ax.set_xticks([i + 0.5 for i in range(len(tactiques_ordre))])
    ax.set_xticklabels(tactiques_ordre, fontsize=9.2, fontweight="bold")
    ax.tick_params(axis="x", length=0)
    ax.xaxis.tick_top()
    ax.set_yticks([])
    ax.spines[:].set_visible(False)

    legende = [
        mpatches.Patch(color="#2ecc71", label="Détectée (règle Sigma active)"),
        mpatches.Patch(color="#f39c12", label="Angle mort : règle manquante (logs présents)"),
        mpatches.Patch(color="#e74c3c", label="Angle mort : collecte manquante (logs absents)"),
    ]
    ax.legend(handles=legende, loc="upper center", bbox_to_anchor=(0.5, -0.05), ncol=3, frameon=False, fontsize=9.5)
    plt.title("Heatmap MITRE ATT&CK simplifiée — Audit SOC CYBERCORP", fontsize=13.5, fontweight="bold", pad=26)
    plt.tight_layout()
    chemin = os.path.join("results", "chart_attck_heatmap.png")
    plt.savefig(chemin, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"Graphique généré : {chemin}")


def generer_timeline_attaque():
    """Graphique 3 : Timeline chronologique verticale sans chevauchement (attaque PsExec)."""
    # Étapes réelles vérifiées dans empire_psexec_dcerpc_tcp_svcctl_2020-09-20121608.json
    etapes = [
        ("16:16:56.597 (+0.00s)", "WORKSTATION6", "services.exe lance cmd.exe (Sysmon EventID 1)", "#e74c3c"),
        ("16:16:56.620 (+0.02s)", "WORKSTATION6", "cmd.exe lance powershell.exe -enc Base64 (T1059.001 / T1027)", "#c0392b"),
        ("16:16:58.212 (+1.61s)", "WORKSTATION6", "Ouverture de session réseau Security 4624 Type 3 (@timestamp)", "#8e44ad"),
        ("16:16:58.214 (+1.62s)", "WORKSTATION6", "Création du service malveillant 'Updater' — 4697 / 7045 (T1569.002)", "#d35400"),
        ("16:16:58.794 (+2.20s)", "WORKSTATION5", "Connexion sortante PowerShell -> 172.18.39.6:135 RPC (T1021.002)", "#2980b9"),
        ("16:17:01.152 (+4.55s)", "WORKSTATION6", "PowerShell contacte le serveur C2 10.10.10.5:80 (T1071.001)", "#16a085"),
        ("16:17:18.795 (+22.20s)", "WORKSTATION6", "Exécution de whoami.exe pour vérifier les privilèges SYSTEM (T1033)", "#2c3e50"),
    ]

    fig, ax = plt.subplots(figsize=(12.5, 5.8))
    y_positions = list(range(len(etapes)))

    ax.axvline(0, color="#34495e", linewidth=2.5, zorder=1)
    for y, (horaire, host, desc, col) in zip(y_positions, etapes):
        ax.scatter(0, y, color=col, s=110, zorder=3)
        ax.plot([0, 0.25], [y, y], color=col, linewidth=1.6, zorder=2)
        ax.text(-0.12, y, horaire, ha="right", va="center", fontsize=9.2, fontweight="bold", color="#2c3e50")
        ax.text(
            0.30,
            y,
            f"[{host}]  {desc}",
            ha="left",
            va="center",
            fontsize=9.3,
            bbox=dict(boxstyle="round,pad=0.38", facecolor="#fdfefe", edgecolor=col, linewidth=1.5),
        )

    ax.set_xlim(-2.6, 8.2)
    ax.set_ylim(-0.7, len(etapes) - 0.3)
    ax.invert_yaxis()
    ax.axis("off")
    plt.title(
        "Timeline de l'attaque Mouvement Latéral PsExec (20/09/2020 — heure UTC)",
        fontsize=13,
        fontweight="bold",
        pad=12,
    )
    plt.tight_layout()
    chemin = os.path.join("results", "chart_attack_timeline.png")
    plt.savefig(chemin, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"Graphique généré : {chemin}")


def main():
    os.makedirs("results", exist_ok=True)
    df_map, df_alerts, df_corr, metriques = calculer_metriques()

    print("=" * 80)
    print("MESURE DE L'EFFICACITÉ DU SOC DE CYBERCORP")
    print("=" * 80)
    for k, v in metriques.items():
        print(f"  {k:42s}: {v}")

    print("\n--- Détail des angles morts ---")
    angles_morts = df_map[df_map["Statut"] != "Detectee"][["Technique", "Tactique", "Statut"]]
    print(angles_morts.to_string(index=False))

    print("\n--- Génération des graphiques ---")
    generer_graphique_couverture(df_map, metriques)
    generer_heatmap_attck(df_map)
    generer_timeline_attaque()


if __name__ == "__main__":
    main()
