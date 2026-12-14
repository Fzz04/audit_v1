---
# RAPPORT D'AUDIT DE L'EFFICACITÉ GLOBALE D'UN SOC
### Cas d'étude : Entreprise CYBERCORP

| Information | Détail |
| :--- | :--- |
| **Client** | CYBERCORP (Simulation académique) |
| **Objet** | Évaluation de la chaîne **Collecte → Détection → Corrélation → Investigation** |
| **Référentiel utilisé** | MITRE ATT&CK® (Enterprise — Windows) |
| **Source des données** | OTRF Security Datasets (jeux de données publics de simulations d'attaques, format JSON) |
| **Date du rapport** | 30 novembre 2026 |
| **Statut** | Version finale |

---

## Table des matières
1. [Contexte CYBERCORP et objectifs de l'audit](#1-contexte-cybercorp-et-objectifs-de-laudit)
2. [Méthodologie](#2-méthodologie)
3. [Résultats de l'audit sur les 4 volets](#3-résultats-de-laudit-sur-les-4-volets)
4. [Analyse des angles morts et des faux positifs](#4-analyse-des-angles-morts-et-des-faux-positifs)
5. [Recommandations d'amélioration du SOC](#5-recommandations-damélioration-du-soc)
6. [Conclusion](#6-conclusion)
7. [Annexe — Résumé pour la présentation orale](#7-annexe--résumé-pour-la-présentation-orale)

---

## 1. Contexte CYBERCORP et objectifs de l'audit

L'entreprise **CYBERCORP** souhaite évaluer objectivement l'efficacité de son **SOC** (*Security Operations Center*). En effet, déployer des outils de supervision ne garantit pas à lui seul qu'une cyberattaque réelle sera repérée à temps : il faut vérifier que les journaux d'événements (*logs*) nécessaires arrivent bien dans le **SIEM**, que les règles de détection sont pertinentes et sans bruit excessif, et que les analystes peuvent reconstituer le fil complet d'une intrusion.

Cet audit répond à une question centrale : **si un attaquant compromet un poste Windows chez CYBERCORP, vole des identifiants et se propage vers une autre machine, le SOC voit-il toute la chaîne d'attaque ?**

L'évaluation porte sur **4 volets complémentaires** :
1. **Collecte** : les logs requis sont-ils présents, complets et exploitables ?
2. **Détection** : nos règles au format Sigma repèrent-elles les techniques d'attaque ?
3. **Corrélation** : peut-on relier plusieurs signaux faibles en incidents à haute confiance ?
4. **Investigation** : les logs permettent-ils de reconstruire la chronologie exacte (*timeline*) d'une attaque ?

---

## 2. Méthodologie

### 2.1 Jeu de données utilisé (OTRF Security Datasets)
L'audit repose exclusivement sur **3 jeux de données publics** issus du projet *Open Threat Research Forge (OTRF) Security Datasets*, simulant sans risque des attaques réalistes sur un environnement Windows Active Directory (`theshire.local`) :

| Scénario simulé | Fichier JSON analysé | Événements | Rôle dans l'audit |
| :--- | :--- | :---: | :--- |
| **Exécution VBS / PowerShell** | `empire_launcher_vbs_2020-09-04160940.json` | 2 067 | Tester la détection d'exécution initiale par script |
| **Vol d'identifiants (LSASS)** | `empire_mimikatz_logonpasswords_2020-08-07103224.json` | 6 026 | Tester la détection d'accès mémoire à `lsass.exe` |
| **Mouvement latéral (PsExec)** | `empire_psexec_dcerpc_tcp_svcctl_2020-09-20121608.json` | 4 348 | Tester la détection d'une propagation entre postes |
| **Total combiné** | **3 fichiers** | **12 441** | **Périmètre complet analysé** |

### 2.2 Outils et approche technique
- **Python (`3.14.8`)** dans un environnement virtuel isolé (`.venv`) avec :
  - `pandas` (`2.3.3`) pour l'exploration et la corrélation temporelle des logs JSON ;
  - `pyyaml` (`6.0.4`) pour charger les **7 règles de détection Sigma YAML** ;
  - `matplotlib` (`3.11.2`) pour générer les visualisations d'audit.
- **Périmètre MITRE ATT&CK** : **13 techniques** représentatives du risque CYBERCORP ont été cartographiées (dont **10 techniques présentes** dans les logs OTRF et **3 techniques absentes** servant à évaluer les manques de visibilité périmétrique).

---

## 3. Résultats de l'audit sur les 4 volets

### 3.1 Volet 1 — Collecte et qualité des logs
- **Points forts** :
  - La télémétrie sur les postes Windows est riche : **Sysmon** (`EventID 1, 3, 7, 10, 12, 13`), **Windows Security** (`4624, 4688, 4697, 4769, 5140, 5145, 5156`), **System** (`7045`) et **PowerShell** (`4103, 4104, 800`) sont collectés.
  - Les champs essentiels à l'analyse (`Hostname`, `Image`, `ParentImage`, `CommandLine`, `User`, `TargetImage`, `SourceImage`, `DestinationIp`, `DestinationPort`) sont exploitables.
- **Faiblesses constatées (qualité de données)** :
  - **Casse incohérente** : le champ `Channel` apparaît tantôt sous la forme `Security`, tantôt `security` dans le dataset PsExec.
  - **Nommage non normalisé** : la machine cible apparaît sous `WORKSTATION6.theshire.local` (3 588 événements) et parfois sous le nom court `WORKSTATION6` (176 événements).
  - **Décalage d'horloge (*clock skew*)** : un écart d'environ **2,7 secondes** existe entre les horloges `UtcTime` de `WORKSTATION5` et `WORKSTATION6`, et ~**2 secondes** avec l'horodatage de collecte `@timestamp`.
  - **Sources absentes** : aucun log de passerelle Email, de Proxy Web ni d'échec d'authentification (`4625`) ou de tâche planifiée malveillante (`4698`).

### 3.2 Volet 2 — Détection unitaire (Règles Sigma)
**7 règles Sigma YAML** ont été écrites dans `rules/` et exécutées sur les **12 441 événements**. Elles ont généré **24 alertes** :

| Règle | Technique ATT&CK | Niveau | Alertes | Vrais Positifs (VP) | Faux Positifs (FP) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `cybercorp-rule-01` (VBS) | `T1059.005` — Visual Basic | `medium` | 1 | 1 | 0 |
| `cybercorp-rule-02` (`-enc`) | `T1027` — Obfuscated Files | `high` | 2 | 2 | 0 |
| `cybercorp-rule-03` (PS parent) | `T1059.001` — PowerShell | `high` | 2 | 2 | 0 |
| `cybercorp-rule-04` (`whoami`) | `T1033` — User Discovery | `low` | 3 | 3 | 0 |
| `cybercorp-rule-05` (LSASS) | `T1003.001` — LSASS Memory | `critical` | 13 | 1 | **12** (`svchost.exe`) |
| `cybercorp-rule-06` (Service) | `T1569.002` — Service Execution | `high` | 2 | 2 | 0 |
| `cybercorp-rule-07` (RPC/SMB) | `T1021.002` — Remote Services | `high` | 1 | 1 | 0 |
| **Total** | **7 techniques** | — | **24** | **12 (50,0 %)** | **12 (50,0 %)** |

### 3.3 Volet 3 — Corrélation multi-événements
**3 règles de corrélation** (fenêtre temporelle de **5 minutes** sur la même machine) ont été appliquées :

1. **`CORR-01` (CRITICAL)** — *Chaîne Intrusion + Vol LSASS* (`WORKSTATION5`, durée **176,95 s**, 37 événements liés) : relie les connexions PowerShell sortantes, `whoami.exe` et l'accès suspect de `powershell.exe` à `lsass.exe` (`GrantedAccess=0x1010`).
2. **`CORR-02` (CRITICAL)** — *Mouvement latéral PsExec* (`WORKSTATION6`, durée **1,64 s**, 4 événements liés) : relie l'ouverture de session réseau (`4624` `LogonType 3`), la création du service `Updater` (`4697`/`7045`) et `services.exe` → `cmd.exe`.
3. **`CORR-03` (HIGH)** — *Chaîne VBS → PowerShell obfusqué → C2* (`WORKSTATION5`, durée **4,59 s**, 3 événements liés) : relie `wscript.exe` (`launcher.vbs`), `powershell.exe -enc` et la connexion C2 vers `10.10.10.5:80`.

**Impact majeur** : la corrélation réduit les faux positifs de **50,0 %** (12 FP sur 24 alertes unitaires) à **0,0 %** (3 incidents corrélés, tous avérés).

### 3.4 Volet 4 — Mesure de l'efficacité et investigation

| Indicateur global | Résultat |
| :--- | :---: |
| **Couverture MITRE ATT&CK (périmètre de 13 techniques)** | **53,8 %** (7 / 13) |
| **Taux de détection sur les techniques présentes (10)** | **70,0 %** (7 / 10) |
| **Taux de détection par scénario d'attaque (3)** | **100,0 %** (3 / 3) |
| **Nombre d'angles morts identifiés** | **6** (3 détection + 3 collecte) |
| **Taux de faux positifs (unitaire → corrélé)** | **50,0 % → 0,0 %** |

![Couverture MITRE ATT&CK et qualité des alertes](../results/chart_mitre_coverage.png)

![Heatmap MITRE ATT&CK simplifiée](../results/chart_attck_heatmap.png)

#### Reconstitution d'investigation (Mouvement latéral PsExec — `CORR-02`)
En croisant les alertes et les logs bruts des 3 machines (`WORKSTATION5`, `MORDORDC`, `WORKSTATION6`), la chronologie complète de l'attaque du 20/09/2020 (entre `16:16:56` et `16:17:18 UTC`) a été intégralement reconstruite :
1. **`WORKSTATION5` (`172.18.39.5`)** initie via `powershell.exe` (compte `THESHIRE\pgustavo`) une connexion RPC vers `172.18.39.6:135` puis le port dynamique `:49726`.
2. **`MORDORDC`** émet un ticket Kerberos TGS (`4769`) pour `WORKSTATION6$`.
3. **`WORKSTATION6` (`172.18.39.6`)** enregistre la session réseau `4624` (`LogonType 3`) et la création du service malveillant **`Updater`** (`4697` / `7045`).
4. **`services.exe`** lance `cmd.exe` puis `powershell.exe -enc` sous le compte **`NT AUTHORITY\SYSTEM`**.
5. Le décodage Base64 et le log PowerShell `4104` révèlent la **désactivation de `ScriptBlockLogging`**, le contournement **AMSI** (`amsiInitFailed = $true`), le téléchargement d'un second stade depuis le **C2 `10.10.10.5:80` (`/news.php`)** et son exécution en mémoire (`IEX`).
6. L'attaquant exécute enfin `whoami.exe` (`16:17:18.795 UTC`) pour confirmer son contrôle en tant que `SYSTEM`.

![Timeline de l'attaque PsExec](../results/chart_attack_timeline.png)

---

## 4. Analyse des angles morts et des faux positifs

### 4.1 Les 6 angles morts identifiés
1. **3 angles morts de détection** *(les logs existent déjà, il manque uniquement la règle Sigma)* :
   - **`T1059.003` — Windows Command Shell** : `services.exe` lançant `cmd.exe` n'avait pas de règle unitaire dédiée (rattrapé uniquement par la corrélation `CORR-02`).
   - **`T1562.001` — Impair Defenses (Bypass AMSI / ScriptBlockLogging)** : pourtant visible en clair dans PowerShell `EventID 4104`.
   - **`T1071.001` — Web Protocols (C2 HTTP)** : connexions répétées de `powershell.exe` vers `10.10.10.5:80` (`Sysmon EventID 3`) non alertées unitairement.
2. **3 angles morts de collecte** *(aucune trace exploitable dans les logs audités)* :
   - **`T1566.001` — Phishing** : absence de logs de passerelle Email et de Proxy Web pour voir l'entrée initiale.
   - **`T1110` — Brute Force** : aucun événement `Security 4625` collecté ou testé.
   - **`T1053.005` — Scheduled Task** : aucun événement `Security 4698` présent pour surveiller la persistance par tâche planifiée.

### 4.2 Gestion des faux positifs
Les **12 faux positifs** observés proviennent uniquement de la règle `cybercorp-rule-05` (*Accès à `lsass.exe`*), car Windows laisse légitimement `svchost.exe` interroger `lsass.exe` (`GrantedAccess=0x1000`, `0x2000`, `0x3000`). Sans filtrage ni corrélation, 50 % des alertes reçues par les analystes étaient du bruit.

---

## 5. Recommandations d'amélioration du SOC

| Priorité | Axe | Action concrète recommandée | Gain attendu |
| :---: | :--- | :--- | :--- |
| **P1 (Haute)** | Détection | Créer 3 nouvelles règles Sigma pour **`T1562.001`** (mots-clés `amsiInitFailed`, `ScriptBlockLogging` dans `4104`), **`T1059.003`** (`services.exe` → `cmd.exe`) et **`T1071.001`** (`powershell.exe` sur ports HTTP/HTTPS externes). | Passage de **70 % à 100 %** de détection sur les techniques observables. |
| **P1 (Haute)** | Tuning | Affiner `cybercorp-rule-05` (`T1003.001`) en excluant `svchost.exe` pour les accès bénins et en ciblant les droits sensibles (`0x1010`, `0x1410`, `0x1fffff`) ou les processus non-signés / interpréteurs (`powershell.exe`). | Suppression quasi totale des **12 faux positifs**. |
| **P2 (Moyenne)** | Collecte | Intégrer les logs **passerelle Email**, **Proxy Web** et vérifier l'activation de l'audit **4625** (échecs de connexion) et **4698** (tâches planifiées) via GPO Windows. | Fermeture des **3 angles morts de collecte** (`T1566.001`, `T1110`, `T1053.005`). |
| **P2 (Moyenne)** | Normalisation | Normaliser les champs dans le pipeline d'ingestion SIEM (`Channel` en casse uniforme, `Hostname` toujours au format FQDN `machine.domaine`) et imposer une **synchronisation NTP** stricte sur tous les postes et serveurs. | Fiabilisation de la corrélation et des timelines d'investigation. |
| **P3 (Continue)** | Corrélation | Déployer en production les règles **`CORR-01`**, **`CORR-02`** et **`CORR-03`** dans le SIEM et rejouer trimestriellement des scénarios *Atomic Red Team* / OTRF (approche *Detection-as-Code*). | Maintien d'un taux de faux positifs proche de 0 % sur les incidents critiques. |

---

## 6. Conclusion

L'audit démontre que le SOC de CYBERCORP dispose déjà d'une **base de collecte Windows solide** (Sysmon, Security, PowerShell) permettant de détecter les **3 scénarios d'attaque majeurs** (Exécution VBS/PowerShell, Vol LSASS, Mouvement latéral PsExec) et de **reconstruire intégralement** la chronologie d'une compromission multi-machines.

Toutefois, avec une couverture périmétrique de **53,8 %**, **6 angles morts** et **50 % de faux positifs** sur les alertes unitaires brutes, le SOC reste vulnérable aux alertes bruyantes et aveugle sur l'accès initial (Phishing), l'évasion AMSI et la communication C2. La mise en œuvre des recommandations P1 et P2 — en particulier le *tuning* de la règle LSASS, l'ajout des 3 règles manquantes et l'industrialisation de la corrélation multi-événements — permettra de transformer ce SOC en une défense réellement proactive et fiable.

---

## 7. Annexe — Résumé pour la présentation orale

> **Support de prise de parole (~2 min 30)**
>
> *« Bonjour, j'ai réalisé l'audit de l'efficacité globale du SOC de CYBERCORP à partir de 3 jeux de données publics OTRF Security Datasets totalisant **12 441 logs Windows** (Sysmon, Security, System et PowerShell).*
>
> *Mon audit a suivi 4 axes :*
> 1. ***Collecte** : les postes Windows fournissent des traces riches, mais présentent des défauts de normalisation (casse `Security/security`, noms de machines incomplets) et un léger décalage d'horloge de ~2 à 3 secondes, sans logs Email/Proxy.*
> 2. ***Détection** : j'ai écrit **7 règles Sigma YAML** liées à MITRE ATT&CK, générant **24 alertes** : 12 vrais positifs et **12 faux positifs** causés par une règle LSASS trop large (`svchost.exe`).*
> 3. ***Corrélation** : en reliant les alertes dans une fenêtre de 5 minutes sur une même machine, mes **3 règles de corrélation** ont identifié les **3 attaques complètes avec 0 faux positif**.*
> 4. ***Investigation** : j'ai reconstitué seconde par seconde la timeline du mouvement latéral PsExec entre `WORKSTATION5`, le contrôleur de domaine `MORDORDC` et `WORKSTATION6`, jusqu'au décodage du PowerShell obfusqué qui désactive AMSI et contacte le serveur C2 `10.10.10.5`.*
>
> ***En bilan chiffré** : la couverture MITRE ATT&CK du périmètre atteint **53,8 %** (7/13 techniques), le taux de détection sur les techniques présentes est de **70 %** (100 % par scénario), et **6 angles morts** ont été identifiés (3 par manque de règles, 3 par manque de logs).*
>
> ***Mes 3 priorités pour CYBERCORP** : affiner la règle LSASS pour supprimer le bruit, ajouter les 3 règles manquantes (AMSI bypass, C2 HTTP, `services.exe -> cmd.exe`), et connecter les logs Email/Proxy tout en normalisant les horloges NTP. Merci pour votre attention ! »*
