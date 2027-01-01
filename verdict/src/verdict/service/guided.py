# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
# ruff: noqa: E501 - two catalogues of words and a stylesheet
"""The guided interface (v0.35.0): what needs a decision today, then each decision told step by step.

Two screens, after the mockup validated on 2026-12-16 (docs/guided-interface.md):

  /home     "Today": one sentence, the path of the day in four arrows (vulnerability intelligence,
            detect, decide, act), the next actions by due date, the exposure at a glance, the fix that
            cuts the most attack paths, how the run went.
  /review   the guided review: one CVE at a time, in four steps — what happened, where it touches the
            tenant, why this decision, what to do.

They compute nothing and invent nothing: every figure comes from the services that own it, and a
figure no service gives is left out or said missing. The detailed pages (/run, /decision, /exposure)
stay where they were, one click away. Same rules as every page here (`pages.py`): no script — the
steps are links —, everything printed escaped. The words are in English and French (`WORDS`), in the
client's language unless the reader asks for the other (`?lang=`).
"""

from __future__ import annotations

import datetime as dt
import json
import re
from typing import Any
from urllib.parse import urlencode, urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ngvm.ssvc import BOD_FR as ssvc_bod_fr
from ngvm.theme import INTELLIGENCE

from .pages import Safe, esc, shell

LANGS = ("en", "fr")
LEVELS = ("ACT", "ATTEND", "TRACK")
SHOWN = 5  # next actions on the first screen
STEPS = 4
REFRESH = 60  # seconds, while a run is going on
NUMBERS = {
    "en": ("No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten"),
    "fr": ("Aucune", "Une", "Deux", "Trois", "Quatre", "Cinq", "Six", "Sept", "Huit", "Neuf", "Dix"),
}
DAYS = {
    "en": ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"),
    "fr": ("Lundi", "Mardi", "Mercredi", "Jeudi", "Vendredi", "Samedi", "Dimanche"),
}
MONTHS = {
    "en": ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
           "November", "December"),
    "fr": ("janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre",
           "novembre", "décembre"),
}  # fmt: skip
RULES = {"epss": "EPSS", "bod-3d": "BOD 26-04 (3 d)", "bod-14d": "BOD 26-04 (14 d)", "mapping": "SSVC +"}

WORDS: dict[str, dict[str, str]] = {
    "en": {
        "run_of": "run of {when}", "no_run": "no run yet",
        "need_one": "One decision needs you today.", "need": "{n} decisions need you today.",
        "need_none": "Nothing waits for your decision.",
        "need_none_seen": "Nothing waits, on what is scanned.",
        "unseen": "{n} machines open to the Internet are not scanned: {names}. Their flaws are not on this page.",
        "unseen_one": "{names} is open to the Internet and not scanned. Its flaws are not on this page.",
        "via.client-certificate": "client certificate", "via.vpn": "VPN", "via.sso": "single sign-on",
        "need_unknown": "The decisions cannot be read right now.",
        "lead": "Everything else is handled or tracked. Follow the path: we walk you from what the world published to "
                "the ticket that fixes it.",
        "lead_none": "What had to be decided is decided. The path below shows what is going on.",
        "ticketed": "{n} more to act on already have their ticket.",
        "ticketed_one": "One more to act on already has its ticket.",
        "start": "Start the guided review", "path": "The path of the day",
        "detect": "Detect", "decide": "Decide", "act": "Act",
        "new_cves": "{n} new CVEs", "new_cve": "1 new CVE", "cves_unknown": "New CVEs: unknown",
        "alerts": "{n} alerts on your assets in 24 h", "alert": "1 alert on your assets in 24 h",
        "alerts_none": "no alert on your assets in 24 h",
        "read_at": "Read {when}", "never_read": "Not read yet",
        "sources": "{n} sources", "source": "1 source", "assets_n": "{n} assets", "asset_n": "1 asset",
        "fresh": "{n} fresh", "late": "{n} late ({which})", "never": "never received",
        "collected": "Last push {when}", "collected_run": "Collected by the run",
        "to_decide": "{n} to decide", "others": "{attend} to attend · {track} tracked",
        "here": "You are here",
        "tickets": "{n} tickets open", "ticket": "1 ticket open", "due_today": "{n} due today",
        "overdue_n": "{n} overdue", "nothing_due": "none due today", "send": "Next: send the fixes",
        "no_dispatch": "No ticket tool", "no_dispatch_line": "the fixes are passed on by hand",
        "next_actions": "Your next actions", "sorted": "Sorted by due date", "due": "Due", "review": "Review",
        "see_all": "See the {n} others", "see_all_one": "See the other one", "all_decisions": "See every ACT decision",
        "none_waiting": "No decision waits. The tickets open and what is tracked are one click away.",
        "glance": "Exposure at a glance", "glance_note": "Findings: one CVE on one asset",
        "since": "{d} since {day}", "stable": "stable since {day}", "one_run": "first run kept",
        "trend": "{level} over the last {n} runs: {values}",
        "raised": "Raised by the policy in this run:", "raised_by": "{n} by {rule}", "raised_none": "nothing",
        "accepted_n": "Accepted risks, left out: {n}",
        "move": "One move, biggest gain", "move_title": "Start with {name}",
        "move_paths": "It is on {n} attack paths of this run.",
        "move_must": "Every path to {targets} goes through it.", "move_end": "Its fixes cut them all at once.",
        "paths_link": "See the paths", "reached": "How it is reached", "assumed_short": "no known path",
        "on_paths": "on {n} attack paths", "on_path": "on 1 attack path", "cut_here": "chokepoint: cuts {n} paths",
        "run_title": "How the run went", "run_live": "The run is going on",
        "run_detail": "Every step in detail", "step_partial": "{step}, partial:", "step_failed": "{step}, stopped:",
        "step_no_reason": "the log of the step says why.", "stopped_figures": "The run stopped at “{step}”: the "
                          "decisions shown are those of the last run published.",
                "s.collect": "collect", "s.via": "intelligence", "s.detect": "detect", "s.assets": "assets",
        "s.triage": "triage", "s.inventory": "inventory", "s.publish": "publish", "s.dispatch": "dispatch",
        "in_days": "in {n} days", "tomorrow": "tomorrow", "today_due": "today", "overdue": "{n} d overdue",
        "no_due": "no date",
        "w.active": "exploited in the wild", "w.poc": "public exploit code", "w.none": "no known exploitation",
        "w.open": "reachable from the Internet", "w.controlled": "reachable from your own networks",
        "w.small": "hard to reach", "w.total": "gives full control of the target", "w.partial": "partial impact",
        "w.raised": "raised by the policy ({rules})",
        "t.fix": "fix available", "t.nofix": "no fix reported", "t.review": "to check",
        "guided": "Guided review", "decision_n": "Decision {i} of {n}", "not_in_queue": "Outside today's list",
        "within": "fix within {n} days", "within_one": "fix by tomorrow", "within_today": "fix today",
        "within_late": "overdue by {n} days", "of_assets": "{n} of your assets", "of_asset": "1 of your assets",
        "steps_label": "Steps of the review",
        "s1": "What happened", "s2": "Where it touches you", "s3": "Why this decision", "s4": "What to do",
        "published": "Published", "kev_since": "Listed as exploited by CISA (KEV)", "exploit": "Exploitation",
        "fix": "Fix", "updated": "Record updated", "weakness": "Weakness", "no_description": "The CVE record has no "
                          "description yet.", "record": "The CVE record",
        "zone": "zone", "owner": "owner", "mission": "mission", "why_asset": "why on this asset",
        "touched_more": "and {n} other assets", "accepted": "risk accepted ({ref})",
        "why": "Why {level}", "why_lead": "Four questions, one answer each. Read left to right.",
        "why_for": "Shown for {asset}, the most pressing of the assets touched.",
        "q.exploitation": "Exploitation", "q.automatable": "Automatable", "q.technical_impact": "Technical impact",
        "q.mission_wellbeing": "Mission & well-being", "decision": "Decision", "estimated": "estimated",
        "v.active": "Active", "v.poc": "Proof of concept", "v.none": "None known", "v.yes": "Yes", "v.no": "No",
        "v.total": "Total", "v.partial": "Partial", "v.high": "High", "v.medium": "Medium", "v.low": "Low",
        "src.kev": "CISA KEV", "src.cisa-adp": "CISA Vulnrichment", "src.gti": "Google Threat Intelligence",
        "src.llm": "read by the LLM", "src.default": "default value", "src.cvss-heuristic": "deduced from the CVSS vector",
        "src.asset-profile": "asset profile", "src.references": "references of the record", "src.assumed": "assumed",
        "pol_raised": "The policy raised it:", "pol_tree": "the tree alone said {ssvc}.",
        "pol_kept": "The policy changed nothing:", "pol_same": "the tree alone already said {ssvc}.",
        "delay": "Delay of BOD 26-04: {bod}.", "full": "The full decision",
        "pol_rules": "The policy, rule by rule", "changes": "What would change it",
        "changes_none": "No change of a single input gives another decision.",
        "do_fix": "Install {fix} on {assets}.", "do_nofix": "No fix is reported by your scanners. Follow the vendor's "
                  "advisory, and limit who can reach: {assets}.",
        "do_due": "Have it done by {day}.", "do_verify": "The next scan checks it: the decision closes by itself when "
                  "the flaw is gone.", "do_more": "and {n} more",
        "ticket_state": "Ticket", "has_ticket": "{n} of {total} findings already have a ticket.",
        "create": "Create the ticket", "no_tool": "No ticket tool is connected to this tenant: pass on the fixes above.",
        "auto_tool": "This tenant's tickets are sent by the run, not from here.",
        "accept": "Accept the risk…", "accept_how": "A risk is accepted by the client, for a limited time. Complete "
                  "this entry and propose it in exceptions.yaml of the client's project; it counts from the next run "
                  "after its approval.", "accept_why": "why, and what protects in the meantime",
        "accept_who": "who accepts, on the client's side",
        "next": "Next: {step}", "next_decision": "Next decision", "finish": "Finish: back to Today", "back": "Today",
        "empty_review": "No decision waits: the review is empty.", "unknown_cve": "The last run has no decision on {cve}.",
        "footer": "Figures from the services of the tenant, times in {tz}.",
    },
    "fr": {
        "run_of": "run de {when}", "no_run": "aucun run pour l'instant",
        "need_one": "Une décision vous attend aujourd'hui.", "need": "{n} décisions vous attendent aujourd'hui.",
        "need_none": "Rien n'attend votre décision.",
        "need_none_seen": "Rien n'attend, sur ce qui est scanné.",
        "unseen": "{n} machines ouvertes sur Internet ne sont pas scannées : {names}. Leurs failles ne sont pas ici.",
        "unseen_one": "{names} est ouverte sur Internet et n'est pas scannée. Ses failles ne sont pas ici.",
        "via.client-certificate": "certificat client", "via.vpn": "VPN", "via.sso": "authentification unique",
        "need_unknown": "Les décisions ne peuvent pas être lues pour l'instant.",
        "lead": "Tout le reste est traité ou suivi. Suivez le parcours : de ce qui vient d'être publié jusqu'au ticket "
                "qui corrige.",
        "lead_none": "Ce qui devait être décidé l'est. Le parcours ci-dessous montre où en sont les choses.",
        "ticketed": "{n} autres à traiter ont déjà leur ticket.",
        "ticketed_one": "Une autre à traiter a déjà son ticket.",
        "start": "Commencer la revue guidée", "path": "Le parcours du jour",
        "detect": "Détecter", "decide": "Décider", "act": "Agir",
        "new_cves": "{n} nouvelles CVE", "new_cve": "1 nouvelle CVE", "cves_unknown": "Nouvelles CVE : inconnu",
        "alerts": "{n} alertes sur vos actifs en 24 h", "alert": "1 alerte sur vos actifs en 24 h",
        "alerts_none": "aucune alerte sur vos actifs en 24 h",
        "read_at": "Lu {when}", "never_read": "Pas encore lu",
        "sources": "{n} sources", "source": "1 source", "assets_n": "{n} actifs", "asset_n": "1 actif",
        "fresh": "{n} à jour", "late": "{n} en retard ({which})", "never": "jamais reçue",
        "collected": "Dernier envoi {when}", "collected_run": "Collecté par le run",
        "to_decide": "{n} à décider", "others": "{attend} à surveiller de près · {track} suivies",
        "here": "Vous êtes ici",
        "tickets": "{n} tickets ouverts", "ticket": "1 ticket ouvert", "due_today": "{n} à échéance aujourd'hui",
        "overdue_n": "{n} en retard", "nothing_due": "aucun à échéance aujourd'hui",
        "send": "Ensuite : envoyer les correctifs",
        "no_dispatch": "Pas d'outil de tickets", "no_dispatch_line": "les correctifs sont transmis à la main",
        "next_actions": "Vos prochaines actions", "sorted": "Par date d'échéance", "due": "Échéance",
        "review": "Examiner",
        "see_all": "Voir les {n} autres", "see_all_one": "Voir l'autre", "all_decisions": "Voir toutes les décisions ACT",
        "none_waiting": "Aucune décision en attente. Les tickets ouverts et ce qui est suivi sont à un clic.",
        "glance": "L'exposition en un coup d'œil", "glance_note": "Constats : une CVE sur un actif",
        "since": "{d} depuis le {day}", "stable": "stable depuis le {day}", "one_run": "premier run conservé",
        "trend": "{level} sur les {n} derniers runs : {values}",
        "raised": "Relevées par la politique dans ce run :", "raised_by": "{n} par {rule}", "raised_none": "aucune",
        "accepted_n": "Risques acceptés, laissés de côté : {n}",
        "move": "Un geste, le plus grand gain", "move_title": "Commencez par {name}",
        "move_paths": "Il est sur {n} chemins d'attaque de ce run.",
        "move_must": "Tous les chemins vers {targets} passent par lui.",
        "move_end": "Ses correctifs les coupent tous d'un coup.",
        "paths_link": "Voir les chemins", "reached": "Comment on l'atteint", "assumed_short": "aucun chemin connu",
        "on_paths": "sur {n} chemins d'attaque", "on_path": "sur 1 chemin d'attaque", "cut_here": "point d'étranglement : coupe {n} chemins",
        "run_title": "Comment le run s'est passé", "run_live": "Le run est en cours",
        "run_detail": "Chaque étape en détail", "step_partial": "{step}, partiel :", "step_failed": "{step}, arrêté :",
        "step_no_reason": "le journal de l'étape dit pourquoi.", "stopped_figures": "Le run s'est arrêté à « {step} » : "
                          "les décisions affichées sont celles du dernier run publié.",
                "s.collect": "collecte", "s.via": "veille", "s.detect": "détection", "s.assets": "actifs",
        "s.triage": "triage", "s.inventory": "inventaire", "s.publish": "publication", "s.dispatch": "tickets",
        "in_days": "dans {n} jours", "tomorrow": "demain", "today_due": "aujourd'hui", "overdue": "{n} j de retard",
        "no_due": "sans date",
        "w.active": "exploitée dans la nature", "w.poc": "code d'exploitation public",
        "w.none": "aucune exploitation connue",
        "w.open": "accessible depuis Internet", "w.controlled": "accessible depuis vos réseaux",
        "w.small": "difficile à atteindre", "w.total": "donne le contrôle total de la cible",
        "w.partial": "impact partiel", "w.raised": "relevée par la politique ({rules})",
        "t.fix": "correctif disponible", "t.nofix": "aucun correctif signalé", "t.review": "à vérifier",
        "guided": "Revue guidée", "decision_n": "Décision {i} sur {n}", "not_in_queue": "Hors de la liste du jour",
        "within": "à corriger sous {n} jours", "within_one": "à corriger d'ici demain",
        "within_today": "à corriger aujourd'hui", "within_late": "en retard de {n} jours",
        "of_assets": "{n} de vos actifs", "of_asset": "1 de vos actifs",
        "steps_label": "Étapes de la revue",
        "s1": "Ce qui s'est passé", "s2": "Où cela vous touche", "s3": "Pourquoi cette décision", "s4": "Que faire",
        "published": "Publiée", "kev_since": "Déclarée exploitée par la CISA (KEV)", "exploit": "Exploitation",
        "fix": "Correctif", "updated": "Fiche mise à jour", "weakness": "Faiblesse",
        "no_description": "La fiche de la CVE n'a pas encore de description.", "record": "La fiche de la CVE",
        "zone": "zone", "owner": "responsable", "mission": "mission", "why_asset": "pourquoi sur cet actif",
        "touched_more": "et {n} autres actifs", "accepted": "risque accepté ({ref})",
        "why": "Pourquoi {level}", "why_lead": "Quatre questions, une réponse à chacune. De gauche à droite.",
        "why_for": "Présenté pour {asset}, le plus pressant des actifs touchés.",
        "q.exploitation": "Exploitation", "q.automatable": "Automatisable", "q.technical_impact": "Impact technique",
        "q.mission_wellbeing": "Mission et bien-être", "decision": "Décision", "estimated": "estimé",
        "v.active": "Active", "v.poc": "Preuve de concept", "v.none": "Aucune connue", "v.yes": "Oui", "v.no": "Non",
        "v.total": "Total", "v.partial": "Partiel", "v.high": "Fort", "v.medium": "Moyen", "v.low": "Faible",
        "src.kev": "CISA KEV", "src.cisa-adp": "CISA Vulnrichment", "src.gti": "Google Threat Intelligence",
        "src.llm": "lu par le LLM", "src.default": "valeur par défaut", "src.cvss-heuristic": "déduit du vecteur CVSS",
        "src.asset-profile": "profil de l'actif", "src.references": "références de la fiche", "src.assumed": "supposé",
        "pol_raised": "La politique l'a relevée :", "pol_tree": "l'arbre seul disait {ssvc}.",
        "pol_kept": "La politique n'a rien changé :", "pol_same": "l'arbre seul disait déjà {ssvc}.",
        "delay": "Délai de la BOD 26-04 : {bod}.", "full": "La décision complète",
        "pol_rules": "La politique, règle par règle", "changes": "Ce qui la ferait changer",
        "changes_none": "Aucun changement d'une seule entrée ne donne une autre décision.",
        "do_fix": "Installer {fix} sur {assets}.", "do_nofix": "Vos scanners ne signalent aucun correctif. Suivez l'avis "
                  "de l'éditeur, et limitez qui peut atteindre : {assets}.",
        "do_due": "Le faire avant le {day}.", "do_verify": "Le prochain scan le vérifie : la décision se clôt "
                  "d'elle-même quand la faille a disparu.", "do_more": "et {n} de plus",
        "ticket_state": "Ticket", "has_ticket": "{n} constats sur {total} ont déjà un ticket.",
        "create": "Créer le ticket", "no_tool": "Aucun outil de tickets n'est relié à ce tenant : transmettez les "
                  "correctifs ci-dessus.", "auto_tool": "Les tickets de ce tenant partent avec le run, pas d'ici.",
        "accept": "Accepter le risque…", "accept_how": "Un risque est accepté par le client, pour un temps limité. "
                  "Complétez cette entrée et proposez-la dans exceptions.yaml du projet du client ; elle compte à "
                  "partir du run qui suit son approbation.",
        "accept_why": "pourquoi, et ce qui protège en attendant", "accept_who": "qui accepte, côté client",
        "next": "Suite : {step}", "next_decision": "Décision suivante", "finish": "Terminer : retour à Aujourd'hui",
        "back": "Aujourd'hui",
        "empty_review": "Aucune décision en attente : la revue est vide.",
        "unknown_cve": "Le dernier run n'a aucune décision sur {cve}.",
        "footer": "Chiffres des services du tenant, heures de {tz}.",
    },
}  # fmt: skip

STYLE = """
main{max-width:1360px;margin:0 auto;padding:32px 40px 48px;display:flex;flex-direction:column;gap:30px}
h1,h2,.big{font-family:var(--head);color:var(--night);margin:0}
h1{font-size:clamp(32px,4.2vw,52px);line-height:1.06}h2{font-size:24px}
p{margin:0}.eyebrow{font-size:13px;font-weight:600;letter-spacing:1.1px;text-transform:uppercase;color:var(--red-dark);margin-bottom:8px}
.hero{display:flex;flex-wrap:wrap;align-items:flex-end;justify-content:space-between;gap:24px}
.hero>div{flex:1 1 520px}.hero .lead{margin-top:12px;font-size:18px;color:var(--soft);max-width:680px;line-height:1.45}
.btn{display:inline-flex;align-items:center;gap:10px;padding:15px 22px;border-radius:12px;font:700 16px Inter,system-ui,sans-serif;text-decoration:none;border:2px solid transparent;cursor:pointer}
.btn.go{background:var(--red);color:#fff;box-shadow:0 10px 24px rgba(207,2,43,.25)}.btn.go:hover{background:var(--red-dark);color:#fff}
.btn.dark{background:var(--night);color:#fff}.btn.dark:hover{background:var(--plum);color:#fff}
.btn.line{background:#fff;color:var(--plum);border-color:var(--plum)}.btn.line:hover{background:var(--lilac);color:var(--plum)}
.btn.small{padding:10px 16px;font-size:14px;border-radius:10px}
.arrows{display:flex;flex-wrap:wrap;gap:6px;list-style:none;margin:0;padding:0}
.arrows>li{flex:1 1 250px;display:flex}
.arrow{flex:1;display:block;min-height:176px;padding:22px 40px 20px 48px;text-decoration:none;background:#fff;color:var(--night);clip-path:polygon(0 0,calc(100% - 26px) 0,100% 50%,calc(100% - 26px) 100%,0 100%,26px 50%)}
li:first-child>.arrow{padding-left:28px;clip-path:polygon(0 0,calc(100% - 26px) 0,100% 50%,calc(100% - 26px) 100%,0 100%);border-radius:16px 0 0 16px}
a.arrow:hover{color:var(--night);background:#FDFBFE}.arrow:focus-visible{outline-offset:-8px}
.arrow .t{display:flex;align-items:center;gap:10px;font:700 18px var(--head);line-height:1.15}
.num{flex:none;width:30px;height:30px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;font:700 14px Inter,system-ui,sans-serif;background:var(--plum);color:#fff}
.arrow .big{font-size:30px;font-weight:700;margin-top:12px;line-height:1.1;color:inherit}.arrow .l{font-size:14px;margin-top:6px}
.arrow .s{font-size:13px;font-weight:600;margin-top:12px}
.arrow.now,a.arrow.now:hover{background:var(--fire);color:#fff}.arrow.now .num{background:#fff;color:var(--red)}
.arrow.then{background:var(--lilac)}.arrow.then .num{background:#fff;color:var(--plum)}
.cols{display:flex;flex-wrap:wrap;gap:24px;align-items:flex-start}
.cols>.wide{flex:999 1 600px;min-width:0;display:flex;flex-direction:column;gap:14px}
.cols>aside{flex:1 1 360px;min-width:0;display:flex;flex-direction:column;gap:16px}
.row{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:8px}.row>span,.faint{font-size:13px;color:var(--faint)}
.panel{background:#fff;border-radius:18px;padding:24px 26px;box-shadow:0 6px 18px rgba(42,18,64,.06)}
.item{background:#fff;border-radius:16px;padding:18px 22px;display:flex;flex-wrap:wrap;align-items:center;gap:16px;box-shadow:0 1px 2px rgba(42,18,64,.06),0 6px 18px rgba(42,18,64,.06)}
.item .m{flex:1 1 300px;min-width:0}.item .n{font-weight:700;font-size:17px;overflow-wrap:anywhere}.item .n span{font-weight:500;color:var(--faint);font-size:14px}
.item .w{font-size:14px;color:var(--soft);margin-top:4px;line-height:1.45}.item .d{text-align:right;min-width:104px}.item .d b{display:block;font-size:16px;color:var(--plum)}
.item .d b.hot{color:var(--red-dark)}
.pill{min-width:84px;text-align:center;padding:8px 12px;border-radius:10px;font-weight:800;font-size:13px;letter-spacing:1px;display:inline-block}
.ACT{background:var(--red);color:#fff}.ATTEND{background:var(--orange);color:var(--night)}.TRACK{background:var(--lilac);color:var(--plum)}
.tags{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}.tag{font-size:12px;font-weight:600;padding:4px 10px;border-radius:999px;background:#F1EAF6;color:var(--plum)}
.glance{background:var(--night);color:#fff;border-radius:18px;padding:24px}.glance h2{color:#fff;font-size:22px}.glance .faint{color:#D9CCE6;margin:4px 0 16px}
.tiles{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}.tile{container-type:inline-size;display:block;background:rgba(255,255,255,.07);border-radius:12px;padding:14px 11px;color:#fff;text-decoration:none}
a.tile:hover{background:rgba(255,255,255,.13);color:#fff}.tile .k{font-size:12px;font-weight:700;letter-spacing:1px}.tile .v{font:700 clamp(15px,25cqw,32px) var(--head)}
.tile svg{display:block;width:100%;height:28px;margin:4px 0}.tile .c{font-size:12px;color:#D9CCE6}
.glance .foot{margin-top:16px;padding-top:14px;border-top:1px solid rgba(255,255,255,.14);font-size:14px;color:#E9E0F0;line-height:1.5}.glance .foot b{color:#FFB366}
.move .name{font:700 20px var(--head);margin-top:8px;color:var(--night);overflow-wrap:anywhere}.move p{margin-top:6px;font-size:14px;color:var(--soft);line-height:1.5}
.move .eyebrow{margin:0;font-size:12px;color:var(--red-dark)}.more{display:inline-block;margin-top:12px;font-weight:700;font-size:14px}
.runline{list-style:none;margin:18px 0 0;padding:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(88px,1fr));row-gap:18px}
.runline li{display:flex;flex-direction:column;align-items:center;gap:7px;text-align:center;font-size:13px;font-weight:600}.runline li::before{content:'';height:4px;width:100%;background:var(--plum)}
.runline small{font-size:12px;font-weight:400;color:var(--faint)}.dot{width:26px;height:26px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;font-size:13px;background:var(--plum);color:#fff}
.runline .partial::before{background:var(--orange)}.partial .dot{background:var(--orange);color:var(--night)}.runline .failed::before{background:var(--red)}.failed .dot{background:var(--red)}
.runline .waiting::before{background:var(--lilac)}.waiting .dot{background:var(--lilac);color:var(--plum)}.runline .running::before{background:var(--fire)}.running .dot{background:#fff;color:var(--red);box-shadow:0 0 0 3px var(--red)}
.said{margin-top:16px;font-size:14px;color:var(--soft);line-height:1.5}.said b{color:var(--orange-dark)}.said.bad b{color:var(--red-dark)}
.progress{flex:1 1 200px;height:8px;border-radius:999px;background:var(--lilac);overflow:hidden}.progress i{display:block;height:100%;background:linear-gradient(90deg,var(--red),var(--orange))}
.head{display:flex;flex-wrap:wrap;align-items:center;gap:20px}.head h1{font-size:clamp(28px,3.4vw,44px)}.head>div{flex:1 1 480px;min-width:0}.head p{margin-top:8px;font-size:16px;color:var(--soft)}.head .pill{font-size:16px;padding:12px 18px}
.crumb{display:flex;flex-wrap:wrap;align-items:center;gap:8px 20px;font-size:14px;color:var(--faint)}.crumb b{font:700 18px var(--head);color:var(--night)}
.tabs>li{flex:1 1 220px}.tab{min-height:64px;display:flex;align-items:center;gap:12px;font-weight:700;font-size:16px;padding:8px 36px 8px 42px;background:var(--lilac)}
li:first-child>.tab{padding-left:22px}.tab .num{width:28px;height:28px;font-size:13px;background:#fff;color:var(--plum)}
.tab.done,a.tab.done:hover{background:var(--plum);color:#fff}.tab.now .num{background:#fff;color:var(--red)}
.prose{font-size:16px;line-height:1.6;color:#2F2A36;overflow-wrap:anywhere}.facts{display:flex;flex-direction:column;gap:10px;font-size:14px;line-height:1.45}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:16px;margin-top:18px}
.asset{border:2px solid var(--lilac);border-radius:14px;padding:16px 18px;font-size:13px;line-height:1.5;color:var(--faint)}.asset .n{font-weight:700;font-size:16px;color:var(--ink);overflow-wrap:anywhere}
.asset b{color:var(--red-dark)}.chain{display:flex;flex-wrap:wrap;align-items:center;gap:4px 6px;margin:10px 0 4px}.chain .st{background:var(--mist);border:1px solid var(--lilac);border-radius:8px;padding:2px 8px;font-size:12px;color:var(--plum);overflow-wrap:anywhere}.chain .st.last{border-color:var(--red);color:var(--ink);font-weight:700}.chain .st.none{border-style:dashed;font-style:italic}.chain i{font-style:normal;color:var(--faint)}.chain small{font-size:10.5px;color:var(--faint);margin-right:3px}.asset .pill{min-width:0;padding:3px 9px;font-size:11px;border-radius:7px;float:right}
.why{margin-top:20px}.why>li{flex:1 1 190px}.why .arrow{min-height:0;color:#fff;padding:20px 34px 20px 40px}.why li:first-child .arrow{padding-left:22px}
.why li:nth-child(1) .arrow{background:var(--night)}.why li:nth-child(2) .arrow{background:var(--plum)}.why li:nth-child(3) .arrow{background:var(--grape)}.why li:nth-child(4) .arrow{background:var(--mauve)}
.why .q{font-size:12px;font-weight:700;letter-spacing:.8px;text-transform:uppercase}.why .a{font:700 23px var(--head);margin-top:8px}.why .f{font-size:13px;margin-top:8px;line-height:1.4}
.why>li.end{flex:0 1 165px}.end div{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;border-radius:0 16px 16px 0;padding:18px}.end .q{text-transform:uppercase}.end .a{font-size:30px}
.policy{margin-top:20px;padding:14px 18px;border-radius:12px;background:#FFF3E6;color:#6B3600;font-size:14px;line-height:1.5}
ul.rules{margin:6px 0 0;padding-left:18px;font-size:14px;line-height:1.55}ul.rules li.raised{color:#6B3600}ul.rules li.off,ul.rules li.not-met,ul.rules li.nothing-to-raise{color:#555}
.todo{margin:16px 0 0;padding-left:22px;font-size:16px;line-height:1.6;display:flex;flex-direction:column;gap:8px;overflow-wrap:anywhere}
.foot-nav{display:flex;flex-wrap:wrap;align-items:flex-start;justify-content:space-between;gap:14px}.foot-nav>div{display:flex;flex-wrap:wrap;gap:12px;align-items:flex-start;flex:1 1 420px}
details summary{list-style:none}details summary::-webkit-details-marker{display:none}details[open]{flex:1 1 100%}
details .panel{margin-top:12px;font-size:14px;line-height:1.5}pre{margin:12px 0 0;padding:14px 16px;background:var(--mist);border-radius:10px;overflow-x:auto;font:13px/1.5 ui-monospace,Menlo,Consolas,monospace}
footer{border:0;margin:0;padding:0;font-size:12px;color:var(--faint)}
@media(max-width:700px){main{padding:24px 16px 40px}.arrow,li:first-child>.arrow{clip-path:none;border-radius:14px;padding:18px 20px;min-height:0}.arrows>li{flex-basis:100%}.end div{border-radius:14px}.item .d{text-align:left}}
"""
GO = (
    "<svg width='18' height='18' viewBox='0 0 20 20' aria-hidden='true'><path d='M4 10h11M11 5l5 5-5 5' fill='none' "
    "stroke='currentColor' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'/></svg>"
)
TREND = {"ACT": "#FF7A8A", "ATTEND": "#FFB366", "TRACK": "#C9B3E0"}


# -- words, days and numbers ------------------------------------------------------------------------------
def language(asked: str, client: str) -> str:
    """The language of the screens: the one asked for, else the client's, else English."""
    return next((x for x in (asked.lower()[:2], client.lower()[:2]) if x in LANGS), "en")


def word(lang: str, key: str, **values: Any) -> str:
    return WORDS[lang][key].format(**values)


def count(lang: str, n: int, one: str, many: str) -> str:
    return word(lang, one) if n == 1 else word(lang, many, n=number(lang, n))


def number(lang: str, n: int) -> str:
    """12345 → 12,345 or 12 345 (a narrow no-break space)."""
    return f"{n:,}".replace(",", " ") if lang == "fr" else f"{n:,}"


def zone(name: str) -> dt.tzinfo:
    try:
        return ZoneInfo(name or "UTC")
    except (ZoneInfoNotFoundError, ValueError):
        return dt.UTC


def when(value: Any, tz: dt.tzinfo) -> dt.datetime | None:
    try:
        at = dt.datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return (at if at.tzinfo else at.replace(tzinfo=dt.UTC)).astimezone(tz)


def clock(value: Any, tz: dt.tzinfo, today: dt.date, lang: str) -> str:
    """08:15 for a moment of today, 15/12 08:15 or 15 Dec 08:15 for another day, "" for none."""
    at = when(value, tz)
    if at is None:
        return ""
    return f"{at:%H:%M}" if at.date() == today else f"{short_day(at.date().isoformat(), lang)} {at:%H:%M}"


def short_day(value: Any, lang: str) -> str:
    try:
        d = dt.date.fromisoformat(str(value)[:10])
    except ValueError:
        return ""
    month = MONTHS[lang][d.month - 1]
    return f"{d.day} {month if len(month) < 5 or lang == 'fr' else month[:3]}"


def long_day(d: dt.date, lang: str) -> str:
    return f"{DAYS[lang][d.weekday()]} {d.day} {MONTHS[lang][d.month - 1]}"


def days_left(due: Any, today: str) -> int | None:
    try:
        return (dt.date.fromisoformat(str(due)[:10]) - dt.date.fromisoformat(today[:10])).days
    except ValueError:
        return None


def due_text(due: Any, today: str, lang: str) -> str:
    n = days_left(due, today)
    if n is None:
        return word(lang, "no_due")
    if n < 0:
        return word(lang, "overdue", n=-n)
    return word(lang, "today_due" if n == 0 else "tomorrow") if n < 2 else word(lang, "in_days", n=n)


# The packages built from the kernel's sources: `bpftool`, first by the alphabet, named a flaw of the kernel.
KERNEL_PACKAGE = re.compile(r"(kernel(-\S+)?|linux-(image|modules|headers)\S*|bpftool|perf|python3-perf|rtla|rv) ")


def subject(group: dict[str, Any]) -> str:
    """What the CVE is about, as a person says it: the product, with its vendor when the name alone says
    little; a product unknown, the package of a fix; else the CVE itself."""
    vendor = str(group.get("vendor") or "").replace("_", " ").strip()
    product = str(group.get("product") or "").replace("_", " ").strip()
    if not product:
        fixes = group.get("fixes") or []
        product = str(fixes[0]).rsplit(" ", 1)[0] if fixes else ""
        if any(KERNEL_PACKAGE.match(str(f)) for f in fixes):
            product = "Linux kernel"
    if not product:
        return str(group.get("cve") or "")
    if vendor and vendor.lower() not in product.lower() and len(product.split()) == 1:
        product = f"{vendor} {product}"
    return product[:1].upper() + product[1:]


def reason(group: dict[str, Any], lang: str) -> str:
    """Why it matters, in one line, from the facts of the decision only."""
    words = WORDS[lang]
    parts = [words.get(f"w.{group.get(k)}", "") for k in ("exploitation", "exposure", "technical_impact")]
    rules = [RULES.get(str(e.get("rule")), str(e.get("rule"))) for e in group.get("escalations") or []]
    if rules:
        parts.append(words["w.raised"].format(rules=", ".join(dict.fromkeys(rules))))
    text = ", ".join(p for p in parts if p)
    return text[:1].upper() + text[1:] + "." if text else str(group.get("title") or "")


def tags(group: dict[str, Any], lang: str) -> list[str]:
    n = int(group.get("assets") or 0)
    out = [count(lang, n, "asset_n", "assets_n")]
    if group.get("kev"):
        out.append("KEV")
    if any(e.get("rule") == "epss" for e in group.get("escalations") or []):
        out.append("EPSS ↑")
    out.append(word(lang, "t.fix" if group.get("fixes") else "t.nofix"))
    if group.get("needs_review"):
        out.append(word(lang, "t.review"))
    return out


def href(path: str, lang: str, client: str, **query: Any) -> str:
    """An address of the guided screens; the language travels only when it is not the client's."""
    if lang != language("", client):
        query["lang"] = lang
    return path + (f"?{urlencode(query)}" if query else "")


def safe_url(url: Any) -> str:
    """An address a service gave, for a link: https or http only, "" otherwise."""
    parts = urlsplit(str(url or ""))
    return str(url) if parts.scheme in ("https", "http") and parts.netloc else ""


# -- Today -------------------------------------------------------------------------------------------------
def _arrow(n: int, title: str, big: str, line: str, status: str, look: str, link: str) -> str:
    body = (
        f"<span class='t'><span class='num'>{n}</span>{esc(title)}</span><span class='big' style='display:block'>"
        f"{esc(big)}</span><span class='l' style='display:block'>{esc(line)}</span>"
        f"<span class='s' style='display:block'>{esc(status)}</span>"
    )
    tag = f"a href='{esc(link)}'" if link else "div"
    here = " aria-current='step'" if look == "now" else ""
    return f"<li><{tag} class='arrow {look}'{here}>{body}</{tag.split()[0]}></li>"


def _path(d: dict[str, Any]) -> str:
    lang, tz, today = d["lang"], d["tz"], d["day"]
    watch = d["pillars"].get("watch") or {}
    new = watch.get("new_cves_24h")
    read = clock(watch.get("last_passage"), tz, today, lang)
    alerts = watch.get("alerts_last_24h")
    first = _arrow(
        1,
        INTELLIGENCE[lang],
        count(lang, new, "new_cve", "new_cves") if isinstance(new, int) else word(lang, "cves_unknown"),
        (count(lang, alerts, "alert", "alerts") if alerts else word(lang, "alerts_none"))
        if isinstance(alerts, int)
        else str(watch.get("state") or ""),
        f"✓ {word(lang, 'read_at', when=read)}" if read else word(lang, "never_read"),
        "",
        d["urls"].get("intelligence", ""),
    )
    sources = d["collectors"]
    late = [c for c in sources if c.get("stale") or c.get("last_error")]
    if sources:
        names = ", ".join(
            f"{c.get('source')}, {float(c['age_hours']):.0f} h"
            if isinstance(c.get("age_hours"), int | float)
            else f"{c.get('source')}, {word(lang, 'never')}"
            for c in late[:2]
        ) + ("…" if len(late) > 2 else "")
        big = count(lang, len(sources), "source", "sources")
        line = word(lang, "fresh", n=len(sources) - len(late))
        line += f" · {word(lang, 'late', n=len(late), which=names)}" if late else ""
        pushed = clock(max((str(c.get("last_push") or "") for c in sources), default=""), tz, today, lang)
        status = ("! " if late else "✓ ") + word(lang, "collected", when=pushed or "—")
    else:
        assets = (d["pillars"].get("detection") or {}).get("assets")
        big = count(lang, assets, "asset_n", "assets_n") if isinstance(assets, int) else "—"
        line, status = "", word(lang, "collected_run")
    second = _arrow(2, word(lang, "detect"), big, line, status, "", "/run")
    cves = (d["queue"].get("counts") or {}).get("cves") or {}
    third = _arrow(
        3,
        word(lang, "decide"),
        word(lang, "to_decide", n=number(lang, len(d["waiting"]))) if d["queue"] else "—",
        word(lang, "others", attend=number(lang, cves.get("ATTEND", 0)), track=number(lang, cves.get("TRACK", 0)))
        if cves
        else "",
        f"● {word(lang, 'here')}",
        "now",
        d["review"] if d["waiting"] else "/decision",
    )
    t = d["tickets"]
    if t is None:
        fourth = _arrow(4, word(lang, "act"), word(lang, "no_dispatch"), word(lang, "no_dispatch_line"), "", "then", "")
    elif t.get("state"):
        fourth = _arrow(4, word(lang, "act"), "—", t["state"], "", "then", "/run")
    else:
        due = [word(lang, "overdue_n", n=t["overdue"])] if t["overdue"] else []
        due += [word(lang, "due_today", n=t["due_today"])] if t["due_today"] else []
        fourth = _arrow(4, word(lang, "act"), count(lang, t["open"], "ticket", "tickets"),
                        " · ".join(due) or word(lang, "nothing_due"), word(lang, "send"), "then",
                        d["urls"].get("remediation") or "/run")  # fmt: skip
    return f"<ol class='arrows' aria-label='{esc(word(lang, 'path'))}'>{first}{second}{third}{fourth}</ol>"


def _actions(d: dict[str, Any]) -> str:
    lang, today = d["lang"], d["today"]
    rows = ""
    for g in d["waiting"][:SHOWN]:
        left = days_left(g.get("due"), today)
        chips = "".join(f"<span class='tag'>{esc(t)}</span>" for t in tags(g, lang))
        name = subject(g)
        cve = f" <span>· {esc(g['cve'])}</span>" if name != g["cve"] else ""
        rows += (
            f"<article class='item'><span class='pill {esc(g['level'])}'>{esc(g['level'])}</span><div class='m'>"
            f"<div class='n'>{esc(name)}{cve}</div><div class='w'>{esc(reason(g, lang))}</div>"
            f"<div class='tags'>{chips}</div></div><div class='d'><span class='faint'>{esc(word(lang, 'due'))}</span>"
            f"<b{' class=hot' if left is not None and left <= 3 else ''}>{esc(due_text(g.get('due'), today, lang))}</b>"
            f"</div><a class='btn line small' href='{esc(href('/review', lang, d['client_lang'], cve=g['cve']))}' "
            f"aria-label='{esc(word(lang, 'review'))} {esc(g['cve'])}'>{esc(word(lang, 'review'))}</a></article>"
        )
    more = len(d["waiting"]) - SHOWN
    if not rows:
        rows = f"<div class='panel'>{esc(word(lang, 'none_waiting' if d['queue'] else 'need_unknown'))}</div>"
    link = word(lang, "all_decisions")
    if more > 0:
        link = count(lang, more, "see_all_one", "see_all")
    return (
        f"<div class='wide'><div class='row'><h2>{esc(word(lang, 'next_actions'))}</h2>"
        f"<span>{esc(word(lang, 'sorted'))}</span></div>{rows}"
        f"<p><a class='more' href='/decision?level=ACT&amp;sort=due_date'>{esc(link)} →</a></p></div>"
    )


def spark(values: list[int], colour: str, label: str) -> str:
    """A line of 100 × 28, the last run at the right."""
    if len(values) < 2:
        return "<div style='height:28px;margin:4px 0'></div>"
    low, high = min(values), max(values)
    step = 100 / (len(values) - 1)
    points = " ".join(
        f"{i * step:.1f},{14 if high == low else 25 - 22 * (v - low) / (high - low):.1f}" for i, v in enumerate(values)
    )
    return (
        f"<svg viewBox='0 0 100 28' preserveAspectRatio='none' role='img' aria-label='{esc(label)}'><polyline "
        f"points='{points}' fill='none' stroke='{colour}' stroke-width='2' vector-effect='non-scaling-stroke' "
        "stroke-linejoin='round'/></svg>"
    )


def history(runs: list[dict[str, Any]], tz: dt.tzinfo) -> list[tuple[str, dict[str, int]]]:
    """(day, findings per level) of the runs kept, oldest first, the last run of each day."""
    days: dict[str, dict[str, int]] = {}
    for r in sorted(runs, key=lambda r: str(r.get("generated_at"))):
        at = when(r.get("generated_at"), tz)
        if at is not None:
            days[at.date().isoformat()] = r.get("counts") or {}
    return list(days.items())


def _glance(d: dict[str, Any]) -> str:
    lang = d["lang"]
    queue = d["queue"]
    now = (queue.get("counts") or {}).get("findings") or {}
    past = history(d["runs"], d["tz"])
    tiles = ""
    for level in LEVELS:
        values = [int(c.get(level, 0)) for _, c in past]
        if len(values) > 1:
            delta, day = values[-1] - values[0], short_day(past[0][0], lang)
            sign = f"{'+' if delta > 0 else '−'}{number(lang, abs(delta))}"
            caption = word(lang, "since", d=sign, day=day) if delta else word(lang, "stable", day=day)
        else:
            caption = word(lang, "one_run")
        label = word(lang, "trend", level=level, n=len(values), values=", ".join(map(str, values)))
        tiles += (
            f"<a class='tile' href='/decision?level={level}'><div class='k' style='color:{TREND[level]}'>{level}</div>"
            f"<div class='v'>{esc(number(lang, now[level]) if level in now else '—')}</div>"
            f"{spark(values, TREND[level], label)}<div class='c'>{esc(caption)}</div></a>"
        )
    raised = ", ".join(
        word(lang, "raised_by", n=number(lang, n), rule=RULES.get(rule, rule))
        for rule, n in (queue.get("raised") or {}).items()
    )
    accepted = (queue.get("counts") or {}).get("risk_accepted")
    foot = f"{esc(word(lang, 'raised'))} <b>{esc(raised or word(lang, 'raised_none'))}</b>"
    if accepted:
        foot += f"<br>{esc(word(lang, 'accepted_n', n=number(lang, accepted)))}"
    return (
        f"<section class='glance'><h2>{esc(word(lang, 'glance'))}</h2><p class='faint'>{esc(word(lang, 'glance_note'))}"
        f"</p><div class='tiles'>{tiles}</div><p class='foot'>{foot}</p></section>"
    )


def _move(d: dict[str, Any]) -> str:
    """The chokepoint of the attack paths; nothing when the run computed none (docs/attack-paths.md)."""
    m, lang = d["queue"].get("best_move"), d["lang"]
    if not m:
        return ""
    text = [word(lang, "move_paths", n=m["paths"])] if m.get("paths") else []
    if m.get("must_pass"):
        text.append(word(lang, "move_must", targets=", ".join(m["must_pass"][:3])))
    text.append(word(lang, "move_end"))
    return (
        f"<section class='panel move'><p class='eyebrow'>{esc(word(lang, 'move'))}</p><div class='name'>"
        f"{esc(word(lang, 'move_title', name=m['name']))}</div><p>{esc(' '.join(text))}</p>"
        f"<a class='more' href='{esc(href('/paths', lang, d['client_lang'], asset=m['asset']))}'>"
        f"{esc(word(lang, 'paths_link'))} →</a>"
        "</section>"
    )


def _minutes(seconds: Any) -> str:
    try:
        s = round(float(seconds))
    except (TypeError, ValueError):
        return ""
    return f"{s} s" if s < 60 else f"{round(s / 60)} min" if s < 3600 else f"{s // 3600} h {s % 3600 // 60:02d}"


def _run(d: dict[str, Any]) -> str:
    lang, tz, today = d["lang"], d["tz"], d["day"]
    run = d["run"]
    steps = run.get("steps") or []
    if not steps:
        return ""
    marks = {"done": "✓", "partial": "!", "failed": "✕", "running": "…", "waiting": "·"}
    names = {s.get("step"): WORDS[lang].get(f"s.{s.get('step')}", str(s.get("step"))) for s in steps}
    line, said = "", ""
    for s in steps:
        state = s.get("state") if s.get("state") in marks else "waiting"
        line += (
            f"<li class='{state}'><span class='dot'>{marks[state]}</span>{esc(names[s.get('step')])}"
            f"<small>{esc(_minutes(s.get('seconds')) or '—')}</small></li>"
        )
        if state in ("partial", "failed"):
            why = " ".join(str(x) for x in (s.get("summary") or [])[:2])[:400] or word(lang, "step_no_reason")
            title = word(lang, f"step_{state}", step=names[s.get("step")].capitalize())
            said += f"<p class='said{' bad' if state == 'failed' else ''}'><b>{esc(title)}</b> {esc(why)}</p>"
    begun = when(run.get("run_started_at") or steps[0].get("started_at"), tz)
    ended = when(max((str(s.get("ended_at") or "") for s in steps), default=""), tz)
    live = run.get("state") == "running"
    span = ""
    if begun:
        span = clock(begun.isoformat(), tz, today, lang)
        if ended and not live and ended >= begun:
            span += f" → {ended:%H:%M} · {_minutes((ended - begun).total_seconds())}"
    return (
        f"<section class='panel'><div class='row'><h2 style='font-size:20px'>"
        f"{esc(word(lang, 'run_live' if live else 'run_title'))}</h2><span>{esc(span)} · "
        f"<a href='/run'>{esc(word(lang, 'run_detail'))}</a></span></div><ol class='runline'>{line}</ol>{said}</section>"
    )


def today_page(d: dict[str, Any]) -> str:
    """The first screen, from what `Tools._today_data` gathered."""
    lang, n = d["lang"], len(d["waiting"])
    if not d["queue"]:
        title = word(lang, "need_unknown")
    elif n == 0:
        title = word(lang, "need_none_seen" if d["queue"].get("unseen") else "need_none")
    else:
        title = word(lang, "need_one") if n == 1 else word(
            lang, "need", n=NUMBERS[lang][n] if n < len(NUMBERS[lang]) else number(lang, n))  # fmt: skip
    lead = d["problem"] if not d["queue"] else word(lang, "lead" if n else "lead_none")
    ticketed = d["ticketed"]
    if ticketed:
        lead += " " + count(lang, ticketed, "ticketed_one", "ticketed")
    made = clock((d["queue"].get("run") or {}).get("generated_at"), d["tz"], d["day"], lang)
    eyebrow = f"{long_day(d['day'], lang)} · {word(lang, 'run_of', when=made) if made else word(lang, 'no_run')}"
    start = f"<a class='btn go' href='{esc(d['review'])}'>{esc(word(lang, 'start'))} {GO}</a>" if n else ""
    stopped = d.get("stopped") or ""
    warning = (
        f"<p class='policy' style='margin:0'>"
        f"{esc(word(lang, 'stopped_figures', step=WORDS[lang].get(f's.{stopped}', stopped)))}</p>"
        if stopped and d["queue"]
        else ""
    )
    unseen = d["queue"].get("unseen") or []
    if unseen:
        said = word(lang, "unseen" if len(unseen) > 1 else "unseen_one", n=len(unseen), names=_some(unseen, lang))
        warning += f"<p class='policy' style='margin:0'>{esc(said)}</p>"
    body = (
        f"<section class='hero'><div><p class='eyebrow'>{esc(eyebrow)}</p><h1>{esc(title)}</h1>"
        f"<p class='lead'>{esc(lead)}</p></div>{start}</section>{warning}{_path(d)}"
        f"<div class='cols'>{_actions(d)}<aside>{_glance(d)}{_move(d)}</aside></div>{_run(d)}"
    )
    live = REFRESH if d["run"].get("state") == "running" else 0
    return shell(f"NGVM — {d['tenant']}", "", body, esc(word(lang, "footer", tz=d["timezone"])), refresh=live,
                 frame=d["frame"], style=STYLE)  # fmt: skip


# -- the guided review ---------------------------------------------------------------------------------------
def _what(g: dict[str, Any], lang: str) -> str:
    fixes = g.get("fixes") or []
    exploit = WORDS[lang].get(f"w.{g.get('exploitation')}", "")
    facts = [
        (word(lang, "published"), short_day(g.get("published"), lang)),
        (word(lang, "kev_since"), short_day(g.get("kev_date_added"), lang) or ("KEV" if g.get("kev") else "")),
        (
            word(lang, "exploit"),
            exploit + (f" · EPSS {g['epss']:.2f}" if isinstance(g.get("epss"), int | float) else ""),
        ),
        (word(lang, "fix"), ", ".join(fixes[:3]) + ("…" if len(fixes) > 3 else "") or word(lang, "t.nofix")),
        (word(lang, "weakness"), ", ".join(str(c) for c in (g.get("cwes") or [])[:3])),
        (word(lang, "updated"), short_day(g.get("updated"), lang)),
    ]
    rows = "".join(f"<div><strong>{esc(k)}</strong> · {esc(v)}</div>" for k, v in facts if v)
    text = g.get("description")
    prose = f"<p class='prose' lang='en'>{esc(text)}</p>" if text else f"<p>{esc(word(lang, 'no_description'))}</p>"
    record = "https://www.cve.org/CVERecord?" + urlencode({"id": g["cve"]})
    return (
        f"<div class='cols'><div class='wide'><h2>{esc(word(lang, 's1'))}</h2>{prose}<p><a class='more' "
        f"href='{esc(record)}' rel='noopener noreferrer'>{esc(word(lang, 'record'))} →</a></p></div>"
        f"<aside class='facts'>{rows}</aside></div>"
    )


def _reach(a: dict[str, Any], lang: str, client: str) -> str:
    """How an asset is reached, in a line of steps (v0.37.0), its attack paths, and the way to the drawing."""
    steps = a.get("path") or []
    chain = ""
    if steps:
        parts = []
        for i, st in enumerate(steps):
            label = esc(st.get("label") or st.get("node") or "")
            via = WORDS[lang].get(f"via.{st.get('via')}", st.get("via") or "")
            via = f"<small>{esc(via)}</small>" if i and via else ""
            parts.append(f"{via}<span class='st{' last' if i == len(steps) - 1 else ''}'>{label}</span>")
        chain = f"<div class='chain' aria-label='{esc(word(lang, 'reached'))}'>{'<i>→</i>'.join(parts)}</div>"
    elif a.get("exposure"):
        chain = f"<div class='chain'><span class='st none'>{esc(word(lang, 'assumed_short'))}</span></div>"
    facts = []
    n = int(a.get("attack_paths") or 0)
    if n:
        facts.append(word(lang, "on_path") if n == 1 else word(lang, "on_paths", n=n))
    cut = (a.get("chokepoint") or {}).get("paths")
    if cut:
        facts.append(word(lang, "cut_here", n=cut))
    line = f"<div class='said'>{esc(' · '.join(facts))}</div>" if facts else ""
    link = (
        f"<div><a href='{esc(href('/paths', lang, client, asset=a['asset']))}'>{esc(word(lang, 'paths_link'))} →</a></div>"
        if a.get("asset") and (steps or n)
        else ""
    )
    return chain + line + link


def _where(g: dict[str, Any], lang: str, client: str = "") -> str:
    client = client or lang
    cards = ""
    for a in g.get("touched") or []:
        reach = WORDS[lang].get(f"w.{a.get('exposure')}", "")
        mission = WORDS[lang].get(f"v.{a.get('mission')}", a.get("mission") or "")
        about = [
            a.get("description"),
            f"{word(lang, 'zone')} {a['zone']}" if a.get("zone") else "",
            f"{word(lang, 'owner')} {a['owner']}" if a.get("owner") else "",
        ]
        facts = [f"<b>{esc(reach)}</b>" if a.get("exposure") == "open" else esc(reach)]
        facts += [f"{esc(word(lang, 'mission'))} {esc(mission.lower())}"] if mission else []
        if a.get("risk_accepted"):
            facts.append(esc(word(lang, "accepted", ref=a["risk_accepted"])))
        cards += (
            f"<div class='asset'><span class='pill {esc(a['level'])}'>{esc(a['level'])}</span><div class='n'>"
            f"{esc(a['name'])}</div><div>{esc(' · '.join(str(x) for x in about if x))}</div>"
            f"<div style='margin-top:8px'>{' · '.join(f for f in facts if f)}</div>{_reach(a, lang, client)}"
            f"<a href='/decision?{esc(urlencode({'id': a['id']}))}'>{esc(word(lang, 'why_asset'))}</a></div>"
        )
    more = int(g.get("touched_total") or 0) - len(g.get("touched") or [])
    rest = f"<p class='said'>{esc(word(lang, 'touched_more', n=number(lang, more)))}</p>" if more > 0 else ""
    return f"<h2>{esc(word(lang, 's2'))}</h2><div class='grid'>{cards}</div>{rest}"


def _why(g: dict[str, Any], lang: str) -> str:
    d = g.get("decision") or {}
    cells = ""
    for point in ("exploitation", "automatable", "technical_impact", "mission_wellbeing"):
        p = d.get(point) if isinstance(d.get(point), dict) else {"value": d.get(point)}
        value, source = str(p.get("value") or "—"), str(p.get("source") or "")
        said = WORDS[lang].get(f"src.{source}", source)
        guess = source in ("cvss-heuristic", "llm", "default", "references", "assumed")
        if guess:
            said = f"{said} ({word(lang, 'estimated')})"
        cells += (
            f"<li><div class='arrow'><div class='q'>{esc(word(lang, f'q.{point}'))}</div>"
            f"<div class='a'>{esc(WORDS[lang].get(f'v.{value}', value))}</div><div class='f'>{esc(said)}</div></div></li>"
        )
    cells += (
        f"<li class='end'><div class='{esc(g['level'])}'><span class='q'>{esc(word(lang, 'decision'))}</span>"
        f"<span class='a'>{esc(g['level'])}</span></div></li>"
    )
    from ..policy import describe_escalation

    raised = d.get("escalations") or []
    ssvc = str(d.get("ssvc_decision") or "—")
    if raised:
        policy = (
            f"<strong>{esc(word(lang, 'pol_raised'))}</strong> "
            f"{esc('; '.join(describe_escalation(e) for e in raised))} — {esc(word(lang, 'pol_tree', ssvc=ssvc))}"
        )
    else:
        policy = f"<strong>{esc(word(lang, 'pol_kept'))}</strong> {esc(word(lang, 'pol_same', ssvc=ssvc))}"
    if d.get("bod_timeline"):
        bod = ssvc_bod_fr.get(d["bod_timeline"], d["bod_timeline"]) if lang == "fr" else d["bod_timeline"]
        policy += f" {esc(word(lang, 'delay', bod=bod))}"
    full = f"/decision?{urlencode({'id': g['lead']})}"
    return (
        f"<h2>{esc(word(lang, 'why', level=g['level']))}</h2><p class='said' style='margin-top:6px'>"
        f"{esc(word(lang, 'why_lead'))} {esc(word(lang, 'why_for', asset=d.get('asset_id') or ''))}</p>"
        f"<ol class='arrows why'>{cells}</ol><p class='policy'>{policy}</p>"
        + _rules(d.get("explained") or {}, lang)
        + f"<a class='more' href='{esc(full)}'>{esc(word(lang, 'full'))} →</a>"
    )


def _rules(x: dict[str, Any], lang: str) -> str:
    """v0.38.0: each rule of the policy with its state, and the few changes that would move the decision."""
    from ..explain import say_change, say_rule
    from ..explain import word as xword

    if not x.get("rules"):
        return ""
    items = "".join(
        f"<li class='{esc(r['state'])}'><b>{esc(xword(lang, 'rule.' + r['rule']))}</b> · "
        f"{esc(xword(lang, 'state.' + r['state']))} — {esc(say_rule(r, lang))}</li>"
        for r in x["rules"]
    )
    found = x.get("changes") or []
    up = [c for c in found if c["way"] == "up"][:3]
    down = [c for c in found if c["way"] == "down"][:3]
    moves = "".join(f"<li>↑ {esc(say_change(c, lang))}</li>" for c in up)
    moves += "".join(f"<li>↓ {esc(say_change(c, lang))}</li>" for c in down)
    if not moves:
        moves = f"<li>{esc(word(lang, 'changes_none'))}</li>"
    notes = ""
    if not x.get("policy_known"):
        notes = f"<p class='said'>{esc(xword(lang, 'no_policy'))}</p>"
    return (
        f"<div class='cols'><div><h3>{esc(word(lang, 'pol_rules'))}</h3>{notes}<ul class='rules'>{items}</ul></div>"
        f"<div><h3>{esc(word(lang, 'changes'))}</h3><ul class='rules'>{moves}</ul></div></div>"
    )


def _some(names: list[str], lang: str, most: int = 6) -> str:
    shown = ", ".join(names[:most])
    return shown + (f" {word(lang, 'do_more', n=len(names) - most)}" if len(names) > most else "")


def _do(g: dict[str, Any], lang: str, tickets: list[dict[str, Any]]) -> str:
    """The fixes the scanners reported, with the assets each is for, the day and the check. Nothing is
    proposed that no source said: no workaround is made up."""
    on: dict[str, list[str]] = {}
    without: list[str] = []
    for a in g.get("touched") or []:
        if a["level"] != g["level"] or a.get("risk_accepted"):
            continue
        for fix in a.get("fixes") or []:
            on.setdefault(fix, []).append(a["name"])
        if not a.get("fixes"):
            without.append(a["name"])
    items = [
        word(lang, "do_fix", fix=fix, assets=_some(names, lang))
        for fix, names in sorted(on.items(), key=lambda x: (-len(x[1]), x[0]))[:8]
    ]
    if len(on) > 8:
        items.append(word(lang, "do_more", n=len(on) - 8))
    if without:
        items.append(word(lang, "do_nofix", assets=_some(without, lang)))
    if g.get("due"):
        items.append(word(lang, "do_due", day=short_day(g["due"], lang)))
    items.append(word(lang, "do_verify"))
    known = ""
    if tickets:
        covered = {f for t in tickets for f in t.get("finding_ids") or []} & set(g["finding_ids"])
        refs = []
        for t in tickets[:5]:
            ext = t.get("external") or {}
            ref, url = ext.get("ref") or t.get("key"), safe_url(ext.get("url"))
            refs.append(f"<a href='{esc(url)}' rel='noopener noreferrer'>{esc(ref)}</a>" if url else esc(ref))
        known = (
            f"<p class='policy'><strong>{esc(word(lang, 'ticket_state'))}:</strong> {', '.join(refs)}. "
            f"{esc(word(lang, 'has_ticket', n=len(covered), total=len(g['finding_ids'])))}</p>"
        )
    steps = "".join(f"<li>{esc(i)}</li>" for i in items)
    return f"<h2>{esc(word(lang, 's4'))}</h2><ol class='todo'>{steps}</ol>{known}"


def acceptance(g: dict[str, Any], today: str, lang: str) -> str:
    """An entry of exceptions.yaml to complete (docs/accepted-risks.md); JSON strings are YAML's."""
    day = dt.date.fromisoformat(today[:10])
    names = sorted({a["name"] for a in g.get("touched") or [] if a["level"] == g["level"] and not a["risk_accepted"]})

    def q(text: str) -> str:
        return json.dumps(text, ensure_ascii=False)

    return (
        f"- id: RA-{day.year}-XXX\n"
        f"  cves: [{g['cve']}]\n"
        f"  assets: [{', '.join(q(n) for n in names)}]\n"
        f"  justification: {q(word(lang, 'accept_why'))}\n"
        f"  approver: {q(word(lang, 'accept_who'))}\n"
        f"  approved: {day.isoformat()}\n"
        f"  expires: {(day + dt.timedelta(days=90)).isoformat()}\n"
    )


def _buttons(d: dict[str, Any], g: dict[str, Any], step: int) -> str:
    lang, client = d["lang"], d["client_lang"]
    left = ""
    remediation = d["urls"].get("remediation", "")
    if step == STEPS:
        ticketed = {f for t in d["item_tickets"] for f in t.get("finding_ids") or []}
        if remediation and set(g["finding_ids"]) - ticketed:
            link = f"{remediation}?{urlencode({'cve': g['cve'], 'level': g['level']})}"
            left = f"<a class='btn go' href='{esc(link)}'>{esc(word(lang, 'create'))}</a>"
        elif not remediation:
            left = f"<p class='said'>{esc(word(lang, 'no_tool' if d['tickets'] is None else 'auto_tool'))}</p>"
        left += (
            f"<details><summary class='btn line'>{esc(word(lang, 'accept'))}</summary><div class='panel'>"
            f"{esc(word(lang, 'accept_how'))}<pre>{esc(acceptance(g, d['today'], lang))}</pre></div></details>"
        )
        follower = d.get("next")
        link = href("/review", lang, client, cve=follower) if follower else href("/home", lang, client)
        label = word(lang, "next_decision" if follower else "finish")
    else:
        link = href("/review", lang, client, cve=g["cve"], step=step + 1)
        label = word(lang, "next", step=word(lang, f"s{step + 1}"))
    return (
        f"<div class='foot-nav'><div>{left}</div><a class='btn {'dark' if step == STEPS else 'go'}' "
        f"href='{esc(link)}'>{esc(label)} {GO}</a></div>"
    )


def review_page(d: dict[str, Any]) -> str:
    """One CVE of the review, at one step, from what `Tools._review_data` gathered."""
    lang, client, g = d["lang"], d["client_lang"], d.get("item")
    title = f"NGVM — {word(lang, 'guided')}"
    home = f"<a href='{esc(href('/home', lang, client))}'>← {esc(word(lang, 'back'))}</a>"
    foot = esc(word(lang, "footer", tz=d["timezone"]))
    if not g:
        text = d.get("problem") or (
            word(lang, "unknown_cve", cve=d["asked"]) if d.get("asked") else word(lang, "empty_review")
        )
        body = f"<div class='crumb'>{home}<b>{esc(word(lang, 'guided'))}</b></div><div class='panel'>{esc(text)}</div>"
        return shell(title, "", body, foot, frame=d["frame"], style=STYLE)
    step, total, place = d["step"], d["total"], d.get("place")
    where = word(lang, "decision_n", i=place, n=total) if place else word(lang, "not_in_queue")
    done = round(100 * ((place - 1) * STEPS + step) / (total * STEPS)) if place else 0
    progress = f"<span class='progress' aria-hidden='true'><i style='width:{done}%'></i></span>" if place else ""
    left = days_left(g.get("due"), d["today"])
    if left is None:
        when_text = ""
    elif left < 0:
        when_text = " — " + word(lang, "within_late", n=-left)
    else:
        when_text = " — " + word(lang, ("within_today", "within_one")[left] if left < 2 else "within", n=left)
    n = int(g.get("assets") or 0)
    facts = [
        g["cve"],
        f"CVSS {g['cvss']}" if g.get("cvss") is not None else "",
        count(lang, n, "of_asset", "of_assets"),
    ]
    tabs = ""
    for i in range(1, STEPS + 1):
        look = "now" if i == step else "done" if i < step else ""
        link = href("/review", lang, client, cve=g["cve"], step=i)
        here = " aria-current='step'" if i == step else ""
        tabs += (
            f"<li><a class='arrow tab {look}' href='{esc(link)}'{here}><span class='num'>{'✓' if i < step else i}</span>"
            f"{esc(word(lang, f's{i}'))}</a></li>"
        )
    section = (_what(g, lang), _where(g, lang, d["client_lang"]), _why(g, lang), _do(g, lang, d["item_tickets"]))[
        step - 1
    ]
    body = (
        f"<div class='crumb'>{home}<b>{esc(word(lang, 'guided'))}</b><span>{esc(where)}</span>{progress}</div>"
        f"<section class='head'><span class='pill {esc(g['level'])}'>{esc(g['level'])}</span><div><h1>"
        f"{esc(subject(g))}{esc(when_text)}</h1><p>{esc(' · '.join(f for f in facts if f))}</p></div></section>"
        f"<nav aria-label='{esc(word(lang, 'steps_label'))}'><ol class='arrows tabs'>{tabs}</ol></nav>"
        f"<section class='panel'>{section}</section>{_buttons(d, g, step)}"
    )
    return shell(title, "", Safe(body), foot, frame=d["frame"], style=STYLE)
