# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""via (alert): watch mode of a client project.

  watch   new CERT-FR publications, KEV additions and critical CVEs since the last run, matched to
          the client; each match becomes an alert sheet (Markdown + HTML) mailed to the analysts
          (NGVM_ANALYST_TO) for validation
  send    mail the validated alerts of a watch run to the client: contacts.yaml (by level), plus
          alerts.recipients of client.yaml
  contacts check a contacts.yaml and list who receives what
  check-sources  read every source of the watch catalogue once and say which ones work

The analysts validate by running the manual "send-alerts" job of the watch pipeline: the alert mail
links to it. Nothing reaches a client without that step, but the kinds the profile sends by
themselves in its windows (`alerts.auto_send`, v0.30.1, `via.alert.autosend`).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import quote

from ngvm import applications as apps
from ngvm.config import describe_llm, describe_relay, env, load_settings
from ngvm.declared import DeclaredMatcher
from ngvm.llm import LlmClient
from ngvm.profile import ProfileError, load_profile
from ngvm.run import Phases
from via.intel.sources import Sources

from . import autosend, journal, kinds, mailhtml, radar, teams, word
from .contacts import ContactsError, load_contacts, recipients
from .feeds import load_catalogue
from .fiche import _when, build, kind_of
from .i18n import reason, t
from .inventory import Inventory, describe, fetch, load
from .mail import MailError, message, send
from .news import exploitation, news
from .translate import TranslationError, translate
from .watch import State, discover, gti_passage, relay_down, relevant


def _recipients(value: str) -> list[str]:
    return [a.strip() for a in value.replace(";", ",").split(",") if a.strip()]


LOCAL_INVENTORY = Path("work/assets")  # restored from the runner cache `inventory` (pipeline template)


def _inventory(how: str, client_id: str) -> Inventory | None:
    """The last daily inventory: `none`, a directory, or `auto`: the copy the daily triage job left in
    the runner cache, else the artifacts of the project's last triage job."""
    if how == "none":
        return None
    if how == "auto" and (LOCAL_INVENTORY / client_id / "assets.json").exists():
        how = str(LOCAL_INVENTORY)
    if how != "auto":
        inv = load(how, client_id)
        print(f"inventory: {how}: " + (describe(inv) if inv else f"no inventory of {client_id}: declared assets only"))
        return inv
    project = os.environ.get("CI_PROJECT_ID")
    if not project:
        print("inventory: not in a pipeline: declared assets only")
        return None
    with tempfile.TemporaryDirectory() as tmp:  # read into memory: nothing lands in the alerts artifacts
        inv, note = fetch(project, client_id, tmp, ref=os.environ.get("CI_DEFAULT_BRANCH", "main"))
    print(f"inventory: {note}")
    return inv


def _edit_help(a: dict) -> str:
    """How to change the sheet before sending: a file named after the alert in edits/ of the project."""
    project, job = os.environ.get("CI_PROJECT_URL", ""), os.environ.get("CI_JOB_URL", "")
    branch = os.environ.get("CI_DEFAULT_BRANCH", "main")
    if not project or not job:
        return ""
    text = f"{job}/artifacts/raw/alerts/{a['id']}.md"
    new = f"{project}/-/new/{branch}?file_name=edits/{a['id']}.md"
    out = (
        f'<br>To change it before sending: copy <a href="{text}">the text of the sheet</a>, paste it into '
        f'<a href="{new}">edits/{a["id"]}.md</a>, correct it, commit on {branch}, then run send-alerts.'
    )
    if a.get("docx"):
        docx = f"{job}/artifacts/raw/alerts/{a['docx']}"
        out += (
            f' For the Word file: correct <a href="{docx}">{a["docx"]}</a> and put it under '
            f"<code>edits/{a['docx']}</code> of the project."
        )
    return out


def _issued(timezone: str) -> str:
    """Now, in the client's time zone, as the mail's header and footer show it (v0.29.0)."""
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

    try:
        now = dt.datetime.now(ZoneInfo(timezone))
    except (ZoneInfoNotFoundError, ValueError):
        now = dt.datetime.now(dt.UTC)
    return now.strftime("%Y-%m-%d %H:%M") + ("" if now.utcoffset() else " UTC")


def _now_iso() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds")


def _published(alert: Any) -> str:
    """When the publication that brought the alert came out (v0.29.3, the Teams card)."""
    pub = alert.item.publication
    return (pub.published if pub is not None and pub.published else "") or alert.item.published or ""


def _today() -> str:
    import datetime as dt

    return dt.date.today().strftime("%d/%m/%Y")


def _word_template(profile, profile_path: str, lang: str = "en") -> Path | None:
    """The Word template of `lang` when the client wants the sheet attached (`alerts.attach`: docx
    and/or pdf): templates/alert.<lang>.docx of the project, else `alerts.word_template`, else
    templates/alert.docx, else the neutral template of the language."""
    if not {"docx", "pdf"} & set(profile.alerts.get("attach") or []):
        return None
    base = Path(profile_path).resolve().parent
    own = base / "templates" / f"alert.{lang}.docx"
    if own.exists():
        return own
    named = profile.alerts.get("word_template")
    if named:
        return base / named
    common = base / "templates" / "alert.docx"
    return common if common.exists() else word.default_template(lang)


def _send_link(alert_id: str) -> str:
    """On Kubernetes (no pipeline of the watch): a link to the alert on the review page
    (NGVM_REVIEW_URL, v0.17.0), else to a new pipeline of the tenant project, its variables filled in,
    that sends this alert (NGVM_SEND_PIPELINE_URL); both set by the chart."""
    review = env("REVIEW_URL").rstrip("/")
    if review:
        url = f"{review}/alerts/{quote(alert_id, safe='')}"
        return (
            f'To review, enrich, translate and send it: <a href="{url}">open the alert</a> (sign in with your '
            "account; validation by the validators only). Nothing is sent without it."
        )
    base = env("SEND_PIPELINE_URL")
    if not base:
        return ""
    ref = env("SEND_REF", "main")
    url = f"{base}?ref={quote(ref)}&var[NGVM_JOB]=send&var[NGVM_SEND_ONLY]={quote(alert_id)}"
    return (
        f'To send it: <a href="{url}">start the sending of this alert</a> (prefilled form, button '
        "\u201cRun pipeline\u201d). Nothing is sent without it."
    )


PROJECT_APPLICATIONS = Path("applications.yaml")  # the table of a tenant project in the GitLab mode


def _applications(how: str | None) -> dict[str, apps.Row]:
    """The tenant's applications table (v0.23.3): a JSON file the watch service gave (Kubernetes),
    else `applications.yaml` of the tenant project (GitLab mode, validated by merge request)."""
    import yaml

    if how and how != "auto":
        path = Path(how)
        return apps.load_table(json.loads(path.read_text(encoding="utf-8"))) if path.exists() else {}
    if PROJECT_APPLICATIONS.exists():
        data = yaml.safe_load(PROJECT_APPLICATIONS.read_text(encoding="utf-8")) or {}
        return apps.from_declarations(data.get("applications") or [])
    return {}


def propose_applications(inventory: Inventory, llm: LlmClient | None, out: str | None) -> str:
    """The LLM's CPE for the applications of the inventory still new in the table, into a proposal
    file for the watch service (Kubernetes mode), a few per passage (NGVM_APPLICATIONS_PER_PASSAGE,
    default 40). Without an LLM, or in the GitLab mode (no service to keep them), only a count."""
    found = apps.candidates(list(inventory.assets.values()))
    table = inventory.applications
    waiting = [
        table.get(k) or apps.Row(k, v["vendor"], v["name"])
        for k, v in sorted(found.items(), key=lambda kv: (-len(kv[1]["hosts"]), kv[0]))
        if k not in table or table[k].state == apps.NEW
    ]
    if not waiting:
        return ""
    if not out:
        return f"applications: {len(waiting)} without a CPE: add them to applications.yaml (docs/sentinelone.md)"
    if llm is None:
        return f"applications: {len(waiting)} without a CPE, waiting for an analyst (no LLM)"
    limit = int(env("APPLICATIONS_PER_PASSAGE", "40") or 40)
    proposals, error = apps.propose(llm, waiting[:limit], by=f"llm:{llm.model}")
    Path(out).write_text(json.dumps({"proposals": proposals}, ensure_ascii=False), encoding="utf-8")
    note = f"applications: {len(proposals)} CPE proposed by the LLM, {len(waiting) - len(proposals)} still without"
    return note + (f" (LLM: {error})" if error else "")


def cmd_watch(args: argparse.Namespace) -> int:
    settings = load_settings(args.settings)
    settings.sources.feed_cache_hours = min(settings.sources.feed_cache_hours, 0.1)
    if args.no_llm:
        settings.llm.enabled = False
    try:
        profile = load_profile(args.profile)
    except ProfileError as exc:
        print(exc, file=sys.stderr)
        return 2
    print(describe_llm(settings))
    print(describe_relay(settings))
    phases = Phases()
    state = State.load(args.state)
    sheet_errors: list[str] = []  # errors of this run, not of a source: reported at once
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    down = "" if args.fixtures else relay_down(settings)
    if down:  # v0.29.3: the sources are behind a relay that is off: no passage, said once, the job succeeds
        print(f"{profile.id}: {down}, passage skipped (the sources are read through the relay)")
        state.last = {"at": _now_iso(), "outcome": "skipped", "why": down}
        state.save()
        (out / "index.json").write_text("[]", encoding="utf-8")
        return 0
    llm = LlmClient(settings.llm) if settings.llm.enabled else None
    sources = Sources(settings.sources, fixtures_dir=args.fixtures)
    sources.gti_budget.seed(state.gti)  # v0.29.3: the day's count survives the passage's cache
    try:
        catalogue = load_catalogue(args.sources) if args.sources and Path(args.sources).exists() else None
        if catalogue:
            enabled = [c for c in catalogue if c.enabled]
            by_cat = {k: sum(c.category == k for c in enabled) for k in ("institutional", "vendor", "research")}
            print(f"sources: {args.sources}, {len(enabled)} enabled ({by_cat})")
        if catalogue and not radar.is_radar(profile):  # a GTI search and the news sites: the radar's only
            catalogue = [s for s in catalogue if not (s.radar_only or s.kind == "gti")]
        with phases("discover"):
            items, errors = discover(sources, state, catalogue=catalogue)
        if state.new:
            print(f"{profile.id}: first run, baseline recorded ({len(state.certfr)} CERT-FR, {len(state.kev)} KEV)")
            state.save()
            (out / "index.json").write_text("[]", encoding="utf-8")
            return 0
        inventory = None
        if radar.is_radar(profile):  # the watch team's radar (v0.22.0): events, whoever they concern
            with phases("match"):
                alerts = radar.alerts(items, profile, sources, state, llm=llm)
        else:
            matcher = DeclaredMatcher(settings, llm)
            inventory = _inventory(args.inventory, profile.id)
            if inventory is not None:
                inventory.applications = _applications(getattr(args, "applications", None))
            with phases("match"):  # the phase that was killed for memory (v0.26.0)
                alerts = relevant(items, profile, sources, settings, matcher, state, catalogue, inventory)
            if inventory is not None and not args.fixtures:
                note = propose_applications(inventory, llm, getattr(args, "proposals", None))
                if note:
                    print(note)
            if not args.fixtures:
                note = push_technologies(settings, profile, state)
                if note:
                    print(note)
        # v0.29.0: the kind of each mail (Alerte, Hot Topic, Information), by the rules of the profile on
        # the last run's decisions.
        kinds.apply(alerts, profile, inventory.decisions if inventory is not None else None)
        index = []
        phases.start("sheets")
        template = _word_template(profile, args.profile)
        try:
            contacts = load_contacts(args.contacts) if args.contacts and Path(args.contacts).exists() else []
        except ContactsError:
            contacts = []  # reported below, with the analysts' mail
        languages = sorted({c.language for c in contacts if c.active} | {"en"})
        for alert in alerts:
            fiche = build(alert, settings, llm)
            (out / f"{alert.id}.md").write_text(fiche.markdown(), encoding="utf-8")
            entry = {
                "id": alert.id,
                "level": alert.level,
                "reasons": [reason("en", r) for r in alert.reasons],  # v0.37.2: why this level, worded
                "title": fiche.title,
                "prose": fiche.prose_source,
                "cves": list(alert.item.cves),
                # v0.29.0: what the mail is laid out with (mailhtml), in every language
                "kind": alert.kind.to_dict() if alert.kind is not None else {"kind": kind_of(alert)},
                "client_name": alert.client_name or profile.name,
                "issued_local": _issued(alert.timezone),
                # v0.29.3: for the Teams card: the publication's moment, the sources (oldest first), the
                # client's time zone
                "published": _when(_published(alert), alert.timezone, "en") if _published(alert) else "",
                "events": [{k: str(e.get(k) or "") for k in ("when", "text", "title", "url")}
                           for e in fiche.facts.get("sources") or []
                           if e.get("text") != t("en", "src.radar")],  # said of an alert not validated yet
                # v0.41.0: new or an update, and what is known of the exploitation
                "news": news(alert),
                "exploitation": exploitation(alert.records),
                "timezone": alert.timezone,
                # v0.39.3: the vendor, the product and the versions, for the card
                "products": [{"name": p["name"][:120], "versions": p["versions"][:300]}
                             for p in fiche.facts.get("products") or []][:20],
            }  # fmt: skip
            if alert.update:  # v0.34.1: an update of an alert sent before, and what changed
                entry["update"] = list(alert.update)
            entry["mail"], entry["mail_why"] = kinds.mail_decision(alert, profile)  # v0.29.1
            if alert.radar:  # published to the shared service once validated
                event = state.radar["events"][alert.radar["id"]]
                entry["radar"] = radar.payload(event, alert.level)
            if template:
                try:
                    path = word.render(template, word.context(fiche, today=_today()), out / word.filename(alert.id))
                    entry["docx"] = path.name
                    # The facts of the Word file in each language of the contacts; the sender adds the
                    # prose of the sheet validated in that language (word.with_text).
                    entry["ctx"] = {}
                    for lang in languages:
                        laid = fiche if lang == "en" else build(alert, settings, None, lang, fiche.facts["prose"])
                        name = f"{word.SAFE.sub('-', alert.id)}.ctx.{lang}.json"
                        ctx = word.context(laid, today=_today(), lang=lang)
                        (out / name).write_text(json.dumps(ctx, ensure_ascii=False), encoding="utf-8")
                        entry["ctx"][lang] = name
                except Exception as exc:  # a broken template must not stop the watch: mail without the file
                    sheet_errors.append(f"Word sheet of {alert.id} ({template}): {exc}")
            (out / f"{alert.id}.html").write_text(mailhtml.render(fiche.markdown(), entry), encoding="utf-8")
            index.append(entry)
        (out / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=1), encoding="utf-8")
        phases.stop("sheets")
        note = gti_passage(sources, state, catalogue)  # v0.29.3: after the match, which may ask GTI too
        if note:
            print(note)
    finally:
        sources.close()
        if llm:
            llm.close()
    errors, warnings = state.count_failures(errors, int(env("SOURCE_FAILURES", "3") or 3))
    errors += sheet_errors
    state.last = {"at": _now_iso(), "outcome": "done", "items": len(items), "alerts": len(index),
                  "errors": len(errors), "warnings": len(warnings)}  # fmt: skip
    state.save()
    print(f"{profile.id}: {len(items)} new items, {len(index)} alerts -> {out}")
    for w in warnings:
        print(f"  WARN  {w}")
    for e in errors:
        print(f"  ERROR {e}", file=sys.stderr)
    for a in index:
        print(f"  {a['level']:<6} {a['id']}: {a['title']} [{a['prose']}]")

    try:
        contacts = load_contacts(args.contacts) if args.contacts and Path(args.contacts).exists() else []
    except ContactsError as exc:
        print(exc, file=sys.stderr)
        contacts, errors = [], [*errors, "contacts.yaml invalid"]
    analysts = _recipients(env("ANALYST_TO"))
    # At most one mail per alert (v0.26.0). A passage killed after its mails and before it kept its
    # state made the next one draft and mail them again, and the analyst got each alert as many
    # times as the watch failed. So what has been mailed is read first (--mailed), and each mail is
    # recorded as it is sent, in the journal and in the service (on_event), not at the end of the
    # passage: a passage that dies between two mails loses neither.
    mailed = _already_mailed(getattr(args, "mailed", None))
    sink = getattr(args, "on_event", None)

    def record(entry: dict) -> None:
        journal.append(log_path, [entry])
        if sink is None:
            return
        try:
            sink([entry])
        except Exception as exc:  # noqa: BLE001 - the mail is sent; the passage must go on
            print(f"  WARN  {entry.get('alert')}: mail sent, journal not kept by the service ({exc})", file=sys.stderr)

    pipeline = os.environ.get("CI_PIPELINE_URL", "")
    log_path = Path(args.journal) if args.journal else Path(args.state).parent / "alerts-log.jsonl"
    events = [journal.event("drafted", a, cves=a.get("cves")) for a in index]
    # v0.30.1: the kinds the profile sends by themselves, in its windows, before the analysts' mails
    auto_sent, auto_failed = _auto_passage(index, out, profile, settings, contacts, mailed, record, args, errors)
    digest, digest_why = kinds.split_for_mail(index, profile, mailed)  # v0.29.3: the cap of a passage
    if digest:
        print(f"  analysts: {len(digest)} alerts in one digest ({digest_why})")
    for number, a in enumerate(index, start=1):
        if not analysts:
            break
        if a["id"] in digest:
            continue
        if a["id"] in mailed:
            print(f"  analysts: {a['id']} already mailed by an earlier passage, not mailed again")
            continue
        if a.get("mail") is False:  # v0.29.1: drafted, on the review page and in the chat, not mailed
            print(f"  analysts: {a['id']} not mailed ({a.get('mail_why', '')})")
            continue
        sheet_md = (out / f"{a['id']}.md").read_text(encoding="utf-8")
        to = (
            ", ".join(f"{c.label()} [{c.language}]" for c in recipients(a["level"], contacts, profile))
            or "no recipient configured"
        )
        how = (
            f'To send it: <a href="{pipeline}">open the pipeline</a>, job \u201csend-alerts\u201d, button \u25b6. '
            f"To send this one only: variable <code>NGVM_SEND_ONLY</code> = <code>{number}</code> "
            "in the job's form (without it, every alert of the pipeline is sent)."
            if pipeline
            else _send_link(a["id"])
        )
        box = (
            '<div style="background:#fdf6e3;border:1px solid #ecd9a3;border-radius:10px;padding:14px 18px;'
            'font-size:14px;line-height:1.5;color:#5c4813">'
        )
        if a["id"] in auto_sent:  # v0.30.1: the analysts' copy of what went by itself
            tag = "Sent automatically"
            note = (
                f"{box}<b>Sent automatically to {profile.name}</b>: {auto_sent[a['id']]}.<br>Alert {number} of "
                f"{len(index)} of this run, id <code>{a['id']}</code>. Nothing to validate: to correct it, send "
                "a new alert.<br>This note is not in the mail sent.</div>"
            )
        else:
            tag = "To validate"
            failed = f"<b>Automatic sending failed</b>: {auto_failed[a['id']]}.<br>" if a["id"] in auto_failed else ""
            note = (
                f"{box}{failed}<b>To validate before sending to {profile.name}</b> "
                f"(recipients: {to}).<br>Alert {number} of {len(index)} of this run, "
                f"id <code>{a['id']}</code>.<br>{how}{_edit_help(a)}<br>This note is not in the mail sent.</div>"
            )
        attachments = [out / a["docx"]] if a.get("docx") else []
        msg = message(
            f"[{tag}][{profile.id}] {mailhtml.subject(sheet_md, a, fallback=a['title'])}",
            mailhtml.render(sheet_md, a, note=note),
            sheet_md,
            analysts,
            attachments=attachments,
        )
        try:
            result = send(msg, out / "outbox")
            print(f"  analysts: {result}")
            record(journal.event("analysts", a, to=analysts, result=result))
        except MailError as exc:
            print(f"  ERROR mail to analysts: {exc}", file=sys.stderr)
            errors.append(str(exc))
            record(journal.event("analysts", a, to=analysts, error=str(exc)))
    gathered = [a for a in index if a["id"] in digest]
    if gathered and analysts:
        links = {a["id"]: _review_url(a["id"]) for a in gathered}
        html_part, text_part = mailhtml.digest(gathered, links, profile.name or profile.id, digest_why)
        msg = message(f"[To validate][{profile.id}] {len(gathered)} alerts in one digest", html_part, text_part,
                      analysts)  # fmt: skip
        try:
            result = send(msg, out / "outbox")
            print(f"  analysts: digest of {len(gathered)} alerts, {result}")
            for a in gathered:
                record(journal.event("analysts", a, to=analysts, result=f"in a digest: {result}"))
        except MailError as exc:
            print(f"  ERROR digest to analysts: {exc}", file=sys.stderr)
            errors.append(str(exc))
            for a in gathered:
                record(journal.event("analysts", a, to=analysts, error=str(exc)))
    for number, a in enumerate(index, start=1):  # the analysts' Teams channel (v0.22.0), optional
        if a["id"] in mailed or a.get("mail") is False or a["id"] in digest:
            continue
        link = _review_url(a["id"]) or pipeline
        try:
            status = "sent automatically" if a["id"] in auto_sent else "to validate"
            result = teams.notify(profile, a, number, len(index), link, status=status)
        except teams.TeamsError as exc:
            print(f"  ERROR Teams: {exc}", file=sys.stderr)
            errors.append(str(exc))
            record(journal.event("analysts", a, to=["teams"], error=str(exc)))
            break
        if result:
            print(f"  analysts: {result}")
            record(journal.event("analysts", a, to=["teams"], result=result))
    if gathered:  # v0.29.3: one card for the digest
        try:
            result = teams.notify_digest(profile, gathered, env("REVIEW_URL").rstrip("/") or pipeline, digest_why)
            if result:
                print(f"  analysts: digest {result}")
        except teams.TeamsError as exc:
            print(f"  ERROR Teams: {exc}", file=sys.stderr)
            errors.append(str(exc))
    journal.append(log_path, events)  # the drafted alerts; the mails were recorded as they were sent
    journal.publish(log_path, out)
    print(f"  {phases.line()}")  # v0.26.0: which phase took the time, and the memory it needed
    return 3 if errors else 0


def _auto_passage(
    index: list[dict], out: Path, profile: Any, settings: Any, contacts: list, mailed: set[str], record: Any,
    args: argparse.Namespace, errors: list[str],
) -> tuple[dict[str, str], dict[str, str]]:  # fmt: skip
    """v0.30.1: send by themselves the alerts of the kinds `alerts.auto_send` names, when one of its
    windows is open; (sent: id -> what the analysts' copy says, failed: id -> why, left to an analyst)."""
    sent: dict[str, str] = {}
    failed: dict[str, str] = {}
    if radar.is_radar(profile) or not index:
        return sent, failed
    try:
        auto = autosend.settings(profile)
    except autosend.AutoSendError as exc:
        errors.append(str(exc))
        return sent, failed
    if auto is None:
        return sent, failed
    window = auto.window()
    if window is None:
        print(f"  auto-send: outside its windows ({'; '.join(w.text() for w in auto.windows)}, {auto.timezone}): "
              "every alert waits for an analyst")  # fmt: skip
        return sent, failed
    todo, left = autosend.chosen(index, auto, mailed)
    for aid, why in left:
        failed[aid] = why
        print(f"  auto-send: {aid} left to an analyst ({why})")
    llm: list[LlmClient] = []
    try:
        for a in todo:
            ok, said = _send_auto(a, out, profile, settings, contacts, auto, window, record, args.profile, llm)
            (sent if ok else failed)[a["id"]] = said
            print(f"  auto-send: {a['id']}: {said}")
            if ok and auto.teams:
                try:
                    result = teams.notify_client(profile, a)
                    if result:
                        record(journal.event("client-teams", a, result=result, by=autosend.BY))
                except teams.TeamsError as exc:
                    print(f"  ERROR client's Teams: {exc}", file=sys.stderr)
                    errors.append(f"client's Teams: {exc}")
                    record(journal.event("client-teams", a, error=str(exc), by=autosend.BY))
    finally:
        for c in llm:
            c.close()
    if sent:  # the send-alerts job of the pipeline does not send them again
        for a in index:
            if a["id"] in sent:
                a["auto_sent"] = sent[a["id"]]
        (out / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=1), encoding="utf-8")
    return sent, failed


def _send_auto(
    a: dict, out: Path, profile: Any, settings: Any, contacts: list, auto: autosend.AutoSend,
    window: autosend.Window, record: Any, profile_path: str, llm: list,
) -> tuple[bool, str]:  # fmt: skip
    """Mail one alert to its recipients, one mail per language; (sent to every one, what to say)."""
    from via.service.sender import _word

    to = recipients(a["level"], contacts, profile)
    if not to:
        return False, f"no recipient for level {a['level']} (contacts.yaml, alerts.recipients)"
    groups: dict[str, list[str]] = {}
    for c in to:
        groups.setdefault(c.language if auto.languages == "translated" else "en", []).append(c.email)
    attach = list(profile.alerts.get("attach") or ["docx"])
    try:
        ref_html, ref_text, ref_files, _ = _final_content(a, out, None, attach)
    except ValueError as exc:
        return False, str(exc)
    by = f"{autosend.BY} ({window.text()}, {auto.timezone})"
    done, problems = [], []
    for lang, emails in sorted(groups.items()):
        text, body, files, used = ref_text, ref_html, ref_files, "en"
        if lang != "en":
            try:
                if not llm and settings.llm.enabled:
                    llm.append(LlmClient(settings.llm))
                text, _ = translate(llm[0] if llm else None, ref_text, lang)
                body = mailhtml.render(text, a, lang)
                files = _word(a, out, lang, text, profile, profile_path, attach, _word_template, _today)
                used = lang
            except (TranslationError, ValueError, OSError, word.ConversionError) as exc:
                text, body, files = ref_text, ref_html, ref_files
                print(f"  auto-send: {a['id']}: no translation into {lang} ({exc}), the English reference sent")
        msg = message(mailhtml.subject(text, a, used, a.get("title", "")), body, text, emails, attachments=files)
        try:
            result = send(msg, out / "outbox")
        except MailError as exc:
            problems.append(f"{', '.join(emails)}: {exc}")
            record(journal.event("send-failed", a, to=emails, language=used, by=by, error=str(exc)))
            continue
        done += emails
        record(journal.event("sent", a, to=emails, result=result, language=used, by=by,
                             files=[f.name for f in files]))  # fmt: skip
    if problems:
        return False, "not sent to " + "; ".join(problems) + (f" (sent to {', '.join(done)})" if done else "")
    now = teams.posted(auto.timezone)
    return True, f"{now}, window {window.text()}, to {', '.join(done)}"


def _already_mailed(path: str | None) -> set[str]:
    """The alert ids of `path` (a JSON list), empty when there is no such file: what an earlier
    passage has already mailed to the analysts (v0.26.0)."""
    if not path or not Path(path).is_file():
        return set()
    try:
        return {str(i) for i in json.loads(Path(path).read_text(encoding="utf-8"))}
    except (ValueError, OSError) as exc:
        print(f"  WARN  --mailed unreadable ({exc}): the alerts may be mailed again", file=sys.stderr)
        return set()


def _review_url(alert_id: str) -> str:
    review = env("REVIEW_URL").rstrip("/")
    return f"{review}/alerts/{quote(alert_id, safe='')}" if review else ""


def push_technologies(settings, profile, state, transport=None) -> str:  # noqa: ANN001
    """Send the technologies the client watches to the shared intelligence service, at most every 12
    hours: its declared products and watchlist, never which client sent them (D17). Only when the
    profile says `alerts.share_technologies: true` (v0.22.2, off by default): without it, the client
    keeps the shared records and the radar's feed and loses only GTI's search on its technologies."""
    from via.intel.remote import IntelClient, IntelError

    if not profile.alerts.get("share_technologies", False):
        return ""
    last = state.marks.get("intel:technologies", "")
    now = dt.datetime.now(dt.UTC)
    if last and now - dt.datetime.fromisoformat(last) < dt.timedelta(hours=12):
        return ""
    items = [{"vendor": a.vendor, "product": a.product, "cpe": a.cpe or ""} for a in profile.assets]
    for entry in profile.alerts.get("watchlist", []):
        vendor, _, product = entry.partition(" ")
        items.append({"vendor": vendor if product else "", "product": product or vendor, "cpe": ""})
    try:
        client = IntelClient.from_settings(settings.sources, transport)
        if client is None or not items:
            return ""
        try:
            client.technologies(items)
        finally:
            client.close()
    except IntelError as exc:
        return f"  WARN  intel: technologies not sent: {exc}"
    state.marks["intel:technologies"] = now.isoformat(timespec="seconds")
    return f"intel: {len(items)} technologies sent to the shared service"


def cmd_send(args: argparse.Namespace) -> int:
    try:
        profile = load_profile(args.profile)
        contacts = load_contacts(args.contacts) if args.contacts and Path(args.contacts).exists() else []
    except (ProfileError, ContactsError) as exc:
        print(exc, file=sys.stderr)
        return 2
    out = Path(args.alerts)
    index = json.loads((out / "index.json").read_text(encoding="utf-8")) if (out / "index.json").exists() else []
    wanted = list(args.only or []) or _recipients(env("SEND_ONLY").replace(" ", ","))
    if wanted:
        chosen, unknown = select(index, wanted)
        for w in unknown:
            print(
                f"{w}: ERROR no such alert in this pipeline (number 1 to {len(index)}, or an alert id)", file=sys.stderr
            )
        if unknown:
            return 1  # never send a partial choice: the analyst fixes the list and runs the job again
        index = chosen
        print(f"{profile.id}: sending {len(index)} chosen alert(s): {', '.join(a['id'] for a in index)}")
    if not index:
        print(f"{profile.id}: no alert to send (the watch of this pipeline drafted none)")
        return 0
    if not wanted:  # v0.30.1: what went by itself is not sent again, unless an analyst names it
        for a in [a for a in index if a.get("auto_sent")]:
            print(f"{a['id']}: already sent automatically ({a['auto_sent']}), not sent again")
        index = [a for a in index if not a.get("auto_sent")]
        if not index:
            return 0
    failed = 0
    sent_path = out / "sent.json"
    sent = json.loads(sent_path.read_text(encoding="utf-8")) if sent_path.exists() else []
    events = []
    for a in index:
        to = recipients(a["level"], contacts, profile)
        if not to:
            print(
                f"{a['id']}: ERROR no recipient for level {a['level']} (contacts.yaml, alerts.recipients)",
                file=sys.stderr,
            )
            failed += 1
            events.append(journal.event("send-failed", a, error="no recipient"))
            continue
        try:
            html_body, text_body, files, edited = _final_content(
                a, out, Path(args.edits) if args.edits else None, profile.alerts.get("attach")
            )
        except ValueError as exc:
            print(f"{a['id']}: ERROR {exc}", file=sys.stderr)
            failed += 1
            events.append(journal.event("send-failed", a, error=str(exc)))
            continue
        if edited:
            print(f"{a['id']}: edited by the analyst ({', '.join(edited)})")
        subject = mailhtml.subject(text_body, a, fallback=a["title"])
        msg = message(subject, html_body, text_body, [c.email for c in to], attachments=files)
        emails = [c.email for c in to]
        try:
            result = send(msg, out / "outbox")
            print(f"{a['id']}: {result} — {', '.join(c.label() for c in to)}")
            entry = journal.event("sent", a, to=emails, result=result, edited=edited, files=[f.name for f in files])
            if a.get("radar"):  # v0.22.0: the validated event goes to the tenants' watches
                print(f"{a['id']}: {radar.publish(a)}")
        except MailError as exc:
            print(f"{a['id']}: ERROR {exc}", file=sys.stderr)
            failed += 1
            entry = journal.event("send-failed", a, to=emails, error=str(exc), edited=edited)
        events.append(entry)
        sent.append({k: entry[k] for k in entry if k != "pipeline"})
    sent_path.write_text(json.dumps(sent, ensure_ascii=False, indent=1), encoding="utf-8")
    if args.journal:
        journal.append(args.journal, events)
        journal.publish(args.journal, out)
    return 1 if failed else 0


CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


def _final_content(
    a: dict, out: Path, edits: Path | None, attach: list[str] | None = None
) -> tuple[str, str, list[Path], list[str]]:
    """Mail body (HTML, text), attachments and what the analyst edited: `edits/<id>.md` replaces the
    sheet, `edits/<id>.docx` the Word file. An edited sheet may not cite a CVE the alert does not.
    The client gets the Word file (`docx`) and/or a PDF made from it now (`pdf`)."""
    attach = list(attach if attach is not None else ["docx"])
    text = (out / f"{a['id']}.md").read_text(encoding="utf-8")
    html_body = (out / f"{a['id']}.html").read_text(encoding="utf-8")
    sheet = out / a["docx"] if a.get("docx") else None
    edited = []
    if edits and (edits / f"{a['id']}.md").exists():
        new = (edits / f"{a['id']}.md").read_text(encoding="utf-8")
        foreign = sorted(set(CVE_RE.findall(new)) - set(CVE_RE.findall(text)) - set(a.get("cves", [])))
        if foreign:
            raise ValueError(f"edits/{a['id']}.md cites {', '.join(foreign)}, which this alert does not: not sent")
        if not new.strip():
            raise ValueError(f"edits/{a['id']}.md is empty: not sent")
        text, html_body = new, mailhtml.render(new, a)
        edited.append("text")
    if edits and sheet and (edits / sheet.name).exists():
        sheet = edits / sheet.name
        edited.append("docx")
    files = []
    if sheet and "docx" in attach:
        files.append(sheet)
    if sheet and "pdf" in attach:
        try:
            files.append(word.to_pdf(sheet, out / "pdf"))
        except word.ConversionError as exc:
            raise ValueError(f"PDF of {sheet.name}: {exc}: not sent") from exc
    return html_body, text, files, edited


def select(index: list[dict], wanted: list[str]) -> tuple[list[dict], list[str]]:
    """The alerts named by number (position in this pipeline, from 1), full id or id suffix."""
    chosen, unknown = [], []
    for w in wanted:
        if w.isdigit() and 1 <= int(w) <= len(index):
            hits = [index[int(w) - 1]]
        else:
            hits = [a for a in index if a["id"] == w or a["id"].endswith("-" + w)]
        if len(hits) != 1:
            unknown.append(w)
        elif hits[0] not in chosen:
            chosen.append(hits[0])
    return chosen, unknown


def cmd_check_template(args: argparse.Namespace) -> int:
    problems = word.check_template(args.template)
    for p in problems:
        print(f"FAIL  {p}", file=sys.stderr)
    if not problems:
        print(f"OK    {args.template} (Word template of the alert sheet)")
    return 1 if problems else 0


def cmd_test_mail(args: argparse.Namespace) -> int:
    """Send one test message with the mail settings of this project, to check them."""
    to = list(args.to or []) or _recipients(env("ANALYST_TO"))
    if not to:
        print("no recipient: --to, or the CI/CD variable NGVM_ANALYST_TO", file=sys.stderr)
        return 2
    where = os.environ.get("CI_PROJECT_PATH", "local run")
    body = (
        f"NGVM test message ({where}).\n\nIf you read it, the vulnerability intelligence's alerts will come the "
        "same way: sender, relay and recipients are right."
    )
    msg = message(f"[CERT Alert] Sending test — {where}", f"<p>{body}</p>".replace("\n\n", "</p><p>"), body, to)
    print(f"From: {msg['From']}  To: {msg['To']}  transport: {env('MAIL_TRANSPORT', 'smtp')}")
    try:
        print(send(msg, Path(args.out) if args.out else None))
    except MailError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 1
    return 0


def cmd_check_sources(args: argparse.Namespace) -> int:
    """Read every source of the catalogue once (enabled or not) and report what came back."""
    from .certfr import parse_feed
    from .feeds import csaf_entries, csaf_index, parse_generic_feed

    settings = load_settings(args.settings)
    catalogue = load_catalogue(args.sources)
    sources = Sources(settings.sources, fixtures_dir=args.fixtures)
    print(describe_relay(settings))
    bad = 0
    try:
        for src in catalogue:
            flag = "on " if src.enabled else "off"
            before = Counter(sources.relay.routes) if sources.relay else Counter()
            try:
                if src.kind == "certfr":
                    detail = f"{len(parse_feed(sources.certfr_feed(src.feed), src.feed))} publications"
                elif src.kind == "kev":
                    detail = f"{len(sources.kev())} entries"
                elif src.kind == "rss":
                    pubs = parse_generic_feed(sources.fetch_text(src.url), src)
                    if not pubs:
                        raise ValueError("no item")
                    detail = f"{len(pubs)} items, latest: {pubs[0].title[:60]}"
                elif src.kind == "csaf":
                    kind, index = csaf_index(sources, src.url)
                    entries = csaf_entries(kind, index, sources.fetch_text(index))
                    detail = f"{len(entries)} documents ({kind}), latest {entries[0][1] if entries else '-'}"
                elif src.kind == "intel":
                    from via.intel.remote import IntelClient

                    client = IntelClient.from_settings(settings.sources)
                    if client is None:
                        detail = "no shared service (NGVM_INTEL_URL): not read"
                    else:
                        try:
                            detail = f"{len(client.feed().get('items') or [])} items in the shared feed"
                        finally:
                            client.close()
                elif src.kind == "gti":
                    detail = "GTI search, radar only" + ("" if settings.sources.gti_enabled else " (GTI disabled)")
                else:
                    detail = "via cvelistV5" + (f" ({', '.join(src.vendors)})" if src.vendors else "")
                if sources.relay:  # v0.23.4: which way each source went
                    used = sources.relay.routes - before
                    detail += " [" + (", ".join(sorted(used)) or "cache") + "]"
                print(f"OK  {flag} {src.category:<13} {src.id:<18} {detail}")
            except Exception as exc:  # noqa: BLE001 - report every failure, whatever it is
                bad += 1
                print(f"KO  {flag} {src.category:<13} {src.id:<18} {type(exc).__name__}: {str(exc)[:150]}")
    finally:
        sources.close()
    return 3 if bad else 0


def cmd_contacts(args: argparse.Namespace) -> int:
    try:
        profile = load_profile(args.profile)
        contacts = load_contacts(args.contacts)
    except (ProfileError, ContactsError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 2
    print(f"{profile.id}: {len(contacts)} contacts in {args.contacts}")
    for c in contacts:
        state = "" if c.active else "  (inactif)"
        print(f"  {c.label():<45} {c.email:<35} {'/'.join(c.receive)}{state}")
    for level in ("urgent", "info"):
        print(f"  -> {level}: {', '.join(c.email for c in recipients(level, contacts, profile)) or 'personne'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="via", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    w = sub.add_parser("watch", help="draft alerts for what is new since the last run")
    w.add_argument("profile", help="client.yaml")
    w.add_argument("--settings", default="config/settings.yaml")
    w.add_argument("--state", default=".cache/watch-state.json", help="what was already seen (kept between runs)")
    w.add_argument("--out", default="alerts")
    w.add_argument("--fixtures", help="read sources from a fixtures directory (tests, demos)")
    w.add_argument("--no-llm", action="store_true")
    w.add_argument("--contacts", default="contacts.yaml", help="client contacts, named in the analysts' mail")
    w.add_argument("--journal", help="alerts journal (default: alerts-log.jsonl next to --state)")
    w.add_argument(
        "--sources",
        default="config/watch-sources.yaml",
        help="catalogue of watch sources (default without the file: CERT-FR, KEV, cvelistV5)",
    )
    w.add_argument(
        "--inventory",
        default="auto",
        help="last daily inventory: auto (runner cache work/assets, else the artifacts of the project's last "
        "triage job), none, or a directory",
    )
    w.add_argument(
        "--applications",
        default="auto",
        help="the tenant's applications table (v0.23.3): a JSON file, or auto (applications.yaml of the project)",
    )
    w.add_argument("--proposals", help="where to write the LLM's proposals for the applications table (JSON)")
    w.add_argument("--mailed", help="JSON list of alert ids already mailed to the analysts: not mailed again")
    w.set_defaults(func=cmd_watch)
    s = sub.add_parser("send", help="mail the alerts of a watch run to the client")
    s.add_argument("profile", help="client.yaml")
    s.add_argument("--alerts", default="alerts")
    s.add_argument(
        "--only",
        nargs="*",
        help="alerts to send, by number in this pipeline (1, 2…) or id (default: NGVM_SEND_ONLY, else all)",
    )
    s.add_argument("--journal", help="alerts journal to append to (e.g. .watch/alerts-log.jsonl)")
    s.add_argument("--edits", help="directory of the analysts' edited sheets (edits/<alert id>.md or .docx)")
    s.add_argument("--contacts", default="contacts.yaml", help="client contacts (optional file)")
    s.set_defaults(func=cmd_send)

    t = sub.add_parser("check-template", help="check a Word template of the alert sheet (tags NGVM fills)")
    t.add_argument("template", nargs="?", default="templates/alert.docx")
    t.set_defaults(func=cmd_check_template)

    m = sub.add_parser("test-mail", help="send one test message with this project's mail settings")
    m.add_argument("--to", nargs="*", help="recipients (default: NGVM_ANALYST_TO)")
    m.add_argument("--out", help="without NGVM_SMTP_HOST, write the message there instead")
    m.set_defaults(func=cmd_test_mail)
    k = sub.add_parser("check-sources", help="read every watch source once and report (enabled or not)")
    k.add_argument("--sources", default="config/watch-sources.yaml")
    k.add_argument("--settings", default="config/settings.yaml")
    k.add_argument("--fixtures", help="read sources from a fixtures directory")
    k.set_defaults(func=cmd_check_sources)
    c = sub.add_parser("contacts", help="check contacts.yaml and list who receives what")
    c.add_argument("profile", help="client.yaml")
    c.add_argument("--contacts", default="contacts.yaml")
    c.set_defaults(func=cmd_contacts)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
