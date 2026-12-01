"""Single-user loopback editor over native authoring and approval custody.

A lifecycle-bound cadence runner records due occurrences. Local provisioning is
explicitly synthetic; model delivery requires a separate approved destination. A standalone trusted
host may inject an owner-bound runtime; HTTP forms can never select that owner.
"""
from __future__ import annotations

import argparse
import asyncio
from contextlib import closing, asynccontextmanager, suppress
from copy import deepcopy
from hashlib import sha256
from html import escape
import ipaddress
import os
from pathlib import Path
from functools import lru_cache
import re
import secrets
import stat
import threading
from urllib.parse import parse_qs, urlsplit, urlencode, urlunsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from starlette.routing import Route

from triadicbrain.assurance import control_admin as admin, control_authoring as authoring
from triadicbrain.assurance.canonical import sha256_bytes
from triadicbrain.assurance.linux_store import CustodyStore
from .principles import APPROVED, PrincipleContent
from .cadence import CadenceScheduler, SCHEDULE_KIND, utc_now
from .editor_help import help_panel, examples_html, SCRIPT, DEFAULT_GUIDANCE
from .feedback import DEFAULT_REQUEST
from .receipts import ObservationJournal
from .user_input import retain_input, read_input, empty_input, validate_input
from . import guided_ux
from .timing_ui import clock_hour_controls, timing_summary
from . import context_fields_ui
from .model_discovery import models
from .local_model_files import file_fields, inspect_model_path, choose_model_file

PRINCIPAL = {'id': 'LOCAL-MEMENTO-OWNER', 'role': 'custodian', 'credential_version': 1}
PROFILE = 'MEMENTO-LOCAL-ONLY'
# Includes URL-encoding expansion of bounded repeated rows plus joined text.
# Per-field, source and total native-text limits are independently enforced.
MAX_FORM = 196608
TEXT_ORIGINS = {'USER_PASTED': 'User supplied text',
                'MODEL_RECONSTRUCTED': 'Model prepared or rephrased text'}


def text_origin_input(value, *, identifier='text-origin'):
    options = ''.join('<option value="' + key + '"' + (' selected' if key == value else '') + '>' + label + '</option>'
                      for key, label in TEXT_ORIGINS.items())
    return ('<label for="' + identifier + '">Text origin</label><select id="' + identifier +
            '" name="text_origin">' + options + '</select><small>Label model-written or rephrased text honestly. This does not grant approval.</small>')


@lru_cache(maxsize=1)
def timezone_names():
    return frozenset(available_timezones())


CSS = '''
:root{color-scheme:light;--ink:#24332e;--muted:#596a61;--line:#cbd7cf;--control-line:#879e90;--green:#285b43;--bg:#f5f7f2;--surface:#fff;--sidebar:#eaf0e8;--selected:#dce9de;--notice:#f8f2df;--notice-ink:#514523;--error:#fff0ed;--error-ink:#702f25;--focus:#855d12}
html[data-theme=dark]{color-scheme:dark;--ink:#e5eee9;--muted:#b5c6bc;--line:#536d60;--control-line:#809b8d;--green:#9ad8b9;--bg:#111b1b;--surface:#192727;--sidebar:#21332f;--selected:#2b443a;--notice:#393421;--notice-ink:#f3e9c7;--error:#482c29;--error-ink:#ffded8;--focus:#ffda78}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 Arial,Helvetica,sans-serif}a{color:var(--green)}p{margin:8px 0 16px}p,small{overflow-wrap:anywhere}h1,h2,.brand{font-family:Georgia,serif;font-weight:400}h1{font-size:44px;line-height:1.15;letter-spacing:-1.2px;margin:12px 0 16px}h2{font-size:28px;line-height:1.25;margin:0 0 16px}h3{font-size:18px;margin:24px 0 12px}.eyebrow{font-size:12px;letter-spacing:1.8px;font-weight:700;text-transform:uppercase;color:var(--muted)}.muted,small{color:var(--muted)}small{display:block;font-size:13px;margin:8px 0}
:focus-visible{outline:3px solid var(--focus);outline-offset:4px}.skip-link{position:absolute;top:-100px}.skip-link:focus{top:4px;left:12px;background:var(--surface);padding:12px;z-index:10}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:24px;padding:22px 40px;border-bottom:1px solid var(--line);background:var(--surface)}.brand{font-size:26px;line-height:1.2;color:var(--ink);text-decoration:none;white-space:nowrap}.brand-mark{display:inline-grid;place-items:center;width:36px;height:36px;border:1px solid var(--control-line);border-radius:50%;font:700 14px Arial,sans-serif;color:var(--green);margin-right:12px;vertical-align:middle}.topbar-controls{display:flex;align-items:center;gap:16px}.appearance-control{display:flex;align-items:center;gap:8px}.appearance-control label{font-size:14px;font-weight:400;margin:0;color:var(--muted)}.appearance-control select{width:auto;min-width:92px}.workspace-label{font-size:14px;color:var(--muted)}
.workflow-steps{display:flex;flex-wrap:wrap;gap:12px 30px;padding-left:22px;margin:24px 0;font-size:14px}.workflow-steps li{padding-left:2px}[hidden]{display:none!important}nav{display:flex;flex-wrap:wrap;gap:12px}.primary-nav{padding:12px 40px;background:var(--surface);border-bottom:1px solid var(--line)}.primary-nav a{display:inline-flex;align-items:center;min-height:44px;padding:8px 20px;border:1px solid var(--control-line);border-radius:6px;text-decoration:none;font-weight:600}.primary-nav a:hover{background:var(--selected)}
.record-layout{display:grid;grid-template-columns:300px minmax(0,1fr);max-width:1600px;margin:0 auto}.record-layout.no-records{grid-template-columns:1fr}.records{background:var(--sidebar);border-right:1px solid var(--line);padding:28px 20px;min-width:0}.records>h2{font-size:23px;margin:16px 0 28px}.records nav{flex-direction:column;margin-top:28px}.records nav h2{font:700 18px Arial,sans-serif}.record-link{display:block;padding:16px;border:1px solid var(--line);border-radius:7px;background:var(--surface);overflow-wrap:anywhere;text-decoration:none}.record-link[aria-current=page]{background:var(--selected);border-color:var(--green);font-weight:700;box-shadow:inset 3px 0 var(--green)}.records textarea{min-height:100px}#record-browser>summary{display:none}.record-capacity{font-size:13px;color:var(--muted);margin-top:16px}.records summary{color:var(--green)}.current-record{min-width:0;padding:40px 44px;scroll-margin-top:20px}.workspace-intro{margin-bottom:28px}.workspace-intro>p{max-width:80ch}.connection-banner{background:var(--sidebar);border:1px solid var(--line);border-radius:7px;padding:18px 22px;margin:24px 0 28px}.note-progress{margin:0 0 24px;padding:16px 20px;border-left:3px solid var(--green);background:var(--sidebar)}.note-progress p{margin:0 0 8px}.connection-banner p{margin:8px 0 0;font-size:14px;color:var(--muted)}.selected-record{margin-bottom:24px}.selected-record h2{font-size:23px}.selected-record>p{font-size:14px;color:var(--muted)}
.grid{display:grid;grid-template-columns:minmax(0,1fr);gap:0}.grid>section,.grid>aside{min-width:0}.card{background:var(--surface);border:1px solid var(--line);border-radius:7px;padding:28px;margin-bottom:24px}.card-heading{padding-bottom:20px;border-bottom:1px solid var(--line);margin-bottom:24px}.card-heading h2{margin:10px 0 0}label{font-weight:600;display:block;margin:20px 0 8px}textarea,input,select{font:inherit;border:1px solid var(--control-line);border-radius:5px;padding:10px 12px;background:var(--surface);color:var(--ink);max-width:100%}textarea{width:100%;min-height:260px;resize:vertical;line-height:1.65}select,input:not([type=checkbox]):not([type=hidden]){width:100%}button,input,select{min-height:44px}.appearance-control select{width:auto}button,.button{display:inline-block;background:var(--green);color:var(--surface);border:1px solid var(--green);border-radius:6px;font:600 15px/1.4 Arial,Helvetica,sans-serif;padding:12px 18px;cursor:pointer;text-decoration:none;margin:8px 8px 0 0}.secondary{background:var(--surface);color:var(--green);border-color:var(--control-line)}.danger{background:#793c33;color:white;border-color:#793c33}.status{font-weight:700;font-size:14px;color:var(--green);background:var(--selected);display:inline-block;padding:5px 10px;border-radius:5px}.notice{border-left:4px solid #cbb368;padding:12px 16px;background:var(--notice);color:var(--notice-ink);border-radius:4px;margin:18px 0}.error{background:var(--error);color:var(--error-ink);border-color:#ae5140}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:16px/1.65 ui-monospace,monospace;margin:18px 0;padding:18px;background:var(--selected);border:1px solid var(--line);border-radius:6px;tab-size:4}details{margin-top:18px}summary{cursor:pointer;color:var(--muted);padding:10px 0;min-height:44px}.context-help{border:1px solid var(--line);border-radius:6px;padding:0 12px;background:var(--sidebar)}.help-body{max-width:70ch}.example-text{min-height:110px}code{font-size:12px;overflow-wrap:anywhere}.row{display:flex;gap:12px}.row>*{flex:1;min-width:0}footer{font-size:13px;color:var(--muted);border-top:1px solid var(--line);padding:24px 40px;max-width:1600px;margin:0 auto}input[type=checkbox]{margin-right:8px;min-height:auto}label.confirm{font-weight:400}#timing{scroll-margin-top:24px}
dialog{width:min(560px,calc(100% - 32px));max-height:85vh;overflow:auto;border:1px solid var(--control-line);border-radius:8px;padding:24px;background:var(--surface);color:var(--ink)}dialog::backdrop{background:rgb(0 0 0 / .45)}
@media(max-width:1000px){.record-layout{grid-template-columns:240px minmax(0,1fr)}.current-record{padding:28px 24px}.topbar{padding:20px 24px}.primary-nav{padding:12px 24px}.workspace-label{display:none}}
@media(max-width:900px){#record-browser>summary{display:list-item}#record-browser nav{max-height:240px;overflow-y:auto}.topbar{padding:18px 16px;align-items:flex-start;flex-wrap:wrap;gap:16px}.brand{font-size:24px}.topbar-controls{margin-left:auto}.primary-nav{padding:12px 16px;gap:8px}.primary-nav a{padding:8px 12px;font-size:14px}.record-layout{grid-template-columns:1fr}.records{border-right:0;border-bottom:1px solid var(--line);padding:20px 16px}.records>h2{margin:10px 0 20px}.records nav{margin-top:16px}.current-record{padding:28px 16px}h1{font-size:34px}.card{padding:20px}.row{flex-wrap:wrap}.row>*{flex-basis:100%}footer{padding:20px 16px}}
'''


def _definition(profile_id=PROFILE, *, owner_bound=False):
    admin._id(profile_id)
    # Required native draft structure only; these metadata are not user principles.
    step = {'id': 'LOCAL-TEXT', 'title': 'Review entered text', 'kind': 'human_procedure',
            'phase': 'admission', 'operation': None,
            'arguments': {'procedure': 'Review exact locally entered text. No control activation.'}}
    control = {'id': 'LOCAL-TEXT', 'version': 1, 'title': 'Local text review', 'enabled': True,
        'applicability': {'contexts': ['WORK'], 'action_stages': ['REQUESTED'], 'predicates': []},
        'procedure': step, 'evidence_requirements': [], 'units': {},
        'review_criteria': 'No interpretation or adherence is established.', 'mappings': []}
    profile = {'schema_id': admin.PROFILE_SCHEMA, 'id': profile_id, 'version': 1,
        'effective_from': '2000-01-01T00:00:00Z', 'approved_by': 'NOT-ACTIVATED',
        'applicability': ('Owner-bound local authoring profile.' if owner_bound else 'Synthetic local-only authoring profile, not provisioned identity.'),
        'references': [], 'responsible_roles': ['reviewer', 'custodian'], 'requirements': [],
        'retention_days': 30, 'coverage': 'DECLARED_APPLICATION_PATH_ONLY',
        'uncovered_requirements': ['No adherence proof; delivery requires a separate verified subscription.'],
        'human_review_required': True, 'analysis_mode': 'CAPTURE_ONLY',
        'business_control_effect': 'OBSERVE_AND_REPORT_ONLY', 'controls': [control],
        'ucc_plan': {'schema_id': 'control-anchor.ucc-plan.v1', 'plan_id': profile_id,
                     'version': 1, 'steps': [step]}}
    return admin.create_pack(identifier=profile_id, version=1, title='Local Memento authoring',
        publisher='Local interface', rights='Local metadata only; user text retained separately.', profile=profile)


def open_store(path: Path):
    """Use an explicitly chosen private directory, never a path supplied by HTTP."""
    path = Path(path).absolute()
    if any(p.is_symlink() for p in [path, *path.parents]):
        raise ValueError('Choose an ordinary directory without symlinks.')
    path.mkdir(mode=0o700, parents=False, exist_ok=True)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or (os.name != 'nt' and
            (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077)):
        raise ValueError('State directory must belong to you and be private (mode 0700).')
    # Required native provenance fields are explicitly synthetic, not a claimed build.
    marker = sha256(b'MEMENTO-LOCAL-UI-SYNTHETIC-CUSTODY-V1').hexdigest()
    return CustodyStore(path, {'source_commit': '0' * 40, 'build_identity_sha256': marker,
        'provider_mode': 'DETERMINISTIC_LOCAL_PROTOCOL_SIMULATOR',
        'model_name': 'NO_MODEL_LOCAL_AUTHORING_ONLY', 'model_digest': marker,
        'max_queue': 1, 'model_request_limit': 0, 'work_deadline_utc': '2099-01-01T00:00:00Z'})


class LocalEditor:
    def __init__(self, store, port, *, clock=utc_now, principal=None,
                 profile_id=None, content=None, scheduler=None, local_record_id=None):
        # Runtime configuration is trusted host code, never form or MCP input.
        supplied = (principal, profile_id, content, scheduler)
        self.owner_bound = any(value is not None for value in supplied)
        if self.owner_bound and any(value is None for value in supplied):
            raise ValueError('COMPLETE_EDITOR_OWNER_BINDING_REQUIRED')
        self.store, self.port = store, port
        self.csrf = secrets.token_urlsafe(32)
        self.principal = deepcopy(principal if self.owner_bound else PRINCIPAL)
        self.profile_id = profile_id if self.owner_bound else (local_record_id or PROFILE)
        if local_record_id and self.owner_bound:
            raise ValueError('LOCAL_RECORD_CANNOT_REMAP_HOST_OWNER')
        self.catalog = None
        self.record_meta = None
        self._ollama = None
        self._ollama_closed = threading.Event()
        self.drive = None
        admin._principal(self.principal)
        admin._id(self.profile_id)
        if self.owner_bound:
            if (content.store is not store or scheduler.store is not store or
                    scheduler.content is not content or scheduler.principal != self.principal or
                    scheduler.profile_id != self.profile_id):
                raise ValueError('EDITOR_RUNTIME_BINDING_MISMATCH')
            self.content, self.scheduler = content, scheduler
        else:
            self.content = PrincipleContent(store, origin='USER', authorize=lambda p, f, a:
                p == self.principal and f == self.profile_id and a in ('approve', 'revoke'))
            self.scheduler = CadenceScheduler(store, self.principal, self.profile_id, self.content, clock=clock)

    @property
    def ollama(self):
        # Local inference is a separate, default-off destination. An injected
        # authenticated owner runtime cannot select this local trust boundary.
        if self.owner_bound:
            raise ValueError('LOCAL_MODEL_REQUIRES_LOCAL_WORKSPACE')
        with self.store.lock:
            if self._ollama is None:
                from .ollama_local import LocalOllama
                self._ollama = LocalOllama(self)
            if self._ollama_closed.is_set():
                self._ollama.close()
            return self._ollama

    def close_ollama(self):
        # Do not wait for a bounded model body write's custody lock just to
        # close admission. A not-yet-started worker sees this flag when it
        # lazily obtains the adapter, and cannot reopen it after shutdown.
        self._ollama_closed.set()
        service = self._ollama
        if service is not None:
            service.close()

    def latest(self):
        drafts = authoring.list_authoring_drafts(self.store, self.principal)['drafts']
        for item in drafts:
            draft = authoring.get_authoring_draft(self.store, self.principal, item['draft_id'])
            if draft['definition']['baseline']['profile']['id'] == self.profile_id:
                return draft
        return None

    def head(self):
        with closing(self.store.connect()) as db:
            return self.content._head(db, self.principal, self.profile_id)

    def schedule(self):
        return self.scheduler.schedule()

    def inputs(self, draft):
        if not draft:
            return empty_input()
        with closing(self.store.connect()) as db:
            return read_input(db, self.principal, draft['source_ref'])

    def input_view(self, value):
        labels = {'purpose': 'Purpose of this record', 'source_kind': 'Source kind', 'reference': 'Source reference', 'action': 'Legacy action data (read-only; not execution authority)', 'feedback_enabled': 'Receiver feedback setting', 'feedback_request': 'Exact receiver reporting request', 'feedback_window_seconds': 'Feedback response window in seconds'}
        labels['model_file'] = 'Selected local model file or folder (runtime connection required)'
        return ''.join('<p><strong>' + labels[key] + '</strong></p><pre>\n' + escape(value[key]) + '</pre>'
                       for key in labels if value.get(key)) + (context_fields_ui.sources_view(value) if 'sources' in value else '')

    def hidden(self, name, value):
        return f'<input type="hidden" name="{escape(name)}" value="{escape(str(value or ""), quote=True)}">'

    def url(self, path):
        if not self.catalog or self.profile_id == PROFILE:
            return path
        parts = urlsplit(path)
        query = parse_qs(parts.query)
        query.setdefault('record', [self.profile_id])
        return urlunsplit(('', '', parts.path, urlencode(query, doseq=True), parts.fragment))

    def form(self, action, body):
        return f'<form action="{escape(self.url(action), quote=True)}" method="post">{self.hidden("csrf", self.csrf)}{body}</form>'

    def page(self, body, status=200, *, section='note'):
        model_status = self.ollama.status() if not self.owner_bound else None
        guide = guided_ux.journey(self, model_status) if not self.owner_bound else None
        steps = guided_ux.progress(self, guide) if guide and section != 'setup' else ''
        guidance = guided_ux.next_action(self, guide) if guide and section == 'note' and status == 200 else ''
        introduction = ('Write approved guidance for your authorized receiver.' if self.owner_bound else
                        'Keep your assistant grounded. Define core instructions, point to reference sources, and schedule reviews to check for context drift.')
        local_target_configured = bool(model_status and (model_status['state'] != 'OFF' or model_status.get('saved_model')))
        # A paused or changed local approval must not silently switch its
        # destination to the manual DOT fallback. Explicit handoff remains.
        if not self.owner_bound and not local_target_configured and 'id="manual-handoff-prompt"' not in body:
            body += ('<dialog id="manual-due-dialog" aria-labelledby="manual-due-title" data-status-url="' + escape(self.url('/manual-due'), quote=True) + '">'
                '<h2 id="manual-due-title">A note is due. Copy and paste it to your DOT.</h2>'
                '<p id="manual-due-time"></p><p>Keep this editor and browser tab open for these reminders. Nothing has been sent to your DOT. You must review the prompt, then copy, paste and send it yourself.</p>'
                + self.form('/manual-handoff', '<input type="hidden" name="approval_sha256" value=""><button type="submit">Review copy-paste prompt for your DOT</button>')
                + '<button class="secondary" type="button" id="dismiss-manual-due">Not now</button>'
                '<p><small>Dismissing only hides this reminder in this tab. It does not record delivery, receipt or completion.</small></p></dialog>')
        connection_label = ('Connected owner access' if self.owner_bound else 'On this computer')
        connection_note = ('Explicitly approved text is available to the configured authenticated owner. '
                           'Scheduled delivery requires an active verified subscription.' if self.owner_bound else
                           'No account sign-in or connected ChatGPT delivery.')
        local_navigation = '' if self.owner_bound else ('<a href="' + escape(self.url('/connections'), quote=True) + '"' + (' aria-current="page"' if section == 'model' else '') + '>Local model</a>'
            '<a href="' + escape(self.url('/sources/drive'), quote=True) + '"' + (' aria-current="page"' if section == 'sources' else '') + '>Google Drive sources</a>')
        agent_discovery = '' if self.owner_bound else '<link rel="alternate" type="text/plain" title="Memento AI agent instructions" href="/AGENTS.md">'
        agent_link = '' if self.owner_bound else '<p><a href="' + escape(self.url('/agent-guide'), quote=True) + '">AI agent guide</a> · Instructions for an agent helping you fill out Memento.</p>'
        if model_status and model_status['state'] != 'OFF':
            connection_label = {'READY': 'Local reminders approved', 'PAUSED': 'Local reminders paused',
                'APPROVAL_CHANGED': 'Local delivery needs review'}.get(model_status['state'], 'Check local delivery')
            connection_note = 'Local Ollama delivery is separate from ChatGPT. Check the recorded response and any uncertainty.'
        if section == 'setup':
            connection_label = 'Draft preparation only'
        sidebar = ''
        if self.catalog:
            records = self.catalog.list()
            links = ''.join('<a class="record-link" ' + ('aria-current="page" ' if row['profile_id'] == self.profile_id else '') + 'href="/?record=' + escape(row['profile_id'], quote=True) + '">' + escape(row['title']) + '</a>' for row in records)
            remaining = self.catalog.max_records - len(records)
            capacity = f'<p class="record-capacity">{len(records)} of {self.catalog.max_records} saved notes. You can add {remaining} more.</p>'
            creation = (self.form('/records/new', '<label for="record-title">Note name</label><input id="record-title" name="title" required maxlength="256"><label for="record-purpose">Purpose</label><textarea id="record-purpose" name="purpose" required maxlength="1024"></textarea><p>Create a separate note. You will still need to write, review and approve it before setting up reminders.</p><button type="submit">Create note</button>') if remaining else '<p role="status">Record limit reached. Existing records can still be edited and reviewed.</p>')
            sidebar = '<aside class="records" aria-label="Local workspace"><div class="eyebrow">Your workspace</div><h2>Your saved guidance.</h2><details id="record-browser" open><summary>Choose a saved note</summary><nav aria-label="Saved guidance records"><h2>Saved guidance</h2>' + links + '</nav>' + capacity + '<details><summary>Create another note</summary>' + creation + '</details></details></aside>'
        if self.record_meta and section != 'setup':
            purpose = self.inputs(self.latest()).get('purpose', self.record_meta['purpose'])
            body = '<section class="selected-record"><h2 tabindex="-1" data-page-focus>' + escape(self.record_meta['title']) + '</h2><details><summary>About this note</summary><p>Purpose: ' + escape(purpose) + ' (changes need your approval)</p><p>Opening a note does not send it. Edit it below, then save and preview your changes.</p><details><summary>Technical details for connecting this note</summary><code>' + escape(self.profile_id) + '</code><p>Use this ID with --record when reviewing a destination or starting a consumer. Selecting here does not start one.</p></details></details></section>' + body
        response = HTMLResponse(f'''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Memento Vivere · Local editor</title>
<link rel="stylesheet" href="/style.css">{agent_discovery}<script src="/editor-help.js" defer></script></head><body data-record="{escape(self.profile_id, quote=True)}"><a class="skip-link" href="#main-content">Skip to editor content</a>
<header class="topbar"><a class="brand" href="/" aria-label="Memento Vivere home"><span class="brand-mark" aria-hidden="true">MV</span>Memento <em>Vivere</em></a><div class="topbar-controls"><div class="appearance-control"><label for="theme-choice">Appearance</label><select id="theme-choice" data-preference="theme"><option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option></select></div><span class="workspace-label">Local workspace</span></div></header>
<nav class="primary-nav" aria-label="Editor navigation"><a href="/"{' aria-current="page"' if section in ('note', 'approval') else ''}>Write a note</a><a href="/#timing"{' aria-current="page"' if section == 'timing' else ''}>Reminder timing</a>{local_navigation}<a href="/deliveries"{' aria-current="page"' if section == 'activity' else ''}>Delivery status</a></nav>
<div class="record-layout{' no-records' if not sidebar else ''}">{sidebar}<main id="main-content" class="current-record"><div class="workspace-intro{' compact-intro' if section != 'note' else ''}"><div class="eyebrow">Your words. Your choice.</div><h1>Guidance for your assistant</h1><p class="muted">{introduction}</p>{steps}</div>{guidance}{body}<details class="connection-banner"><summary><span class="status">{connection_label}</span> · What this connection means</summary><p>Saving or approving does not start delivery. A reminder still needs a connected receiver that you approve. Check delivery status before assuming it arrived.</p></details></main></div>
<footer>Single-user local editor. {connection_note} This editor checks reminder times only while it is open. A separately running receiver may keep checking after you close it.
Your notes and earlier versions stay on this computer. Removing approval does not erase history or recall a note already received.{agent_link}</footer></body></html>''', status_code=status)
        if self.catalog:
            response.body = re.sub(rb'href="(/[^"]*)"', lambda match: ('href="' + escape(self.url(match[1].decode().replace('&amp;', '&')), quote=True) + '"').encode(), response.body)
            response.headers['content-length'] = str(len(response.body))
        response.set_cookie('memento_csrf', self.csrf, httponly=True, samesite='strict', path='/')
        return response

    def delivery_notice(self):
        if not self.owner_bound:
            local = self.ollama.status()
            if local['state'] == 'OFF' and local.get('saved_model'):
                return 'Your local model choice is saved. Delivery is off until you review and enable the exact note, timing and model. No automatic manual handoff is enabled.'
            notices = {
                'READY': 'Automatic local Ollama reminders are approved for this note. Keep Memento, Ollama and this computer running; no human copy and paste is needed at the due time. Check the recorded model response.',
                'PAUSED': 'Local Ollama delivery is paused. No new model request or automatic manual handoff is enabled. Your note and recorded responses remain saved.',
                'APPROVAL_CHANGED': 'Local Ollama delivery is blocked by changed or revoked approval. Review the exact note, timing and model again. No automatic manual handoff is enabled.',
            }
            if local['state'] in notices:
                return notices[local['state']]
        if self.scheduler.dispatcher is None:
            return 'ChatGPT delivery is not connected here. A separate receiving app can collect reminders after you approve it. A scheduled time alone does not prove that your note was received.'
        return ('Authenticated delivery host installed. Sending still requires an active, verified subscription ' 
                'and current authorization. Check recorded outcomes; configuration alone is not delivery.')

    async def agent_instructions(self, request):
        if self.owner_bound:
            return PlainTextResponse('Local editor guide unavailable in this host.', status_code=404)
        return PlainTextResponse(Path(__file__).with_name('AGENTS.md').read_text(encoding='utf-8'))

    async def agent_guide(self, request):
        if self.owner_bound:
            return PlainTextResponse('Local editor guide unavailable in this host.', status_code=404)
        guide = Path(__file__).with_name('AGENTS.md').read_text(encoding='utf-8')
        return self.page('<section class="card"><h2 tabindex="-1" data-page-focus>AI agent guide</h2>'
            '<p>Ask your agent to read this guide before helping you fill out Memento. '
            'It needs its own browser or computer tools and your permission to use them. '
            'Reading this page saves nothing and enables no delivery.</p>'
            '<p><a href="/AGENTS.md">Open plain-text AGENTS.md</a></p><pre>' + escape(guide) + '</pre>'
            '<a class="button secondary" href="/">Return to editor</a></section>', section='help')

    async def home(self, request):
        draft, head, schedule = self.latest(), self.head(), self.schedule()
        current = draft['source']['text'] if draft else DEFAULT_GUIDANCE
        inputs = self.inputs(draft)
        editor = self.hidden('draft_sha256', draft['draft_sha256'] if draft else '')
        if self.record_meta:
            purpose = inputs.get('purpose', self.record_meta['purpose'] if self.profile_id != PROFILE else '')
            editor += '<label for="purpose">What is this note for?</label><input id="purpose" name="purpose" maxlength="1024" value="' + escape(purpose, quote=True) + '"><small>A short description helps you find the right note later. Changes will be included in your preview.</small>'
        editor += context_fields_ui.render(current, inputs, default_items=DEFAULT_GUIDANCE.splitlines() if draft is None else None)
        if not self.owner_bound:
            editor += '<details><summary>Use a model file or folder instead of Ollama</summary>' + file_fields(inputs.get('model_file', '')) + '</details>'
        editor += '<small>The starting instructions are editable suggestions. Existing note text stays together unless you choose to separate it. Saving creates a draft; it does not approve or send it.</small>'
        origin = draft['source']['origin']['kind'] if draft else 'USER_PASTED'
        editor += '<details><summary>Who prepared this text?</summary>' + text_origin_input(origin) + '</details>'
        if not draft:
            editor += '<p class="notice" role="status">Not saved yet. The starting text has not been approved or scheduled. Your existing notes are unchanged.</p>'
        editor += '<p class="help-text" id="draft-save-status" role="status">' + ('Saved draft. Save changes before reviewing them.' if draft else 'Not saved yet. Save when you are ready to review.') + '</p><button type="submit">Save &amp; preview</button>'
        editor += help_panel('guidance-help', 'What belongs in this note?', 'Behavioral principles describe how an assistant should operate across situations. Put changing context and task actions in the referenced documents, not a separate action field here. Schedule principle reminders because an agent cannot reliably detect when it has forgotten them. These editable defaults express guidance intended to stay consistent; they are not guaranteed model behavior. Edit or remove any principle before approval. An agentic assistant system may use one or more language models plus instructions, orchestration, tools, external state and triggers. A DOT is one product example, not a universal agent type. Not all systems have memory, schedules, tools or continuous inference. Keep stable behavioral guidance separate from changing project facts. Project context describes what is true now; continuity records describe decisions, work and open questions. This editor holds the principles. Referenced documents carry current context and task actions. Review a reminder schedule instead of relying on the agent to notice forgotten principles. One current approved principle version is retained per local profile; the editor does not automatically remember or merge project records. External records must be retrieved into the assistant system’s working context. Saving changes no model weights and guarantees neither recall nor compliance. Storage, retrieval, delivery, receipt, a model response and an authorized action are different outcomes.') + examples_html()
        editor += '<details id="optional-input"><summary>Source access and retained legacy data</summary><p>Reference documents supply changing context. Core instructions specify behavior. A reference alone does not fetch content, grant access or prove it was read.</p>'
        if inputs.get('action'):
            editor += '<p class="notice">Legacy action data is retained read-only. It remains in this version until you explicitly remove it from a new draft and approve that version; nothing executes it.</p><pre>\n' + escape(inputs['action']) + '</pre>'
            editor += '<label class="confirm"><input type="checkbox" name="remove_legacy_action" value="REMOVE">Remove legacy action data from the new draft. Put any needed task details in the referenced document instead.</label>'
        editor += '<small>References are not fetched and confer no authority.</small></details>'
        enabled = inputs.get('feedback_enabled', 'on' if not draft else 'off')
        editor += '<details id="feedback-settings"><summary>Receipt report settings</summary><p>Ask the receiver to report receipt, source consultation and its own account of applying the guidance. This is not proof of compliance. These settings are saved only with your draft and become active only after exact-version approval.</p>'
        editor += '<label for="feedback_enabled">Request receiver feedback?</label><select id="feedback_enabled" name="feedback_enabled"><option value="on"' + (' selected' if enabled == 'on' else '') + '>On</option><option value="off"' + (' selected' if enabled == 'off' else '') + '>Off</option></select>'
        editor += '<label for="feedback_request">Editable reporting request</label><textarea id="feedback_request" name="feedback_request" maxlength="4096">\n' + escape(inputs.get('feedback_request', DEFAULT_REQUEST)) + '</textarea>'
        editor += '<label for="feedback_window_seconds">Response window in seconds</label><input id="feedback_window_seconds" name="feedback_window_seconds" type="text" value="' + escape(inputs.get('feedback_window_seconds', '86400'), quote=True) + '"><small>1 to 2,592,000 seconds from the delivery attempt. Missing and late reports remain distinct. The receiver must cooperate; Memento does not fetch sources or verify self-reports.</small>'
        editor += '</details><button type="submit">Save &amp; preview</button>'
        saved = '' 
        if head and head['kind'] == APPROVED:
            facts = authoring._facts(head)
            approved = authoring.get_authoring_draft(self.store, self.principal, facts['draft_id'], draft_sha256=facts['draft_sha256'])
            saved = '<span class="status">' + 'Approved note' + '</span><pre>\n' + escape(approved['source']['text']) + '</pre>'
            if draft and facts['draft_sha256'] != draft['draft_sha256']:
                saved += '<p class="notice">Your edited draft is not approved. This earlier version remains approved until you replace or revoke it.</p>'
            saved += '<details><summary>Approved settings and references</summary>' + self.input_view(self.inputs(approved)) + '</details>'
            saved += '<details><summary>Copy and paste to your DOT (optional)</summary><p>No automatic connection? Prepare this approved note for your DOT, then copy and paste it yourself. This does not send an app event or record a delivery.</p>'
            saved += self.form('/manual-handoff', self.hidden('approval_sha256', head['digest']) + '<button class="secondary" type="submit">Prepare copy-paste prompt for your DOT</button>') + '</details>'
            saved += '<details class="danger-zone"><summary>Remove approval for future reminders</summary>' + self.form('/revoke', self.hidden('approval_sha256', head['digest']) + '<small>Revoke withholds this version from future delivery. History remains; content already received cannot be recalled.</small><button class="danger" type="submit">Remove approval</button>') + '</details>'
        else:
            saved = '<p class="muted">No approved note yet. Save your note, then review and approve the preview.</p>'
        config = authoring._facts(schedule) if schedule else {'cadence': 'off', 'time': '09:00', 'timezone': 'UTC'}
        from .setup_ui import saved_hint
        hint = saved_hint(self)
        if hint:
            config = {**config, **hint['timing']}
        options = ''.join(f'<option value="{value}"' + (' selected' if ('' if config['cadence'] == 'off' else config['cadence']) == value else '') + f'>{label}</option>' for value, label in [('', 'Choose reminder timing'), ('hourly_wall', 'Clock-hour pattern'), ('interval', 'Your interval'), ('once', 'One time'), ('daily', 'Every day')] + ([('hourly', 'Preserve existing hourly interval / custom anchor')] if config['cadence'] == 'hourly' else []))
        runtime = self.scheduler.status()
        timer = 'Running while app is open' if runtime['timer_running'] else 'Stopped'
        schedule_note = f'<p>Reminder checks: {timer}</p><p>Next scheduled time: ' + (guided_ux.readable_time(runtime['next_due']) if runtime['next_due'] else 'Not scheduled') + '</p>'
        if hint:
            schedule_note += '<p class="notice">Suggested timing from your prepared draft. It is not approved or running. Review it with the approved note below.</p>'
        if config['cadence'] == 'off':
            schedule_note += '<p class="notice">Reminder setup is incomplete or paused. Choose a time and review it with your approved note. No reminder starts by default.</p>'
        if runtime['last_error']:
            schedule_note += '<p class="notice error">Cadence check failed. No delivery is claimed.</p>'
        if runtime['legacy_needs_save']:
            schedule_note += '<p class="notice">These older saved settings are not armed. Save them again to enable cadence.</p>'
        unit_options = ''.join(f'<option value="{unit}"' + (' selected' if config.get('interval_unit', 'minutes') == unit else '') + f'>{unit}</option>' for unit in ('seconds', 'minutes', 'hours', 'days'))
        selected_zone = config.get('timezone') or 'UTC'
        zones = sorted(timezone_names() | {selected_zone})
        zone_options = ''.join('<option value="' + escape(zone, quote=True) + '"' + (' selected' if zone == selected_zone else '') + '>' + escape(zone) + '</option>' for zone in zones)
        clock_controls = clock_hour_controls({**config, 'hourly_minute': config.get('hourly_minute') or '00'}, prefix='')
        if config['cadence'] == 'hourly':
            schedule_note += '<p class="notice">Existing hourly interval is preserved, including its custom anchor: ' + escape(config.get('effective_at', 'legacy')) + '. It has not been rounded to a quarter hour. Review a change explicitly to replace it.</p>'
        schedule_form = self.hidden('schedule_sha256', schedule['digest'] if schedule else '')
        schedule_form += f'''<label for="cadence">When would you like a reminder?</label><p>Choose a timing option below. Review it before confirming. A connected receiver must be running to collect reminders; choosing a time does not start one.</p><select id="cadence" name="cadence" required>{options}</select>
<div data-timing-modes="hourly_wall">{clock_controls}</div>
<div data-timing-modes="interval"><label for="interval_value">Repeat every</label><input id="interval_value" type="text" name="interval_value" value="{escape(config.get('interval_value', ''), quote=True)}" maxlength="8">
<label for="interval_unit">Unit</label><select id="interval_unit" name="interval_unit">{unit_options}</select></div>
<div data-timing-modes="once"><label for="once_at">Date and time, including time zone</label><small>Use a future date and time with an offset, for example your own local time ending in -08:00. No default date is selected.</small><input id="once_at" type="text" name="once_at" value="{escape(config.get('once_at', ''), quote=True)}" placeholder="YYYY-MM-DDTHH:MM:SS+HH:MM" maxlength="40"></div>
<div data-timing-modes="daily"><label for="time">Time of day</label><input id="time" type="time" name="time" value="{escape(config['time'] or '09:00')}"></div>
<div data-timing-modes="daily hourly_wall"><label for="timezone">Your time zone</label><small>For daily or hourly wall-clock timing, choose the zone used to interpret your time. The selected zone is preserved.</small><select id="timezone" name="timezone">{zone_options}</select><small>Daily/hourly wall time skips nonexistent spring-forward slots and uses only the first occurrence of a repeated fall-back slot.</small></div><noscript>All timing fields are shown. Fill in only the fields for your selected timing option.</noscript>
<small>Choose when your text is due. Intervals support 60 seconds to 365 days and start from confirmation. One-time timestamps require an explicit time zone. Daily skips missing DST times and uses the first repeated time. Missed slots coalesce; confirming resets timing. Re-approve timing after replacing or revoking content approval.</small><button class="secondary" type="submit">Review timing and approved content</button>'''
        schedule_form += help_panel('timing-help', 'Learn about timing and interruptions', 'Timing makes work due; it does not start a model or agent. The editor checks while open, and LocalPull checks while a consumer polls. They share one durable schedule. Missed intervals coalesce, uncertain attempts are not retried, and edits to approval or timing require a new destination review.')
        if not draft:
            note_status = 'Start by editing your note, then save and preview it.'
        elif not head or head['kind'] != APPROVED:
            note_status = 'Draft saved. Next: preview and approve it.'
        elif authoring._facts(head)['draft_sha256'] != draft['draft_sha256']:
            note_status = 'Your edited draft needs approval. The earlier approved version is unchanged.'
        else:
            note_status = 'This version is approved. ' + ('Your existing local reminder approval is unchanged.' if not self.owner_bound and self.ollama.status().get('delivery_enabled') else 'Follow the next step above; approval alone does not send it.')
        progress = '<div class="note-progress" role="status"><p>' + note_status + '</p>'
        if draft:
            progress += '<a href="/preview">Preview saved draft</a>'
        progress += '</div>'
        assist = ('<p><a class="button" href="' + escape(self.url('/guided-setup'), quote=True) + '">Set up a new reminder</a> <a class="button secondary" href="' + escape(self.url('/setup-assistant'), quote=True) + '">Help me set this up</a></p><p class="help-text">Guided setup keeps core instructions, reference sources, timing and model choice distinct. Optional local-model help prepares a separate draft.</p>' if not self.owner_bound and self.catalog else '')
        return self.page(progress + assist + '<div class="grid"><section><div class="card" id="note-editor"><div class="card-heading"><div class="eyebrow">Step 1</div><h2>Write your note</h2></div>' + self.form('/draft', editor) +
            '</div><div class="card" id="approval"><h2>Step 2: Your approved note</h2>' + saved + '</div></section><aside><div class="card"><h2 id="timing">Step 3: Choose reminder timing</h2><p class="help-text">' + escape(self.delivery_notice()) + '</p>' + schedule_note + self.form('/schedule-preview', schedule_form) + '<details class="advanced-controls"><summary>Pause reminder timing</summary>' + self.form('/pause', self.hidden('schedule_sha256', schedule['digest'] if schedule else '') + '<small>Pause stops future due work. Resume by reviewing timing and destination again.</small><button class="secondary" type="submit">Pause delivery</button>') + '</details>' +
            '</div></aside></div>')

    async def deliveries(self, request):
        status = self.scheduler.status()
        body = '<section class="card"><h2>Delivery status</h2><p class="notice">' + escape(self.delivery_notice()) + '</p><p>A scheduled time is not proof of receipt. Expand a reminder check below to inspect its delivery and receipt evidence.</p>'
        body += '<p>Timer: ' + ('running' if status['timer_running'] else 'stopped') + '. Next due: ' + escape(status['next_due'] or 'not scheduled') + '.</p>'
        body += self.form('/check-cadence', '<button type="submit">Check due cadence now</button>')
        history = self.scheduler.history()
        if not history:
            body += '<p>No reminder check has been recorded yet.</p>'
        for row in history:
            body += '<article><h3>Reminder check</h3><p>Scheduled for: ' + escape(row['due_at']) + '</p><details><summary>Delivery details and receipt evidence</summary><p><strong>' + escape(row['status']) + '</strong></p><p>Due: ' + escape(row['due_at']) + ' · Checked: ' + escape(row['checked_at']) + '</p>'
            if row['coalesced']:
                body += '<p>Earlier missed slots were coalesced. No backlog was sent.</p>'
            if self.scheduler.dispatcher is not None:
                outcome = self.scheduler.dispatcher.latest(row['occurrence_id'])
                if outcome:
                    body += '<p>Transport outcome: <strong>' + escape(outcome['status']) + '</strong></p>'
                    body += '<p>Send: ' + escape(outcome.get('send_state', 'NOT_ESTABLISHED')) + ' · Acceptance: ' + escape(outcome.get('acceptance_state', 'NOT_ESTABLISHED')) + '</p>'
                    if outcome['http_status'] is not None:
                        body += '<p>HTTP status: ' + escape(str(outcome['http_status'])) + '.</p>'
                    body += '<p>Reason: ' + escape(outcome['reason']) + '.</p>'
            from .local_pull import LocalPull, ATTEMPT
            with closing(self.store.connect()) as db:
                local_attempt = db.execute('SELECT * FROM events WHERE kind=? AND actor=? AND '
                    "json_extract(details,'$.profile_id')=? AND json_extract(details,'$.occurrence_id')=? "
                    'ORDER BY seq DESC LIMIT 1', (ATTEMPT, self.principal['id'], self.profile_id, row['occurrence_id'])).fetchone()
            if local_attempt:
                attempt = authoring._facts(authoring._event(local_attempt))
                evidence = LocalPull(self).status(attempt['destination'], row['occurrence_id'])['attempts'][0]
                body += '<h3>Local receiver evidence</h3><p>Destination: ' + escape(attempt['destination']) + '</p><p>Delivery attempt: ' + escape(evidence['status']) + '; receiver acknowledgement: ' + escape(evidence['receipt']) + '</p>'
                body += '<p>Feedback: ' + escape(evidence['feedback_status']) + '. Missing feedback does not imply nonreceipt or compliance.</p>'
                if evidence['feedback']:
                    feedback = evidence['feedback']
                    report = feedback['report']
                    body += '<p>Receiver self-report of receipt: ' + escape(report['received_guidance']) + '</p><p>Source access: ' + escape(feedback['source_access_verification']) + '</p>'
                    for source in report['sources']:
                        body += '<p>' + escape(source['reference']) + ': ' + escape(source['status']) + ' (receiver claim; not independently verified)</p>'
                    body += '<p>Self-report of application, not proof of compliance:</p><pre>\n' + escape(report['application']) + '</pre><p>Late: ' + str(feedback['late']) + '; independently verified action: NOT_ESTABLISHED.</p>'
            observation = ObservationJournal(self.store, self.principal, self.profile_id).latest(row['occurrence_id'])
            body += '<p>Scheduled occurrence: <code>' + escape(row['occurrence_id']) + '</code></p>'
            body += '<p>HTTP acceptance is not proof of processing or adherence, DOT receipt or action. Source retrieval: NOT_ATTEMPTED. No automatic retry.</p>'
            if observation:
                body += '<p>Local user report: <strong>' + escape(observation['observation']) + '</strong> (not independently verified)</p><pre>' + escape(observation['evidence']) + '</pre><p>Consumer or DOT reference: ' + escape(observation['dot_reference']) + '</p>'
            else:
                body += '<p>Consumer receipt and authorized action: NOT_ESTABLISHED.</p>'
            form = self.hidden('occurrence_id', row['occurrence_id'])
            form += '<label>Observed result<select name="observation"><option value="NOT_ESTABLISHED">Not established / correct earlier report</option><option value="CONSUMER_RECEIPT_REPORTED">I observed consumer receipt</option><option value="MODEL_RESPONSE_REPORTED">I observed a model response</option><option value="AUTHORIZED_ACTION_REPORTED">I verified an authorized action</option></select></label>'
            form += '<label>Exact consumer, DOT or activity reference<input name="dot_reference" type="text" maxlength="2048" required></label><label>Evidence you inspected<textarea name="evidence" maxlength="4096" required></textarea></label><label class="confirm"><input type="checkbox" name="confirmation" value="CONFIRM" required>Record my report, separately from transport evidence.</label><button type="submit">Record observation</button>'
            body += self.form('/observation', form) + '</details></article>'
        return self.page(body + '<p><a href="/">Back to editor</a></p></section>', section='activity')

    async def tick_cadence(self):
        if not self.owner_bound:
            return self.scheduler.tick()
        # Cancellation must not abandon a thread that may still hold a dispatch lease.
        task = asyncio.create_task(asyncio.to_thread(self.scheduler.tick))
        cancelled = False
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                cancelled = True  # Repeated cancellation must not cancel the worker wrapper.
            except Exception:
                break
        if cancelled:
            # Retrieve any exception, then preserve the caller's cancellation.
            with suppress(Exception):
                task.result()
            raise asyncio.CancelledError
        return task.result()

    async def check_cadence(self, request):
        await self.fields(request, set())
        await self.tick_cadence()
        return RedirectResponse('/deliveries', status_code=303)

    async def fields(self, request, expected, optional=frozenset()):
        if request.headers.get('content-type', '').split(';')[0] != 'application/x-www-form-urlencoded':
            raise ValueError('Use the local form.')
        raw = bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw) > MAX_FORM:
                raise ValueError('Form is too large; nothing was saved.')
        try:
            parsed = parse_qs(raw.decode('utf-8'), keep_blank_values=True,
                              max_num_fields=len(expected | optional | {'csrf'}), errors='strict')
        except (ValueError, UnicodeError) as exc:
            raise ValueError('Invalid form encoding.') from exc
        if not (expected | {'csrf'}) <= set(parsed) or set(parsed) - expected - optional - {'csrf'} or any(len(v) != 1 for v in parsed.values()):
            raise ValueError('Form fields changed; reload and try again.')
        fields = {k: v[0] for k, v in parsed.items()}
        if not (secrets.compare_digest(fields.pop('csrf'), self.csrf) and
                secrets.compare_digest(request.cookies.get('memento_csrf', ''), self.csrf)):
            raise PermissionError('Reload this local page before making changes.')
        return fields

    async def draft(self, request):
        fields = await self.fields(request, {'text', 'draft_sha256'}, {'source_kind', 'reference', 'action', 'feedback_enabled', 'feedback_request', 'feedback_window_seconds', 'purpose', 'remove_legacy_action', 'text_origin', 'context_fields', 'model_path'})
        # Only a validated same-origin/CSRF form can be redisplayed on failure.
        # Keep this request's values in memory, never in browser storage/logs.
        request.state.draft_fields = fields
        self.save_draft_fields(fields)
        return RedirectResponse('/preview', status_code=303)

    def save_draft_fields(self, fields):
        """Same authoring consumer for manual input and an explicitly used draft."""
        text_origin = fields.get('text_origin', 'USER_PASTED')
        if text_origin not in TEXT_ORIGINS:
            raise ValueError('Choose a supported text origin.')
        if fields.get('action'):
            raise ValueError('Actions belong in referenced documents, not the principle editor. Reload the form.')
        if 'remove_legacy_action' in fields and fields['remove_legacy_action'] != 'REMOVE':
            raise ValueError('Explicit legacy action removal is required.')
        value = {key: fields.get(key, '') for key in empty_input()}
        feedback_keys = {'feedback_enabled', 'feedback_request', 'feedback_window_seconds'}
        if 'purpose' in fields:
            value['purpose'] = fields['purpose']
        if fields.get('context_fields'):
            value.update(context_fields_ui.decode_fields(fields['context_fields'], fields['text']))
        if feedback_keys & fields.keys():
            value.update({key: fields.get(key, '') for key in feedback_keys})
        text = fields['text']
        if 'core_instructions' in value:
            text = '\n\n'.join(value['core_instructions'])
        source = {'format': 'text/plain; charset=utf-8', 'text': text,
                  'selected_scope': 'Entire submitted text, unchanged.',
                  'origin': {'kind': text_origin, 'label': 'Local Memento editor',
                             'edition': None, 'rights': 'User supplied; rights not independently verified.'}}
        authoring.validate_source(source)
        with self.store.lock:
            prior = self.latest()
            if fields['draft_sha256'] != (prior['draft_sha256'] if prior else ''):
                raise ValueError('The draft changed in another tab. Reload before editing.')
            legacy_action = self.inputs(prior).get('action', '')
            if fields.get('model_path'):
                if self.owner_bound:
                    raise ValueError('Local model files require a local workspace.')
                inspect_model_path(fields['model_path'])
                value['model_file'] = fields['model_path']
            elif 'model_path' not in fields and self.inputs(prior).get('model_file'):
                value['model_file'] = self.inputs(prior)['model_file']
            if 'remove_legacy_action' in fields and not legacy_action:
                raise ValueError('No legacy action exists in this draft.')
            value['action'] = '' if fields.get('remove_legacy_action') == 'REMOVE' else legacy_action
            user_input = validate_input(value)
            retained = authoring.retain_authoring_source(self.store, self.principal, source)
            retain_input(self.store, self.principal, retained['source_ref'], user_input)
            kwargs = {'draft_id': prior['draft_id'], 'expected_draft_sha256': prior['draft_sha256']} if prior else {}
            result = authoring.save_authoring_draft(self.store, self.principal, _definition(self.profile_id, owner_bound=self.owner_bound), source_ref=retained['source_ref'],
                extraction={'method': 'DIRECT_UTF8_TEXT', 'version': 1, 'source_sha256': sha256_bytes(text.encode()),
                            'clauses': [{'id': 'USER-TEXT', 'start_byte': 0, 'end_byte': len(text.encode())}], 'unreadable': []},
                clause_dispositions=[{'clause_id': 'USER-TEXT', 'state': 'UNRESOLVED', 'control_ids': [],
                                      'note': 'Text retained only; no semantic interpretation or control activation.'}], **kwargs)
        return result

    def recover_draft(self, fields, message):
        current = self.latest()
        stale = fields['draft_sha256'] != (current['draft_sha256'] if current else '')
        error = {
            'FEEDBACK_WINDOW_1_TO_2592000_SECONDS': 'Enter a feedback response window from 1 to 2,592,000 seconds.',
            'FEEDBACK_REQUEST_REQUIRED': 'Add a reporting request, or turn receiver feedback off.',
            'INVALID_USER_INPUT_TEXT': 'A note setting is too long or uses unsupported text. Check the field limits below.',
        }.get(message, message)
        body = '<section class="card"><h2 tabindex="-1" data-page-focus>Keep your unsaved work</h2><p class="notice error" role="alert">' + escape(error) + '</p><p>Your submitted text is still on this page. No approval or delivery is granted by this recovery page.</p>'
        if stale:
            body += '<p>The saved draft changed in another tab. Your earlier submission cannot overwrite it. Keep this page open to compare your text with the current saved version.</p>'
        labels = {'text': ('Your unsaved note', 8192), 'purpose': ('Note purpose', 1024), 'model_path': ('Selected model file or folder', 2048),
            'source_kind': ('Document kind or label', 128), 'reference': ('Document reference', 2048),
            'feedback_request': ('Editable reporting request', 4096),
            'feedback_window_seconds': ('Feedback response window in seconds', 7)}
        form = self.hidden('draft_sha256', fields['draft_sha256'])
        if 'context_fields' in fields:
            form += '<label for="recover-context">Unsaved instruction and source rows (JSON)</label><textarea id="recover-context" name="context_fields"' + (' readonly' if stale else '') + '>\n' + escape(fields['context_fields']) + '</textarea><small>Your exact submitted rows are retained for recovery. The joined note text must match these rows. Return to the editor to edit rows with the guided controls.</small>'
        if 'text_origin' in fields:
            if stale:
                form += '<p>Text origin: ' + escape(TEXT_ORIGINS.get(fields['text_origin'], 'Unsupported choice')) + '</p>'
            else:
                form += text_origin_input(fields['text_origin'], identifier='recover-text-origin')
        for key, (label, limit) in labels.items():
            if key not in fields:
                continue
            # The complete submitted form is already bounded by MAX_FORM.
            # Preserve oversize values for correction rather than truncate them.
            form += '<label for="recover-' + key + '">' + label + '</label><textarea id="recover-' + key + '" name="' + key + '" maxlength="' + str(limit) + '"' + (' readonly' if stale else '') + '>\n' + escape(fields[key]) + '</textarea><small>Maximum ' + str(limit) + ' UTF-8 bytes for this field.</small>'
        for key in ('feedback_enabled', 'remove_legacy_action', 'action'):
            if key in fields:
                # Existing action data remains inert and is rejected by draft().
                form += self.hidden(key, fields[key])
        if stale:
            body += form + '<details><summary>Current saved draft for comparison</summary><pre>\n' + escape(current['source']['text'] if current else '') + '</pre></details><a class="button secondary" href="' + escape(self.url('/'), quote=True) + '" target="_blank" rel="noopener">Open current saved draft in another tab</a>'
        else:
            if 'feedback_enabled' in fields:
                form = form.replace(self.hidden('feedback_enabled', fields['feedback_enabled']),
                    '<label for="recover-feedback">Request receiver feedback?</label><select id="recover-feedback" name="feedback_enabled"><option value="on"' + (' selected' if fields['feedback_enabled'] == 'on' else '') + '>On</option><option value="off"' + (' selected' if fields['feedback_enabled'] == 'off' else '') + '>Off</option></select>')
            body += self.form('/draft', form + '<button type="submit">Save corrected draft &amp; preview</button>')
        return self.page(body + '<p><a href="/">Return to editor</a></p></section>', 409, section='approval')

    async def preview(self, request):
        draft = self.latest()
        if not draft:
            return RedirectResponse('/', status_code=303)
        value = self.content.preview(self.principal, draft['draft_id'], draft['draft_sha256'])
        fields = self.hidden('draft_id', value['draft_id']) + self.hidden('draft_sha256', value['draft_sha256']) + self.hidden('preview_sha256', value['preview_sha256'])
        approval_scope = ('local Memento storage, retrieval by the configured authenticated owner, and delivery through an explicitly authorized subscription' if self.owner_bound else 'local Memento storage')
        origin_note = '<p>Text origin: <strong>' + escape(TEXT_ORIGINS.get(draft['source']['origin']['kind'], draft['source']['origin']['kind'])) + '</strong></p>'
        fields += '<label class="confirm"><input type="checkbox" name="confirmation" value="CONFIRM" required>I approve this exact text and optional input data for ' + approval_scope + '.</label><button type="submit">Approve this exact version</button><a class="button secondary" href="/">Back to editing</a>'
        return self.page('<section class="card"><h2>Step 2: Preview and approve</h2><p class="muted">Read your saved note below, including any document links and receipt settings. Approve only if it says exactly what you want. Approval does not send it; you will still need to review timing and connect an approved receiver. Your spacing is preserved.</p>' + origin_note + '<pre id="exact-preview">\n' + escape(value['text']) + '</pre>' + self.input_view(value['user_input']) + '<details><summary>Version details</summary><p>UTF-8 bytes: ' + str(len(value['text'].encode())) + '</p><code>Text SHA-256: ' + value['text_sha256'] + '</code></details>' + self.form('/approve', fields) + '</section>', section='approval')

    async def manual_due(self, request):
        # Read the existing timer's result; this endpoint never ticks or sends.
        due = None
        if not self.owner_bound:
            with closing(self.store.connect()) as db:
                db.execute('BEGIN')
                head = self.content._head(db, self.principal, self.profile_id)
                schedule = self.scheduler._schedule(db)
                if head and head['kind'] == APPROVED and schedule:
                    config = authoring._facts(schedule)
                    last = self.scheduler._latest(db, schedule['digest'])
                    row = authoring._facts(last) if last else {}
                    if (head['details']['credential_version'] == self.principal['credential_version'] and
                            config.get('status') == 'SCHEDULED_LOCAL' and
                            config.get('approval_sha256') == head['digest'] and
                            row.get('approval_sha256') == head['digest'] and
                            row.get('status') == 'BLOCKED_NOT_CONFIGURED'):
                        due = {key: row[key] for key in ('occurrence_id', 'approval_sha256', 'due_at')}
        return JSONResponse({'due': due})

    async def manual_handoff(self, request):
        fields = await self.fields(request, {'approval_sha256'})
        # One read snapshot of the selected record's current approval. Preparing
        # a human handoff must not create occurrences, receipts or observations.
        with closing(self.store.connect()) as db:
            db.execute('BEGIN')
            head = self.content._head(db, self.principal, self.profile_id)
            if not head or head['kind'] != APPROVED or head['digest'] != fields['approval_sha256']:
                raise ValueError('Approval changed. Return to the editor and review the current note.')
            facts = authoring._facts(head)
            source, draft = self.content._draft(db, self.principal, facts['draft_id'], facts['draft_sha256'], current=False)
            inputs = read_input(db, self.principal, facts['source_ref'])
            if (facts['owner_id'] != self.principal['id'] or
                    facts['credential_version'] != self.principal['credential_version'] or
                    draft['definition']['baseline']['profile']['id'] != self.profile_id or
                    draft['source_ref'] != facts['source_ref'] or
                    sha256_bytes(source['text'].encode('utf-8')) != facts['text_sha256'] or
                    inputs != facts.get('user_input', empty_input())):
                raise ValueError('Approved note binding changed. Return to the editor.')
        prompt = ('I am manually pasting my approved Memento Vivere note. '
                  'Please read it as my guidance, within your existing instructions and permissions.\n'
                  'This is a human copy-paste handoff, not an automatic app event or verified app receipt. '
                  'It does not authorize new actions, subscriptions or scheduled tasks.\n\n'
                  'APPROVED NOTE\n' + source['text'])
        for key, label in (('purpose', 'Approved purpose'), ('source_kind', 'Source kind'),
                           ('reference', 'Source reference (not proof of access)'),
                           ('action', 'Retained legacy action data (not execution authority)')):
            if inputs.get(key):
                prompt += '\n\n' + label + '\n' + inputs[key]
        if 'sources' in inputs:
            for index, row in enumerate(inputs['sources'], 1):
                prompt += '\n\nReference source ' + str(index) + ': ' + row['source_kind'] + '\n' + row['reference']
        if inputs.get('feedback_enabled') == 'on':
            prompt += '\n\nApproved feedback request\n' + inputs['feedback_request']
        prompt += ('\n\nSource labels and locations identify assigned documents; their contents are not attached. '
                   'When asked to consult them, use only your own existing authorized source tools. '
                   'If you cannot open a source, report it as inaccessible instead of claiming to have read it. '
                   'A URL does not grant access or permission to change sharing.\n'
                   'Please distinguish what you received here from any source you actually retrieved. '
                   'Do not claim that automatic delivery worked.\n'
                   'Memento record: ' + self.profile_id + '\nApproval: ' + head['digest'] +
                   '\nNote SHA-256: ' + facts['text_sha256'])
        return self.page('<section class="card"><h2>Copy and paste this to your DOT</h2>'
            '<p class="notice">Manual handoff only. Nothing has been sent. Copying does not record delivery or DOT receipt.</p>'
            '<ol><li>Review the prompt below, including any references.</li><li>Copy it.</li><li>Open your conversation with your DOT, paste it, and send it yourself.</li></ol>'
            '<p>This is a snapshot of the approved version, not an unapproved draft. If approval changes or is removed, return to the editor and prepare it again. Already copied text cannot be recalled.</p>'
            '<label for="manual-handoff-prompt">Prompt to review and copy</label><textarea id="manual-handoff-prompt" readonly spellcheck="false">\n' + escape(prompt) + '</textarea>'
            '<button type="button" id="copy-manual-handoff">Copy prompt for your DOT</button>'
            '<p id="manual-handoff-status" role="status" aria-live="polite">Not copied or sent. You can also select this text and copy it manually.</p>'
            '<noscript><p>Select the prompt above, copy it, and paste it into your DOT yourself.</p></noscript>'
            '<a class="button secondary" href="/">Back to editor</a></section>')

    async def approve(self, request):
        fields = await self.fields(request, {'draft_id', 'draft_sha256', 'preview_sha256', 'confirmation'})
        with self.store.lock:
            preview = self.content.preview(self.principal, fields['draft_id'], fields['draft_sha256'])
            self.content.approve(self.principal, preview, confirmed_sha256=fields['preview_sha256'], confirmation=fields['confirmation'])
        return RedirectResponse('/', status_code=303)

    async def revoke(self, request):
        fields = await self.fields(request, {'approval_sha256'})
        self.content.revoke(self.principal, self.profile_id, expected_approval_sha256=fields['approval_sha256'])
        return RedirectResponse('/', status_code=303)

    async def schedule_fields(self, request, *, confirming=False):
        expected = {'cadence', 'time', 'timezone', 'schedule_sha256'}
        if confirming:
            expected |= {'review_sha256', 'confirmation'}
        fields = await self.fields(request, expected, {'interval_value', 'interval_unit', 'once_at', 'hourly_minute', 'hourly_every', 'hourly_start'})
        if fields['cadence'] in ('', 'off'):
            raise ValueError('Choose reminder timing. Use Pause to stop an existing reminder.')
        return fields

    def schedule_arguments(self, fields):
        return dict(cadence=fields['cadence'], time=fields['time'],
            timezone_name=fields['timezone'], expected_digest=fields['schedule_sha256'],
            interval_value=fields.get('interval_value', ''),
            interval_unit=fields.get('interval_unit', 'minutes'), once_at=fields.get('once_at', ''), hourly_minute=fields.get('hourly_minute', ''),
            hourly_every=fields.get('hourly_every', '') if fields['cadence'] == 'hourly_wall' else '',
            hourly_start=fields.get('hourly_start', '') if fields['cadence'] == 'hourly_wall' else '')

    async def preview_schedule(self, request):
        fields = await self.schedule_fields(request)
        review = self.scheduler.review(**self.schedule_arguments(fields))
        body = '<section class="card"><h2>Review your reminder timing</h2>'
        head = self.head()
        if review['approval_sha256']:
            if not head or head['digest'] != review['approval_sha256']:
                raise ValueError('CONFIGURATION_REVIEW_CHANGED')
            facts = authoring._facts(head)
            draft = authoring.get_authoring_draft(self.store, self.principal,
                facts['draft_id'], draft_sha256=facts['draft_sha256'])
            body += '<h3>Exact approved principles</h3><pre>\n' + escape(draft['source']['text']) + '</pre>' + self.input_view(self.inputs(draft))
        else:
            body += '<p class="notice">No approved principles. This configuration cannot send. Approve content and review timing again before delivery.</p>'
        body += '<p class="notice"><strong>Timing you are approving:</strong> ' + escape(timing_summary(review)) + '</p>'
        labels = {'cadence': 'Timing', 'time': 'Time of day', 'timezone': 'Time zone', 'hourly_every': 'Hours between clock reminders', 'hourly_start': 'First hour of the daily pattern', 'hourly_minute': 'Minute past the hour', 'interval_value': 'Repeat every', 'interval_unit': 'Unit', 'once_at': 'Date and time'}
        modes = {'daily': 'Every day', 'hourly_wall': 'Clock-hour pattern', 'interval': 'Repeating interval', 'once': 'One time', 'hourly': 'Existing hourly interval'}
        relevant = {'daily': {'time', 'timezone'},
                    'hourly_wall': {'timezone', 'hourly_every', 'hourly_start', 'hourly_minute'},
                    'interval': {'interval_value', 'interval_unit'}, 'once': {'once_at'},
                    'hourly': set()}[review['cadence']] | {'cadence'}
        for key, label in labels.items():
            if key in relevant and review.get(key):
                value = modes.get(review[key], review[key]) if key == 'cadence' else review[key]
                body += '<p>' + label + ': <strong>' + escape(str(value)) + '</strong></p>'
        body += '<p>Interval timing starts at confirmation. Delivery requires the approved local destination or the configured owner and verified subscription. Document references and any retained legacy action remain data; they grant no access.</p>'
        form = ''.join(self.hidden(k, v) for k, v in fields.items())
        form += self.hidden('review_sha256', review['review_sha256'])
        form += '<label class="confirm"><input type="checkbox" name="confirmation" value="CONFIRM" required>I approve this timing with these exact approved principles and document references or retained legacy data.</label><button type="submit">Confirm reminder timing</button><a class="button secondary" href="/">Cancel</a>'
        return self.page(body + self.form('/schedule', form) + '</section>', section='timing')

    async def save_schedule(self, request):
        fields = await self.schedule_fields(request, confirming=True)
        if fields['confirmation'] != 'CONFIRM':
            raise ValueError('EXPLICIT_CONFIGURATION_CONFIRMATION_REQUIRED')
        self.scheduler.configure(**self.schedule_arguments(fields), confirmed_review=fields['review_sha256'])
        return RedirectResponse('/', status_code=303)

    async def pause(self, request):
        fields = await self.fields(request, {'schedule_sha256'})
        self.scheduler.configure(cadence='off', time='', timezone_name='', expected_digest=fields['schedule_sha256'])
        return RedirectResponse('/', status_code=303)

    async def observation(self, request):
        fields = await self.fields(request, {'occurrence_id', 'observation', 'dot_reference', 'evidence', 'confirmation'})
        ObservationJournal(self.store, self.principal, self.profile_id).record(**fields)
        return RedirectResponse('/deliveries', status_code=303)


def create_app(state_dir: Path, *, port=8768, clock=utc_now, poll_seconds=30, drive_manager=None):
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError('Use an unprivileged local port between 1024 and 65535.')
    if type(poll_seconds) not in (int, float) or not 0.01 <= poll_seconds <= 300:
        raise ValueError('Use a bounded cadence polling interval.')
    editor = LocalEditor(open_store(state_dir), port, clock=clock)
    from .records import RecordCatalog
    return create_editor_app(editor, poll_seconds=poll_seconds, catalog=RecordCatalog(editor.store, editor.principal, editor.profile_id), drive_manager=drive_manager)


def create_editor_app(editor, *, poll_seconds=30, manage_scheduler=True, catalog=None, drive_manager=None):
    """Compose only trusted owner-bound editor instances; keep loopback guards."""
    port = editor.port
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError('Use an unprivileged local port between 1024 and 65535.')
    if type(poll_seconds) not in (int, float) or not 0.01 <= poll_seconds <= 300:
        raise ValueError('Use a bounded cadence polling interval.')
    if type(manage_scheduler) is not bool:
        raise ValueError('EXPLICIT_SCHEDULER_LIFECYCLE_REQUIRED')
    from .drive_connection import DriveManager
    from .drive_ui import DriveUI
    if drive_manager is None and not editor.owner_bound:
        drive_manager = DriveManager(editor.store.root, store=editor.store)
    elif drive_manager is not None and getattr(drive_manager, 'store', None) is None:
        drive_manager.store = editor.store
    editor.drive = drive_manager
    drive_ui = DriveUI(drive_manager)
    editors = {editor.profile_id: editor}
    def selected(identifier):
        if not catalog:
            if identifier != editor.profile_id:
                raise ValueError('LOCAL_RECORD_NOT_FOUND')
            return editor
        with editor.store.lock:
            metadata = catalog.get(identifier)
            if identifier not in editors:
                editors[identifier] = LocalEditor(editor.store, port, clock=editor.scheduler.clock, local_record_id=identifier)
                editors[identifier].csrf = editor.csrf
                editors[identifier].drive = drive_manager
            active = editors[identifier]
            active.catalog, active.record_meta = catalog, metadata
            return active
    selected(editor.profile_id)
    def request_editor(request):
        active = selected(request.query_params.get('record', editor.profile_id))
        # Only a successfully resolved owner/catalog selection may render errors.
        # State belongs to this request, not a shared last-selected editor.
        request.state.record_editor = active
        return active
    def bind(method):
        async def endpoint(request):
            active = request_editor(request)
            response = await getattr(active, method)(request)
            if response.status_code in (302, 303) and response.headers.get('location', '').startswith('/'):
                response.headers['location'] = active.url(response.headers['location'])
            return response
        return endpoint
    def bind_ollama(method):
        async def endpoint(request):
            from . import ollama_ui
            active = request_editor(request)
            return await getattr(ollama_ui, method)(active, request)
        return endpoint
    def bind_drive(method):
        async def endpoint(request):
            return await getattr(drive_ui, method)(request_editor(request), request)
        return endpoint
    async def new_record(request):
        if not catalog:
            raise ValueError('LOCAL_CATALOG_UNAVAILABLE')
        fields = await request_editor(request).fields(request, {'title', 'purpose'})
        record = catalog.create(fields['title'], fields['purpose'])
        return RedirectResponse('/?record=' + record['profile_id'], status_code=303)
    from .setup_ui import SetupAssistant
    assistant = SetupAssistant(editor, catalog, selected)
    from .guided_setup import GuidedSetup
    wizard = GuidedSetup(editor, catalog, selected)
    def bind_setup(method):
        async def endpoint(request):
            return await getattr(assistant, method)(request_editor(request), request)
        return endpoint
    def bind_wizard(method):
        async def endpoint(request):
            return await getattr(wizard, method)(request_editor(request), request)
        return endpoint
    async def model_catalog(request):
        return await models(request_editor(request), request)
    file_dialog_lock = threading.Lock()
    file_dialog_tasks = set()
    async def model_file(request):
        active = request_editor(request)
        fields = await active.fields(request, {'model_path'})
        if active.owner_bound:
            raise PermissionError('Local workspace required.')
        return JSONResponse(inspect_model_path(fields['model_path']), headers={'Cache-Control':'no-store'})
    async def browse_file(request):
        active = request_editor(request)
        await active.fields(request, set())
        if active.owner_bound:
            raise PermissionError('Local workspace required.')
        if not file_dialog_lock.acquire(blocking=False):
            return JSONResponse({'status':'BUSY','message':'A model-file picker is already open.'}, status_code=409)
        def choose():
            try:
                selected_path = choose_model_file()
                return inspect_model_path(selected_path) if selected_path else {'status':'CANCELED'}
            finally:
                # The native dialog outlives a lost HTTP waiter. Only its worker
                # can release admission; a disconnected browser cannot open two.
                file_dialog_lock.release()
        task = asyncio.create_task(asyncio.to_thread(choose))
        file_dialog_tasks.add(task)
        def finished(completed):
            file_dialog_tasks.discard(completed)
            if not completed.cancelled():
                completed.exception()  # Observe errors even if the reply was lost.
        task.add_done_callback(finished)
        return JSONResponse(await asyncio.shield(task), headers={'Cache-Control':'no-store'})
    @asynccontextmanager
    async def lifespan(app):
        if not manage_scheduler:
            try:
                yield
            finally:
                if drive_manager is not None:
                    await asyncio.to_thread(drive_manager.close)
            return
        model_tasks = {}
        async def model_check(active):
            try:
                await asyncio.to_thread(active.ollama.run_due)
            except Exception:
                # Existing attempts retain UNKNOWN on an interrupted result.
                # Never log a model response, request or raw exception here.
                active._ollama_runtime_error = 'LOCAL_MODEL_CHECK_FAILED'
        async def run():
            editor.scheduler.running = True
            try:
                while True:
                    try:
                        records = catalog.list() if catalog else [{'profile_id': editor.profile_id}]
                        for record in records:
                            active = selected(record['profile_id'])
                            active.scheduler.running = True
                            try:
                                await active.tick_cadence()
                                active.scheduler.last_error = None
                                pending = model_tasks.get(active.profile_id)
                                if not active.owner_bound and (pending is None or pending.done()):
                                    model_tasks[active.profile_id] = asyncio.create_task(model_check(active))
                            except Exception:
                                active.scheduler.last_error = 'CADENCE_CHECK_FAILED'
                    except Exception:
                        editor.scheduler.last_error = 'CADENCE_CHECK_FAILED'
                    await asyncio.sleep(poll_seconds)
            finally:
                for active in editors.values():
                    active.scheduler.running = False
        task = asyncio.create_task(run())
        try:
            yield
        finally:
            # Stop new model admission before stopping cadence. An already
            # emitted request can finish or remain uncertain; never replay it.
            for active in editors.values():
                if not active.owner_bound:
                    active.close_ollama()
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
            if model_tasks:
                await asyncio.gather(*model_tasks.values(), return_exceptions=True)
            if drive_manager is not None:
                await asyncio.to_thread(drive_manager.close)
    async def editor_script(request):
        return PlainTextResponse(SCRIPT + context_fields_ui.SCRIPT, media_type='text/javascript')
    async def style(request):
        return PlainTextResponse(CSS + guided_ux.STYLE + context_fields_ui.STYLE, media_type='text/css')
    async def guarded(request, call_next):
        try:
            local_peer = request.client and ipaddress.ip_address(request.client.host).is_loopback
        except ValueError:
            local_peer = False
        try:
            if (not local_peer or
                    request.headers.get('host') != f'127.0.0.1:{port}' or
                    request.headers.get('sec-fetch-site') not in (None, 'none', 'same-origin') or
                    request.headers.get('origin') not in (None, f'http://127.0.0.1:{port}') or
                    (request.method == 'POST' and request.headers.get('origin') != f'http://127.0.0.1:{port}')):
                return PlainTextResponse('Local same-origin access only.', status_code=403)
            response = await call_next(request)
        except PermissionError:
            active = getattr(request.state, 'record_editor', editor)
            response = active.page('<div class="notice error">This form session expired. Reload the editor.</div><a href="/">Return to editor</a>', 403)
        except (ValueError, UnicodeError) as exc:
            # Validation codes have no user content, credentials, or filesystem paths.
            message = str(exc)
            if not re.fullmatch(r'[A-Za-z0-9_ .,:;()/-]{1,180}', message):
                message = 'Could not save this change. Reload and check your text.'
            active = getattr(request.state, 'record_editor', editor)
            rejected = getattr(request.state, 'draft_fields', None)
            if request.url.path == '/draft' and rejected is not None:
                response = active.recover_draft(rejected, message)
            else:
                response = active.page('<div class="notice error" role="alert">' + escape(message) + '</div><a href="/">Return to editor</a>', 409)
        # no-referrer makes browsers send Origin: null on local form submissions.
        response.headers.update({'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'", 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin', 'X-Frame-Options': 'DENY'})
        return response
    app = Starlette(lifespan=lifespan, routes=[Route('/records/new', new_record, methods=['POST']), Route('/deliveries', bind('deliveries')), Route('/check-cadence', bind('check_cadence'), methods=['POST']), Route('/', bind('home')), Route('/preview', bind('preview')),
        Route('/connections', bind_ollama('connections')),
        Route('/sources/drive', bind_drive('home')),
        Route('/sources/drive/configure', bind_drive('configure'), methods=['POST']),
        Route('/sources/drive/connect', bind_drive('connect'), methods=['POST']),
        Route('/sources/drive/complete', bind_drive('complete'), methods=['POST']),
        Route('/sources/drive/cancel', bind_drive('cancel'), methods=['POST']),
        Route('/sources/drive/disconnect', bind_drive('disconnect'), methods=['POST']),
        Route('/sources/drive/review', bind_drive('review'), methods=['GET', 'POST']),
        Route('/ollama/models', model_catalog),
        Route('/models/inspect', model_file, methods=['POST']),
        Route('/models/browse', browse_file, methods=['POST']),
        Route('/ollama/save-model', bind_ollama('save_model'), methods=['POST']),
        Route('/ollama/review', bind_ollama('review'), methods=['POST']),
        Route('/ollama/approve', bind_ollama('approve'), methods=['POST']),
        Route('/ollama/pause', bind_ollama('pause'), methods=['POST']),
        Route('/ollama/check', bind_ollama('run_due'), methods=['POST']),
        Route('/agent-guide', bind('agent_guide')), Route('/AGENTS.md', bind('agent_instructions')),
        Route('/setup-assistant', bind_setup('home')),
        Route('/guided-setup', bind_wizard('home')),
        Route('/guided-setup/create', bind_wizard('create'), methods=['POST']),
        Route('/setup-assistant/prepare', bind_setup('prepare'), methods=['POST']),
        Route('/setup-assistant/use', bind_setup('use'), methods=['POST']),
        Route('/editor-help.js', editor_script), Route('/style.css', style), Route('/draft', bind('draft'), methods=['POST']),
        Route('/approve', bind('approve'), methods=['POST']), Route('/revoke', bind('revoke'), methods=['POST']),
        Route('/manual-handoff', bind('manual_handoff'), methods=['POST']),
        Route('/manual-due', bind('manual_due')),
        Route('/schedule-preview', bind('preview_schedule'), methods=['POST']),
        Route('/pause', bind('pause'), methods=['POST']), Route('/observation', bind('observation'), methods=['POST']),
        Route('/schedule', bind('save_schedule'), methods=['POST'])])
    app.add_middleware(BaseHTTPMiddleware, dispatch=guarded)
    app.state.editor = editor
    app.state.record_editors = editors
    app.state.setup_assistant = assistant
    app.state.drive_manager = drive_manager
    app.state.drive_ui = drive_ui
    return app


def main():
    parser = argparse.ArgumentParser(description='Local Memento editor and cadence runner. External delivery is not configured.')
    parser.add_argument('--state-dir', type=Path, help='Private existing or new state directory (0700 on POSIX).')
    parser.add_argument('--port', type=int, default=8768)
    args = parser.parse_args()
    state_dir = args.state_dir or Path.home() / '.memento-anchor'
    app = create_app(state_dir, port=args.port)
    print(f'Open http://127.0.0.1:{args.port} in your browser. Local-only, nothing sent.')
    print(f'State retained at: {state_dir}. Reuse this directory to reopen your drafts, approvals, and schedule settings.')
    import uvicorn
    uvicorn.run(app, host='127.0.0.1', port=args.port, proxy_headers=False, access_log=False)


if __name__ == '__main__':
    main()
