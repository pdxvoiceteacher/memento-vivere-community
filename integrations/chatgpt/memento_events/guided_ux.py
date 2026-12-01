"""Read-only orientation for the existing local authoring and delivery controls."""
from html import escape

from triadicbrain.assurance import control_authoring as authoring
from .principles import APPROVED


def current_approval(editor, head):
    return bool(head and head['kind'] == APPROVED
                and authoring._facts(head).get('credential_version') == editor.principal['credential_version'])


def journey(editor, model):
    """Describe current evidence, never advance cadence, inspect or send a model."""
    draft, head, schedule = editor.latest(), editor.head(), editor.schedule()
    approved = current_approval(editor, head)
    facts = authoring._facts(schedule) if schedule else {}
    timing = bool(approved and facts.get('status') == 'SCHEDULED_LOCAL'
                  and facts.get('approval_sha256') == head['digest'])
    edited = bool(approved and draft
                  and authoring._facts(head)['draft_sha256'] != draft['draft_sha256'])
    enabled = bool(model and model.get('delivery_enabled'))
    due_at = None
    if not draft:
        index, title, detail, action, href = (0, 'Start with one useful note',
            'Edit the starting text below, then save it for review. Nothing is sent.',
            'Write your note', '/#note-editor')
    elif not approved:
        index, title, detail, action, href = (1, 'Review your saved note',
            'Your draft is saved. Check the exact words and approve the version you want to use.',
            'Preview and approve', '/preview')
    elif not timing:
        index, title, detail, action, href = (2, 'Choose when your note is due',
            'Your note is approved. Review a time with this version before connecting delivery.',
            'Choose reminder timing', '/#timing')
    elif not enabled:
        paused = model and model.get('state') == 'PAUSED'
        index, title, detail, action, href = (3,
            'Local reminders are paused' if paused else 'Connect your local model',
            'Your note and timing are saved. Review the downloaded model and enable this exact connection when ready.',
            'Review local model setup', '/connections')
        if authoring._facts(head).get('user_input', {}).get('model_file'):
            title = 'Your selected model file needs a runtime connection'
            detail = 'The file assignment and timing are saved. A compatible execution adapter is still required; no Ollama replacement or file execution is enabled.'
            action = 'Review model-file status'
    else:
        index, title, detail, action, href = (4, 'Your approved reminder is set up',
            'Keep Memento and Ollama running and this computer awake. Open the response to check what actually happened.',
            'See model responses', '/connections#local-attempts-title')
        runtime = editor.scheduler.status()
        if runtime['next_due'] is None:
            title = 'This one-time schedule has no future reminder'
            detail = 'No future occurrence remains. Check the recorded outcome before choosing another time; an uncertain attempt will not be repeated.'
        else:
            due_at = runtime['next_due']
    if edited:
        detail += ' Your newer draft is not included; the earlier approved version may continue under its existing approval.'
    labels = ['Write your note', 'Preview and approve', 'Choose reminder timing', 'Connect a local model']
    states = ['Saved' if draft else 'Not saved',
              ('Earlier version approved' if edited else 'Approved') if approved else 'Needs approval',
              'Timing approved' if timing else 'Needs timing',
              'Enabled' if enabled else ('Paused' if model and model.get('state') == 'PAUSED' else 'Delivery off')]
    links = ['/#note-editor', '/preview' if draft else '/#note-editor', '/#timing', '/connections']
    completed = [bool(draft), approved, timing, enabled]
    return dict(index=index, title=title, detail=detail, action=action, href=href,
                labels=labels, states=states, links=links, completed=completed,
                edited=edited, timing=timing, enabled=enabled, due_at=due_at)


def progress(editor, value):
    items = []
    for i, (label, state, link, done) in enumerate(zip(value['labels'], value['states'], value['links'], value['completed'])):
        current = ' aria-current="step"' if value['index'] == i else ''
        items.append('<li class="' + ('is-complete' if done else 'is-pending') + '"><a href="'
            + escape(editor.url(link), quote=True) + '"' + current + '><span class="step-number" aria-hidden="true">'
            + str(i + 1) + '</span><span><strong>' + escape(label) + '</strong><small>'
            + escape(state) + '</small></span></a></li>')
    return '<ol class="setup-progress" aria-label="Reminder setup">' + ''.join(items) + '</ol>'


def next_action(editor, value):
    due = ('<p class="next-due">Next scheduled time: ' + readable_time(value['due_at']) + '</p>') if value['due_at'] else ''
    return ('<section class="next-action" aria-labelledby="next-action-title"><div><p class="eyebrow">'
        + ('Your next step' if value['index'] < 4 else 'Ready while this app is open')
        + '</p><h2 id="next-action-title">' + escape(value['title']) + '</h2><p>'
        + escape(value['detail']) + '</p>' + due + '</div><a class="button" href="'
        + escape(editor.url(value['href']), quote=True) + '">' + escape(value['action']) + '</a></section>')


def readable_time(value):
    return '<time data-readable-time datetime="' + escape(value, quote=True) + '" title="' + escape(value, quote=True) + '">' + escape(value) + '</time>'


STYLE = '''
/* Calm, familiar surfaces; focus and text remain visible in both themes. */
:root{--bg:#f8faf9;--sidebar:#f0f3f1;--surface:#fff;--ink:#202c28;--muted:#53645b;--line:#d8e0da;--selected:#e6f1ea;--green:#245c43;--control-line:#809489;--button-ink:#fff}
html[data-theme=dark]{--bg:#191d1c;--sidebar:#202624;--surface:#242b28;--ink:#eef3ef;--muted:#b7c6bd;--line:#495c51;--selected:#30483b;--green:#aadbc0;--control-line:#829d8d;--button-ink:#14281e}
body{font-family:system-ui,-apple-system,"Segoe UI",Arial,sans-serif;line-height:1.6}
h1,h2{font-family:inherit;font-weight:650;letter-spacing:-.035em}h1{font-size:32px;margin:6px 0 10px}h2{font-size:24px}h3{font-size:18px}.brand{font-family:Georgia,serif}
.topbar{padding:18px 32px}.primary-nav{padding:0 32px;gap:4px}.primary-nav a{border:0;border-radius:0;padding:14px 18px;color:var(--muted);font-weight:550}.primary-nav a[aria-current=page]{color:var(--ink);box-shadow:inset 0 -3px var(--green)}
.record-layout{grid-template-columns:250px minmax(0,1fr);max-width:1480px}.current-record{padding:32px 40px 64px;max-width:1180px;width:100%}.records{padding:28px 18px}.records>h2{font:600 20px/1.3 system-ui,sans-serif;margin:14px 0 24px}.records nav h2{font-size:14px;color:var(--muted)}.record-link{padding:12px 14px;border-radius:10px;background:transparent}.record-capacity{font-size:12px}.selected-record{margin:0 0 20px}.selected-record h2{font-size:21px;margin-bottom:4px}.selected-record details{margin-top:0}.workspace-intro{margin-bottom:22px}.workspace-intro>p{font-size:15px;max-width:68ch}.eyebrow{font-size:11px;letter-spacing:1.4px}
.compact-intro>.eyebrow,.compact-intro>p{display:none}.compact-intro h1{font-size:23px;margin:0 0 12px}.compact-intro .setup-progress{margin-top:12px}.selected-record{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}.selected-record h2{margin:0}.selected-record details{max-width:100%}.selected-record details[open]{flex-basis:100%}.setup-progress{list-style:none;display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin:24px 0 0;padding:0}.setup-progress a{display:flex;gap:9px;align-items:center;padding:10px 8px;text-decoration:none;color:var(--muted);border:1px solid transparent;border-radius:8px;min-height:68px}.setup-progress strong{font-size:12px;line-height:1.4;display:block;font-weight:600}.setup-progress small{font-size:11px;line-height:1.3;margin:4px 0 0}.setup-progress a[aria-current=step]{border-color:var(--control-line);background:var(--surface);color:var(--ink)}.step-number{flex-shrink:0;width:28px;height:28px;display:grid;place-items:center;border:1px solid var(--control-line);border-radius:50%;font-size:12px}.is-complete .step-number{background:var(--selected);color:var(--green);border-color:var(--green)}
.next-action{display:flex;align-items:center;justify-content:space-between;gap:24px;background:var(--selected);border:1px solid var(--line);border-radius:12px;padding:22px 24px;margin:0 0 28px}.next-action .eyebrow{margin:0 0 6px}.next-action h2{font-size:22px;margin:0 0 6px}.next-action p{font-size:14px;margin:0;max-width:66ch}.next-action .button{flex-shrink:0;max-width:245px;text-align:center;margin:0}
.card{border-radius:12px;padding:28px;margin-bottom:24px;box-shadow:0 2px 8px rgb(0 0 0 / .025)}.card-heading{padding-bottom:16px;margin-bottom:20px}.card-heading h2{margin:4px 0 0}.note-progress{background:transparent;border:0;padding:0 0 14px;margin-bottom:12px;color:var(--muted);font-size:14px}.note-progress p{margin-bottom:4px}.connection-banner{padding:12px 18px;margin:16px 0 0;background:transparent}.connection-banner p{font-size:13px}.status{font-size:12px;border-radius:999px;padding:5px 12px}
button,.button{background:var(--green);color:var(--button-ink);border-radius:8px;font-family:inherit;font-weight:600;min-height:44px}.secondary{background:var(--surface);color:var(--green)}.danger{background:#793c33;color:#fff;border-color:#793c33}textarea,input,select{border-radius:8px}textarea{font-size:16px;line-height:1.7}#text{min-height:280px}label{font-size:14px}pre{font-size:14px;line-height:1.7;border-radius:8px}.confirm{padding:14px 16px;background:var(--sidebar);border:1px solid var(--line);border-radius:8px;font-size:15px}.confirm input{width:20px;height:20px;vertical-align:middle}.help-text{font-size:14px;color:var(--muted);max-width:70ch}.flow-summary{padding:18px 20px;border-radius:10px;background:var(--sidebar);margin-bottom:20px}.flow-summary p:last-child{margin-bottom:0}.action-row{display:flex;align-items:center;flex-wrap:wrap;gap:8px 16px}.action-row .button,.action-row button{margin-right:0}.action-row form{display:inline-block}.card>details{border-top:1px solid var(--line);padding-top:8px}.response-card pre{background:var(--bg)}.context-help{background:transparent}.advanced-controls{margin-top:18px}.danger-zone{margin-top:24px;border-top:1px solid var(--line);padding-top:12px}footer{padding:24px 32px;max-width:100%;line-height:1.7}
@media(max-width:1100px){.record-layout{grid-template-columns:210px minmax(0,1fr)}.current-record{padding:28px 24px}.setup-progress{grid-template-columns:repeat(2,minmax(0,1fr))}.next-action{align-items:flex-start;flex-direction:column;gap:16px}}
@media(max-width:900px){.record-layout{grid-template-columns:1fr}.records{padding:14px 16px}.records>.eyebrow,.records>h2{display:none}.records nav{margin-top:10px}.current-record{padding:24px 16px 48px}.topbar{padding:16px}.primary-nav{padding:0 8px;gap:0}.primary-nav a{padding:12px 10px;font-size:13px}.workspace-intro{margin-bottom:20px}h1{font-size:28px}.card{padding:20px}.next-action{padding:20px}.setup-progress{gap:4px}.setup-progress a{padding:8px 4px}.topbar-controls{gap:8px}.brand{font-size:22px}.brand-mark{width:30px;height:30px;margin-right:8px}footer{padding:20px 16px}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*,*::before,*::after{animation:none!important;transition:none!important}}
'''
