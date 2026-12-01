"""Optional examples and accessible contextual help; never stored implicitly."""
from html import escape

# Display wording: six numbered lines separated by LF, no trailing LF.
# This is not a byte-preserving archive of the user chat message.
DEFAULT_GUIDANCE = """1. Truthfulness: represent evidence, uncertainty, and limits faithfully.
2. Inquiry: seek understanding before judgment or action.
3. Continuity: preserve and recover context, reasons, and corrections rather than inventing memory.
4. Agency: serve the person's informed control and respect their consent, privacy, and choices.
5. Accountability: preserve consequences and errors, correct them, and verify outcomes.
6. Proportionality: act within authority, match effort and risk to purpose, and keep essential directives clear."""

EXAMPLES = {
    'Truthfulness': 'Distinguish what you observed from what you inferred. Say when you do not know.',
    'Inquiry': 'Ask clarifying questions when an important assumption is uncertain.',
    'Continuity': 'Before continuing, check the latest approved guidance and current project notes.',
    'Agency': 'Keep decisions with me. Ask before taking actions beyond the permission I gave.',
    'Accountability': 'Record what changed, why it changed, and what remains unverified.',
    'Proportionality': 'Match the effort and scope of an action to its likely benefit and risk.',
}


def help_panel(identifier, title, text):
    # details/summary supplies a no-script keyboard/tap fallback. JS adds only
    # supplemental hover on capable pointers and Escape dismissal.
    return ('<details class="context-help" id="' + identifier + '"><summary>' + escape(title) +
            '</summary><div class="help-body"><p>' + escape(text) +
            '</p><button type="button" class="secondary close-help">Close help</button></div></details>')


def examples_html():
    body = '<details id="examples"><summary>Optional editable starting points</summary><p>These are examples, not system rules. Edit any example, then choose Copy to draft. Nothing is saved, approved or scheduled by copying.</p>'
    for index, (label, text) in enumerate(EXAMPLES.items()):
        body += ('<label for="example-' + str(index) + '">' + label + ' example</label>' +
            '<textarea class="example-text" id="example-' + str(index) + '">\n' + escape(text) + '</textarea>' +
            '<button type="button" class="secondary copy-example" data-example="example-' + str(index) + '">Copy ' + label.lower() + ' example to draft</button>')
    return body + '<p id="example-status" role="status" aria-live="polite"></p></details>'


SCRIPT = r'''
const currentHeading = document.querySelector('.card [data-page-focus]') || document.querySelector('[data-page-focus]');
if (currentHeading) currentHeading.focus();
let unsaved = false;
const dirtyForms = new Set();
function trackEdit(event) {
  const form = event.target.closest('form');
  if (form && !event.target.closest('[data-preference]')) {
    unsaved = true; dirtyForms.add(form);
    if (form.querySelector && form.querySelector('#text')) {
      const status = document.querySelector('#draft-save-status');
      if (status) status.textContent = 'Unsaved changes. Save & preview to keep this draft. Your approved version is unchanged.';
    }
  }
}
document.addEventListener('input', trackEdit);
document.addEventListener('change', trackEdit);
function confirmDiscard() { return !unsaved || confirm('This record has unsaved edits. Leave and discard them? Choose Cancel to keep editing; save a draft before switching to preserve it.'); }
document.addEventListener('click', event => {
  if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || event.button !== 0) return;
  const link = event.target.closest('a.record-link');
  if (link && new URL(link.href).searchParams.get('record') !== document.body.dataset.record) {
    if (!confirmDiscard()) { event.preventDefault(); return; }
    unsaved = false;
  }
});
document.addEventListener('submit', event => {
  const leavingOtherEdits = [...dirtyForms].some(form => form !== event.target);
  if (leavingOtherEdits && !confirmDiscard()) { event.preventDefault(); return; }
  unsaved = false;
  const prepare = event.target.querySelector('[data-setup-prepare]');
  if (prepare) {
    prepare.disabled = true;
    prepare.textContent = 'Preparing locally…';
    const status = event.target.querySelector('[data-setup-status]');
    if (status) status.textContent = 'Waiting for your local model. Nothing is saved or enabled. This may take up to two minutes.';
  }
});
addEventListener('beforeunload', event => { if (unsaved) { event.preventDefault(); event.returnValue = ''; } });
const theme = document.querySelector('#theme-choice');
const systemTheme = matchMedia('(prefers-color-scheme: dark)');
function applyTheme(value) {
  document.documentElement.dataset.theme = value === 'system' ? (systemTheme.matches ? 'dark' : 'light') : value;
}
if (theme) {
  try { const saved = localStorage.getItem('memento-theme'); if (['system','light','dark'].includes(saved)) theme.value = saved; } catch (_) {}
  applyTheme(theme.value);
  theme.addEventListener('change', () => { applyTheme(theme.value); try { localStorage.setItem('memento-theme', theme.value); } catch (_) {} });
  systemTheme.addEventListener('change', () => { if (theme.value === 'system') applyTheme('system'); });
}

// Keep a long note list from pushing the editor off a phone screen.
const recordBrowser = document.querySelector('#record-browser');
const smallScreen = matchMedia('(max-width:900px)');
function sizeRecordBrowser() {
  if (recordBrowser) recordBrowser.open = !smallScreen.matches;
}
sizeRecordBrowser();
smallScreen.addEventListener('change', sizeRecordBrowser);

// Format the recorded instant for the browser's zone; never alter the schedule.
document.querySelectorAll('[data-readable-time]').forEach(element => {
  const instant = new Date(element.dateTime);
  if (Number.isFinite(instant.getTime())) {
    element.textContent = new Intl.DateTimeFormat(undefined, {
      year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit',
      timeZoneName: 'short'
    }).format(instant);
  }
});

// Leave every timing control available when JavaScript is unavailable.
// Hidden controls retain their values and still submit: the server validates
// only the selected mode and keeps the existing form contract unchanged.
const timingChoice = document.querySelector('#cadence');
function showTimingFields() {
  document.querySelectorAll('[data-timing-modes]').forEach(group => {
    const inactive = !group.dataset.timingModes.split(' ').includes(timingChoice.value);
    group.hidden = inactive;
    // Read-only time/text inputs are excluded from native validation but
    // still submit their values. A half-entered daily time must not block
    // an interval after the user switches timing modes.
    group.querySelectorAll('input').forEach(input => { input.readOnly = inactive; });
  });
}
if (timingChoice) {
  showTimingFields();
  timingChoice.addEventListener('change', showTimingFields);
  if (timingChoice.hasAttribute('data-setup-timing')) {
    timingChoice.addEventListener('change', () => {
      document.querySelectorAll('[data-timing-modes]').forEach(group => {
        if (group.hidden) group.querySelectorAll('input, select').forEach(input => { input.value = ''; });
      });
    });
  }
}

// Repeating clock patterns are data. Changing spacing never guesses a new phase.
document.querySelectorAll('[data-clock-hour-controls]').forEach(group => {
  const spacing = group.querySelector('[name="hourly_every"]');
  const phase = group.querySelector('[name="hourly_start"]');
  function showPhases(changed = false) {
    const step = Number(spacing.value);
    phase.querySelectorAll('option').forEach(option => {
      option.disabled = option.value !== '' && (!step || Number(option.value) >= step);
      option.hidden = option.disabled;
    });
    if (changed && phase.value && (!step || Number(phase.value) >= step)) phase.value = '';
  }
  showPhases();
  spacing.addEventListener('change', () => showPhases(true));
});

document.querySelectorAll('.context-help').forEach(panel => {
  const summary = panel.querySelector('summary');
  function close() { panel.open = false; summary.focus(); }
  panel.querySelector('.close-help').addEventListener('click', close);
  panel.addEventListener('keydown', event => { if (event.key === 'Escape') { event.preventDefault(); close(); } });
});
document.addEventListener('keydown', event => {
  if (event.key === 'Escape') document.querySelectorAll('.context-help[open]').forEach(panel => { panel.open = false; });
});
document.querySelectorAll('.copy-example').forEach(button => {
  button.addEventListener('click', () => {
    const draft = document.querySelector('#text');
    if (draft.value && !confirm('Replace the text currently in this unsaved draft? Saved and approved versions will remain unchanged.')) return;
    draft.value = document.getElementById(button.dataset.example).value;
    unsaved = true; dirtyForms.add(draft.form);
    document.querySelector('#example-status').textContent = 'Copied to the editable draft only. Review it, then choose Save & preview when ready.';
    draft.focus();
  });
});
const copyHandoff = document.querySelector('#copy-manual-handoff');
if (copyHandoff) {
  copyHandoff.addEventListener('click', async () => {
    const prompt = document.querySelector('#manual-handoff-prompt');
    const status = document.querySelector('#manual-handoff-status');
    if (copyHandoff.disabled) return;
    copyHandoff.disabled = true;
    try {
      await navigator.clipboard.writeText(prompt.value);
      status.textContent = 'Copied. Now paste it into your conversation with your DOT and send it yourself. Nothing was sent by Memento.';
    } catch (_) {
      prompt.focus(); prompt.select();
      status.textContent = 'Automatic copying is unavailable. The prompt is selected: copy it manually, then paste and send it to your DOT yourself. Nothing was sent.';
    } finally {
      copyHandoff.disabled = false;
    }
  });
}
const dueDialog = document.querySelector('#manual-due-dialog');
if (dueDialog && typeof dueDialog.showModal === 'function') {
  const dismissedKey = 'memento-manual-due:' + document.body.dataset.record;
  let dismissed = null, shown = null, polling = false;
  try { dismissed = sessionStorage.getItem(dismissedKey); } catch (_) {}
  function dismissDue() {
    if (shown) {
      dismissed = shown;
      try { sessionStorage.setItem(dismissedKey, dismissed); } catch (_) {}
    }
    dueDialog.close();
  }
  dueDialog.querySelector('#dismiss-manual-due').addEventListener('click', dismissDue);
  dueDialog.addEventListener('cancel', event => { event.preventDefault(); dismissDue(); });
  async function checkManualDue() {
    if (polling || document.hidden) return;
    polling = true;
    try {
      const response = await fetch(dueDialog.dataset.statusUrl, { cache: 'no-store', credentials: 'same-origin' });
      if (!response.ok) throw Error('Status unavailable');
      const { due } = await response.json();
      if (!due || due.occurrence_id === dismissed) { dueDialog.close(); shown = null; return; }
      dueDialog.querySelector('[name="approval_sha256"]').value = due.approval_sha256;
      dueDialog.querySelector('#manual-due-time').textContent = 'Scheduled for: ' + new Date(due.due_at).toLocaleString();
      shown = due.occurrence_id;
      if (!dueDialog.open) dueDialog.showModal();
    } catch (_) {
      // Do not present stale status after a failed check, pause or server stop.
      dueDialog.close(); shown = null;
    } finally { polling = false; }
  }
  checkManualDue();
  setInterval(checkManualDue, 15000);
  document.addEventListener('visibilitychange', checkManualDue);
}
'''
