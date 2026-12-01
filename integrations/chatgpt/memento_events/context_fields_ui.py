"""Repeatable context inputs; exact approved data, never document retrieval."""
import json
from html import escape

from .user_input import core_items, source_items, validate_input, empty_input, ensure_context_text


def source_modes_help():
    """One shared, keyboard-accessible explanation; no capability controls."""
    return ('<details class="source-modes-help"><summary>Who opens the source?</summary><dl>'
        '<dt><strong>References only (default)</strong></dt>'
        '<dd>The reminder includes each exact source label and URL or file path. A tool-capable receiving '
        'agent uses its own authorized tools to open it, and should report when it cannot. Memento needs '
        'no provider sign-in just to pass a URL. The direct Ollama connection has no browser, Drive '
        'connector or file-reading tools.</dd>'
        '<dt><strong>Include document text (optional)</strong></dt>'
        '<dd>Separately select Read assigned sources with each reminder in Local model, review the '
        'extracted text, then approve. Memento reads supported sources within its limits and puts '
        'the actual text into the model request, not just a link. PDF and DOCX text extraction can omit '
        'images, layout and other content; compare the preview with your document before approving. '
        'This gives the model text, not new tools.</dd>'
        '<dt><strong>Original file attachments (not supported here)</strong></dt>'
        '<dd>The current direct Ollama connection does not attach original PDF, DOCX or other files. '
        'Original files need a receiving connection that explicitly supports file uploads. Choosing a model name does '
        'not add attachment support.</dd></dl></details>')


def decode_fields(raw, text):
    """Decode exact row data at the HTML form boundary.

    Native form submission serializes line endings as CRLF even though textarea
    values and JSON row strings use LF. Accept that one transport serialization;
    callers retain the exact JSON join, never the browser's rewritten textarea.
    Native authoring and approval validation remain byte-exact.
    """
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Duplicate context field.')
            result[key] = value
        return result
    try:
        value = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, TypeError):
        raise ValueError('Check the instruction and source fields. Nothing was saved.') from None
    if type(value) is not dict or set(value) != {'core_instructions', 'sources'}:
        raise ValueError('Exact instruction and source fields are required.')
    validated = validate_input({**empty_input(), **value})
    exact = '\n\n'.join(validated['core_instructions'])
    wire = exact.replace('\r\n', '\n').replace('\r', '\n').replace('\n', '\r\n')
    if text not in (exact, wire):
        raise ValueError('CORE_INSTRUCTIONS_SOURCE_TEXT_CHANGED')
    return {key: validated[key] for key in value}


def render(text, value, *, prefix='context', default_items=None):
    """Keep a plain-text fallback and never split a retained legacy note."""
    data = {'core_instructions': core_items(text, value), 'sources': source_items(value)}
    starting = default_items is not None and 'core_instructions' not in value
    if starting:
        # Only an explicit new-entry caller may supply starting suggestions.
        # Existing notes, including empty text, are never detected or split.
        validated = validate_input({**empty_input(), 'core_instructions': default_items, 'sources': []})
        data['core_instructions'] = validated['core_instructions']
        text = '\n\n'.join(data['core_instructions'])
    if 'sources' not in value and value.get('source_kind') and not value.get('reference'):
        data['sources'] = [{'source_kind': value['source_kind'], 'reference': ''}]
    seed = escape(json.dumps(data, ensure_ascii=False), quote=True)
    retained = seed if 'core_instructions' in value else ''
    starting_control = ('<p>The six starting instructions are editable suggestions. Keep, change or remove any of them.</p>'
        '<button type="button" class="secondary" data-clear-starting>Use my own instructions — clear starting text</button>' if starting else '')
    return ('<section data-context-editor><input type="hidden" data-context-seed value="' + seed + '">'
        '<input type="hidden" name="context_fields" data-context-output value="' + retained + '">'
        '<div data-context-repeat hidden><section data-core-section><h3>Core instructions</h3>'
        '<p>Stable behavioral guidance: how your assistant should reason and work. These are your editable instructions, not guaranteed model behavior.</p>'
        + starting_control + '<div data-core-rows></div><button type="button" class="secondary" data-add-core>+ Add instruction</button>'
        '<small>Up to 32 instructions, with 8,192 UTF-8 bytes of combined text. Their order and exact words are included in approval.</small></section>'
        '<section data-source-section><h3>Reference sources <span class="muted">(optional)</span></h3>'
        '<p>Point to changing knowledge, project state, decisions and corrections. Add each document separately. Each exact source label and reference is included with your approved instructions in the reminder.</p>'
        '<div data-source-rows></div><button type="button" class="secondary" data-add-source>+ Add source</button>'
        '<small>Up to 16 sources. Give each source a label, such as Google Drive project notes, and paste its exact URL or full local file path. The receiving agent uses its own authorized document tools to open it. If it cannot access a source, it should report that limitation. A reference alone does not prove a document was read.</small>'
        '<p data-source-status role="status" aria-live="polite"></p></section></div>'
        '<div data-context-fallback><label for="text">Your note</label><textarea id="text" name="text" required maxlength="8192" placeholder="Example: Distinguish observations from assumptions, and say when evidence is missing.">\n'
        + escape(text) + '</textarea><label>Document kind or label<input name="source_kind" maxlength="128" value="'
        + escape(value.get('source_kind', ''), quote=True) + '" placeholder="Example: Google Drive project notes"></label><label>Exact source URL or full local file path<input name="reference" maxlength="2048" value="'
        + escape(value.get('reference', ''), quote=True) + '" placeholder="Example: https://drive.google.com/… or C:\\Notes\\project-context.pdf"></label>'
        '<noscript><p>Enable JavaScript to add or edit individual instruction and source rows. Existing structured references remain attached; changing their joined text without the matching rows will be refused.</p></noscript></div>'
        + source_modes_help() + '<p data-context-status role="status" aria-live="polite"></p></section>')


def sources_view(value):
    rows = source_items(value)
    if not rows:
        return ''
    return '<h3>Reference sources</h3><ol>' + ''.join('<li><strong>' + escape(row['source_kind'] or 'Source')
        + '</strong><pre>\n' + escape(row['reference']) + '</pre></li>' for row in rows) + '</ol><small>References only; source access and use are not established.</small>'


STYLE = '''
[data-context-repeat] textarea{min-height:100px}.context-row{padding:14px 16px;border:1px solid var(--line);border-radius:10px;margin:12px 0;background:var(--bg)}.context-row label{margin-top:4px}.context-row button{font-size:13px;padding:9px 12px}.wizard-progress{display:flex;flex-wrap:wrap;gap:8px 16px;list-style-position:inside;padding:0;font-size:13px}.wizard-progress li{padding:8px 10px;border:1px solid var(--line);border-radius:8px}.wizard-progress [aria-current=step]{font-weight:700;color:var(--green);background:var(--selected)}[data-wizard-panel]{min-width:0;border:0;padding:0;margin:0}[data-wizard-panel] legend{font-size:23px;font-weight:650;margin-bottom:12px}.wizard-actions{display:flex;flex-wrap:wrap;gap:8px;border-top:1px solid var(--line);margin-top:24px;padding-top:12px}.wizard-review{background:var(--sidebar);padding:18px;border-radius:10px}.wizard-review pre{background:var(--surface)}
'''


SCRIPT = r'''
// Context controls never fetch a reference or put owner text into browser storage.
document.querySelectorAll('[data-context-editor]').forEach((root, widgetIndex) => {
  const seed = JSON.parse(root.querySelector('[data-context-seed]').value);
  const output = root.querySelector('[data-context-output]');
  const text = root.querySelector('[name=text]');
  const core = root.querySelector('[data-core-rows]');
  const sources = root.querySelector('[data-source-rows]');
  const sourceStatus = root.querySelector('[data-source-status]');
  const status = root.querySelector('[data-context-status]');
  function input(tag, value, max, example) {
    const item = document.createElement(tag); item.value = value; item.maxLength = max; item.placeholder=example;
    return item;
  }
  function label(row, title, field) {
    const item = document.createElement('label'); item.textContent = title;
    item.append(field); row.append(item);
  }
  function button(row, title, action) {
    const item = document.createElement('button'); item.type = 'button'; item.className = 'secondary';
    item.textContent = title; item.addEventListener('click', action); row.append(item); return item;
  }
  function changed() { text.dispatchEvent(new Event('change', {bubbles:true})); }
  function sync() {
    const instructions = [...core.querySelectorAll('textarea')].map(field => field.value);
    const refs = [...sources.children].map(row => ({source_kind:row.querySelector('[data-source-label]').value,
      reference:row.querySelector('[data-source-reference]').value})).filter(row => row.source_kind !== '' || row.reference !== '');
    text.value = instructions.join('\n\n');
    output.value = JSON.stringify({core_instructions:instructions, sources:refs});
    root.querySelector('[name=source_kind]').value = '';
    root.querySelector('[name=reference]').value = '';
  }
  function addCore(value='', focus=false) {
    if (core.children.length >= 32) { status.textContent = 'The limit is 32 instructions.'; return; }
    const row = document.createElement('div'); row.className = 'context-row';
    const field = input('textarea', value, 8192, 'Example: Distinguish observations from assumptions, and say when evidence is missing.'); field.required = true;
    label(row, 'Core instruction', field);
    button(row, 'Remove instruction', () => { if(core.children.length===1){status.textContent='Keep at least one instruction.';return;} row.remove();sync();changed(); });
    core.append(row); field.addEventListener('input', sync); sync(); if(focus)field.focus();
  }
  function addSource(value={source_kind:'',reference:''}, focus=false) {
    if (sources.children.length >= 16) { sourceStatus.textContent = 'The limit is 16 reference sources.'; return; }
    const row = document.createElement('div'); row.className = 'context-row';
    const name = input('input', value.source_kind, 128, 'Example: Google Drive project notes'); name.dataset.sourceLabel='';
    const ref = input('input', value.reference, 2048, 'Example: https://drive.google.com/… or C:\\Notes\\project-context.pdf'); ref.dataset.sourceReference=''; ref.required=true;
    label(row, 'Source label', name); label(row, 'Exact source URL or full local file path', ref);
    button(row, 'Remove source', () => {row.remove();sync();changed();});
    sources.append(row); name.addEventListener('input', sync); ref.addEventListener('input', sync);
    sync(); if(focus)name.focus();
  }
  seed.core_instructions.forEach(value => addCore(value)); seed.sources.forEach(value => addSource(value));
  root.querySelector('[data-add-core]').addEventListener('click', () => {addCore('',true);changed();});
  root.querySelector('[data-add-source]').addEventListener('click', () => {addSource(undefined,true);changed();});
  const clearStarting=root.querySelector('[data-clear-starting]');
  if(clearStarting)clearStarting.addEventListener('click',()=>{
    core.replaceChildren();addCore('',true);clearStarting.hidden=true;sync();changed();
    status.textContent='Starting instructions cleared from this unsaved draft. Enter your own instructions. Nothing was saved, approved or sent.';
  });
  root.querySelector('[data-context-fallback]').hidden=true;
  text.required=false; root.querySelector('[data-context-repeat]').hidden=false;
  root.closest('form').addEventListener('submit', sync);
  root.contextSync = sync;
  // Optional starting-point buttons explicitly replace only the unsaved instruction text.
  document.querySelectorAll('.copy-example').forEach(item => item.addEventListener('click', () => {
    if(text.value !== [...core.querySelectorAll('textarea')].map(field=>field.value).join('\n\n')) {
      const replacement=text.value; core.replaceChildren(); addCore(replacement); sync();
    }
  }));
});

document.querySelectorAll('[data-model-discovery]').forEach(root => {
  const select=root.querySelector('[data-model-select]'), refresh=root.querySelector('[data-model-refresh]');
  const status=root.querySelector('[data-model-status]');
  async function load() {
    if(refresh.disabled)return; refresh.disabled=true; status.textContent='Checking local Ollama for downloaded models…';
    const prior=select.value;
    try {
      const url=new URL('/ollama/models',location.href); url.search=location.search;
      const response=await fetch(url, {credentials:'same-origin',cache:'no-store',redirect:'error'});
      const result=await response.json();
      if(!response.ok || result.status!=='AVAILABLE' || !Array.isArray(result.models))throw new Error('unavailable');
      const latest=select.value;
      const options=[new Option('Choose a downloaded local model','')];
      for(const row of result.models) options.push(new Option(row.name,row.name));
      const missing=latest && !result.models.some(row=>row.name===latest);
      if(missing)options.push(new Option(latest+' (saved choice; unavailable)',latest));
      select.replaceChildren(...options);select.value=latest;
      status.textContent=(result.models.length ? result.models.length+' downloaded local model(s) found.' : 'No downloaded local models found. Start or configure Ollama, then refresh.')
        +(missing ? ' The saved choice is unavailable; no replacement was selected.' : '')+' Listing models does not enable delivery.';
    } catch(_) {status.textContent='Could not reach local Ollama. Start it, then refresh. Your choice is unchanged; no model was downloaded or selected.';}
    finally{refresh.disabled=false;}
  }
  refresh.addEventListener('click',load);load();
});

document.querySelectorAll('[data-setup-wizard]').forEach(form => {
  const sourcePanel=form.querySelector('[data-wizard-sources]');
  if(sourcePanel)sourcePanel.append(form.querySelector('[data-source-section]'));
  const panels=[...form.querySelectorAll('[data-wizard-panel]')];
  const steps=[...form.closest('section').querySelectorAll('[data-wizard-step]')];
  const back=form.querySelector('[data-wizard-back]'), next=form.querySelector('[data-wizard-next]');
  const save=form.querySelector('[data-wizard-save]'), status=form.querySelector('[data-wizard-status]');
  let index=0;
  function review() {
    const editor=form.querySelector('[data-context-editor]');editor.contextSync();
    const data=JSON.parse(form.elements.context_fields.value), target=form.querySelector('[data-wizard-review]');target.replaceChildren();
    function line(title,value){const h=document.createElement('h3');h.textContent=title;const p=document.createElement('pre');p.textContent=value;target.append(h,p);}
    line('Core instructions — exact joined text',form.elements.text.value);
    line('Reference sources',data.sources.map((row,i)=>(i+1)+'. '+(row.source_kind||'Source')+'\n'+row.reference).join('\n\n')||'None assigned');
    line('Local model',form.elements.model_path && form.elements.model_path.value
      ? form.elements.model_path.value+'\nFile or folder selected; runtime connection required. Delivery remains off.'
      : form.elements.model.value||'Not selected — delivery remains off');
    const timing=['cadence','interval_value','interval_unit','time','timezone','once_at','hourly_every','hourly_start','hourly_minute']
      .filter(key=>form.elements[key] && form.elements[key].value).map(key=>key+': '+form.elements[key].value).join('\n');
    line('Timing suggestion — still requires approval',timing||'Choose timing later');
  }
  function show(){panels.forEach((p,i)=>p.hidden=i!==index);steps.forEach((s,i)=>{if(i===index)s.setAttribute('aria-current','step');else s.removeAttribute('aria-current');});back.hidden=index===0;next.hidden=index===panels.length-1;save.hidden=index!==panels.length-1;status.textContent='Step '+(index+1)+' of '+panels.length+'. Nothing is approved or enabled.';if(index===panels.length-1)review();panels[index].querySelector('legend').focus();}
  next.addEventListener('click',()=>{const invalid=[...panels[index].querySelectorAll('input,textarea,select')].find(field=>!field.checkValidity());if(invalid){invalid.reportValidity();return;}index++;show();});
  back.addEventListener('click',()=>{index--;show();});
  // A submit at an earlier stage only advances; it never saves hidden later defaults.
  form.addEventListener('submit',event=>{if(index!==panels.length-1){event.preventDefault();next.click();return;}const invalid=panels.flatMap(panel=>[...panel.querySelectorAll('input,textarea,select')]).find(field=>!field.checkValidity());if(invalid){event.preventDefault();index=panels.indexOf(invalid.closest('[data-wizard-panel]'));show();invalid.reportValidity();}});
  form.noValidate=true;form.querySelector('[data-wizard-actions]').hidden=false;show();
});

document.querySelectorAll('[data-model-file-picker]').forEach(root => {
  const field=root.querySelector('[name=model_path]'), status=root.querySelector('[data-model-file-status]');
  const result=root.querySelector('[data-model-file-result]'), buttons=[...root.querySelectorAll('button')];
  async function inspect(browse) {
    if(buttons.some(button=>button.disabled))return;
    buttons.forEach(button=>button.disabled=true);result.textContent='';
    status.textContent=browse?'Choose a file in the Windows dialog. Cancel keeps your previous choice.':'Checking this local location…';
    try {
      const form=root.closest('form'), body=new URLSearchParams();
      body.set('csrf',form.elements.csrf.value);
      if(!browse)body.set('model_path',field.value);
      const url=new URL(browse?'/models/browse':'/models/inspect',location.href);url.search=location.search;
      const response=await fetch(url,{method:'POST',body,credentials:'same-origin',cache:'no-store',redirect:'error'});
      if(!response.ok)throw new Error('unavailable');
      const info=await response.json();
      if(info.status==='CANCELED'){status.textContent='File selection canceled. Your choice is unchanged. Nothing was saved.';return;}
      if(info.status!=='RUNTIME_REQUIRED' || typeof info.path!=='string')throw new Error('invalid');
      if(browse){field.value=info.path;field.dispatchEvent(new Event('change',{bubbles:true}));}
      status.textContent='Local '+info.kind+' found. A compatible runtime connection is required; delivery remains off for this selection.';
      result.textContent=info.path+' — '+info.format+(info.kind==='file'?' ('+info.size_bytes+' bytes)':'')+'. Contents were not read or loaded. Nothing was saved.';
    }catch(_){status.textContent='Could not check or select this location. Use an existing full local file or folder path. Your input is unchanged; nothing was saved or loaded.';}
    finally{buttons.forEach(button=>button.disabled=false);}
  }
  root.querySelector('[data-model-file-browse]').addEventListener('click',()=>inspect(true));
  root.querySelector('[data-model-file-check]').addEventListener('click',()=>inspect(false));
  field.addEventListener('input',()=>{result.textContent='';status.textContent='Location changed. Check it before saving. Selecting a file does not connect a runtime or enable delivery.';});
});

// Examples guide entry without becoming field values or approved content.
document.querySelectorAll('input[type=text],input:not([type]),textarea').forEach(field=>{
  if(field.placeholder || field.hidden || field.closest('[hidden]'))return;
  const examples={title:'Example: Context check',purpose:'Example: Check current decisions before answering',
    feedback_request:'Example: Say what changed and cite the source you used',
    source_kind:'Example: Current project notes',reference:'Example: C:\\Notes\\project-context.md',
    interval_value:'Example: 2',interval_unit:'Example: hours',time:'Example: 09:30',
    once_at:'Example: 2026-12-01T09:30:00-08:00'};
  field.placeholder=examples[field.name]||'Enter your own value';
});
'''
