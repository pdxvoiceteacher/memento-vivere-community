"""Read-only local runtime discovery, independent of approval and delivery.

The editor's existing loopback/origin middleware guards the GET handler. Neither
rendering the selector nor listing names writes custody, starts Ollama, loads a
model, performs inference, downloads a model or changes an enabled connection.
"""
import asyncio
from html import escape

from starlette.responses import JSONResponse


def model_select(value, name='model', label='Local model', id_prefix='model'):
    """Render an unselected catalog control, preserving the saved exact choice.

    JavaScript may refresh options, but must preserve this value even when absent
    from a later catalog. A failed/empty refresh must not select a substitute.
    """
    if any(type(part) is not str for part in (value, name, label, id_prefix)):
        raise ValueError('MODEL_SELECTOR_TEXT_REQUIRED')
    control_id = id_prefix + '-select'
    status_id = id_prefix + '-status'
    selected = ''
    if value:
        selected = ('<option value="' + escape(value, quote=True) + '" selected>'
                    + escape(value) + ' (saved choice; refresh to check availability)</option>')
    return ('<div class="model-discovery" data-model-discovery>'
        + '<label for="' + escape(control_id, quote=True) + '">' + escape(label) + '</label>'
        + '<select name="' + escape(name, quote=True) + '" id="' + escape(control_id, quote=True)
        + '" required data-model-select aria-describedby="' + escape(status_id, quote=True) + '">'
        + '<option value=""' + ('' if value else ' selected') + '>Choose a downloaded local model</option>'
        + selected + '</select><button type="button" class="secondary" data-model-refresh>Refresh models</button>'
        + '<small id="' + escape(status_id, quote=True) + '" data-model-status role="status" aria-live="polite">'
        + 'Refresh to list models in local Ollama. Choosing a name does not enable delivery.</small></div>')


async def models(editor, request):
    """List from the existing fixed loopback transport, without a state write."""
    headers = {'Cache-Control': 'no-store'}
    if editor.owner_bound:
        return JSONResponse({'status': 'UNAVAILABLE', 'models': [],
            'message': 'Local model discovery requires the local workspace.'}, status_code=403, headers=headers)
    try:
        found = await asyncio.to_thread(editor.ollama.transport.catalog)
    except Exception:
        # Raw backend exceptions and replies may contain private metadata.
        return JSONResponse({'status': 'UNAVAILABLE', 'models': [],
            'message': 'Could not list local models. Start local Ollama, then refresh. Nothing was changed.'},
            status_code=503, headers=headers)
    result = {'status': 'AVAILABLE', 'models': found}
    if not found:
        result['message'] = 'No downloaded local models were found in Ollama. Nothing was changed.'
    return JSONResponse(result, headers=headers)
