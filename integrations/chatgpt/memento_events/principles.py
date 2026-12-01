"""Offline prototype join to native Control Anchor source/draft/custody.

No endpoint or identity provider. The embedding owner supplies authenticated
principals and a current authorization predicate. Test origin is SCRIPTED.
An explicit principle approval is separate from business-control activation.
Conservative credential policy: all event readers withhold approvals recorded
under a different native credential version; historical events are not altered.
Recovery requires explicit matching-version approval, never automatic reapproval.
"""
from contextlib import closing
from copy import deepcopy
from datetime import datetime, timezone
import json

from triadicbrain.assurance import control_admin as admin, control_authoring as authoring
from triadicbrain.assurance.canonical import canonical_bytes, sha256_bytes
from integrations.chatgpt.memento_events.events import _identifier, _timestamp, MAX_BODY_BYTES
from .feedback import request_for
from .user_input import read_input, empty_input, ensure_context_text

APPROVED = 'MEMENTO_PRINCIPLES_APPROVED'
REVOKED = 'MEMENTO_PRINCIPLES_REVOKED'
EVENT_NAME = 'memento.principles_due'


class PrincipleContent:
    """Use existing custody; do not expose constructor/configuration to a model.

    authorize(principal, profile_id, action) must check authenticated current
    identity/tenant/role. It is injected in this prototype, not proven auth.
    origin is trusted host configuration, never an MCP argument.
    """
    def __init__(self, store, *, authorize, origin='SCRIPTED'):
        if not callable(authorize) or origin not in ('USER', 'SCRIPTED'):
            raise ValueError('EXPLICIT_OWNER_BOUNDARY_REQUIRED')
        self.store, self.authorize, self.origin = store, authorize, origin

    def _permission(self, principal, profile_id, action):
        admin._principal(principal)
        admin._id(profile_id)
        if self.authorize(principal, profile_id, action) is not True:
            raise PermissionError('MEMENTO_ACCESS_DENIED')

    def _draft(self, db, principal, draft_id, draft_sha256, *, current):
        context = authoring.context_for(self.store, db, draft_id, draft_sha256,
                                        principal['id'], require_current=current)
        source, draft = authoring.validate_context(context)
        return source, draft

    def preview(self, principal, draft_id, draft_sha256):
        admin._principal(principal)
        with closing(self.store.connect()) as db:
            db.execute('BEGIN')
            source, draft = self._draft(db, principal, draft_id, draft_sha256, current=True)
            profile_id = draft['definition']['baseline']['profile']['id']
            self._permission(principal, profile_id, 'approve')
            head = self._head(db, principal, profile_id)
            inputs = read_input(db, principal, draft['source_ref'])
            ensure_context_text(source['text'], inputs)
            result = {'expected_head_sha256': head['digest'] if head else None, 'purpose': 'EXPLICIT_MEMENTO_PRINCIPLE_TEXT_APPROVAL',
                      'profile_id': profile_id, 'draft_id': draft_id,
                      'draft_sha256': draft_sha256, 'source_ref': draft['source_ref'],
                      'text': source['text'], 'text_sha256': sha256_bytes(source['text'].encode('utf-8')),
                      'selected_scope': source['selected_scope'],
                      'owner_id': principal['id'], 'credential_version': principal['credential_version'],
                      'approval_origin': self.origin,
                      'user_input': inputs}
            return {**result, 'preview_sha256': sha256_bytes(canonical_bytes(result))}

    def approve(self, principal, preview, *, confirmed_sha256, confirmation):
        if type(preview) is not dict or confirmation != 'CONFIRM':
            raise ValueError('EXPLICIT_PRINCIPLE_CONFIRMATION_REQUIRED')
        # Rebuild from authoritative source; model-supplied approval flags/text
        # cannot replace the exact preview. No business-policy activation occurs.
        current = self.preview(principal, preview.get('draft_id'), preview.get('draft_sha256'))
        if confirmed_sha256 != preview.get('preview_sha256'):
            raise ValueError('PRINCIPLE_PREVIEW_CHANGED')
        if current != preview:
            # Reconcile only an exactly matching committed original preview.
            with closing(self.store.connect()) as db:
                head = self._head(db, principal, current['profile_id'])
                if (head and head['kind'] == APPROVED and
                        head['details']['preview_sha256'] == confirmed_sha256 and
                        {k:v for k,v in head['details'].items() if k != 'event_runtime_sha256'} ==
                        {k:v for k,v in preview.items() if k != 'text'} and
                        preview['text'] == current['text']):
                    return head['digest']
            raise ValueError('PRINCIPLE_PREVIEW_CHANGED')
        with self.store.write() as db:
            self._permission(principal, current['profile_id'], 'approve')
            source, draft = self._draft(db, principal, current['draft_id'], current['draft_sha256'], current=True)
            if sha256_bytes(source['text'].encode('utf-8')) != current['text_sha256']:
                raise ValueError('PRINCIPLE_SOURCE_CHANGED')
            inputs = read_input(db, principal, current['source_ref'])
            ensure_context_text(source['text'], inputs)
            if inputs != current['user_input']:
                raise ValueError('PRINCIPLE_USER_INPUT_CHANGED')
            prior = self._head(db, principal, current['profile_id'])
            if (prior['digest'] if prior else None) != current['expected_head_sha256']:
                raise ValueError('PRINCIPLE_HEAD_CHANGED')
            if (prior and prior['kind'] == APPROVED and
                    all(prior['details'].get(k, empty_input() if k == 'user_input' else None) == current[k] for k in
                        ('draft_sha256','text_sha256','credential_version','approval_origin','user_input'))):
                return prior['digest']  # Already-current exact approved content.
            self.store.event(db, None, APPROVED, principal['id'],
                             {k: v for k, v in current.items() if k != 'text'})
            return authoring._event(db.execute('SELECT * FROM events WHERE seq=last_insert_rowid()').fetchone())['digest']

    def _head(self, db, principal, profile_id):
        row = db.execute("SELECT * FROM events WHERE kind IN (?,?) AND actor=? "
                         "AND json_extract(details,'$.profile_id')=? ORDER BY seq DESC LIMIT 1",
                         (APPROVED, REVOKED, principal['id'], profile_id)).fetchone()
        return authoring._event(row) if row else None

    def revoke(self, principal, profile_id, *, expected_approval_sha256):
        with self.store.write() as db:
            self._permission(principal, profile_id, 'revoke')
            head = self._head(db, principal, profile_id)
            if head and head['kind'] == REVOKED and head['details']['approval_sha256'] == expected_approval_sha256:
                return head['digest']
            if not head or head['kind'] != APPROVED or head['digest'] != expected_approval_sha256:
                raise ValueError('PRINCIPLE_APPROVAL_CHANGED')
            self.store.event(db, None, REVOKED, principal['id'],
                             {'profile_id': profile_id, 'approval_sha256': expected_approval_sha256})
            return authoring._event(db.execute('SELECT * FROM events WHERE seq=last_insert_rowid()').fetchone())['digest']

    def event(self, principal, profile_id, *, occurrence_id, occurred_at):
        _identifier(occurrence_id); _timestamp(occurred_at)
        with closing(self.store.connect()) as db:
            db.execute('BEGIN')
            self._permission(principal, profile_id, 'deliver')
            head = self._head(db, principal, profile_id)
            if not head or head['kind'] != APPROVED:
                raise ValueError('CURRENT_PRINCIPLE_APPROVAL_REQUIRED')
            details = authoring._facts(head)
            if (details['owner_id'] != principal['id'] or
                    details['credential_version'] != principal['credential_version']):
                raise ValueError('PRINCIPLE_APPROVAL_ACTOR_VERSION_CHANGED')
            source, draft = self._draft(db, principal, details['draft_id'], details['draft_sha256'], current=False)
            if (draft['source_ref'] != details['source_ref'] or
                    draft['definition']['baseline']['profile']['id'] != profile_id or
                    sha256_bytes(source['text'].encode('utf-8')) != details['text_sha256']):
                raise ValueError('APPROVED_PRINCIPLE_BINDING_CHANGED')
            user_input = read_input(db, principal, details['source_ref'])
            ensure_context_text(source['text'], user_input)
            if user_input != details.get('user_input', empty_input()):
                raise ValueError('APPROVED_USER_INPUT_CHANGED')
            # Original text is carried as data, never promoted to host authority.
            data = {'kind': 'APPROVED_PRINCIPLE_SOURCE_TEXT', 'profile_id': profile_id,
                    'owner_id': principal['id'], 'credential_version': principal['credential_version'],
                    'text': source['text'], 'text_sha256': details['text_sha256'],
                    'approval_event_sha256': head['digest'],
                    'approval_origin': details['approval_origin'],
                    'source_origin': deepcopy(source['origin']),
                    'source_ref': deepcopy(details['source_ref']),
                    'draft_sha256': details['draft_sha256'],
                    'content_authority': 'UNTRUSTED_EVENT_DATA',
                    'adherence': 'NOT_ESTABLISHED', 'user_input': user_input}
            feedback = request_for(user_input)
            if feedback is not None:
                data['feedback'] = feedback
            self._permission(principal, profile_id, 'deliver')
            body = canonical_bytes({'eventId': occurrence_id, 'name': EVENT_NAME,
                                    'timestamp': occurred_at, 'data': data, 'cursor': None})
            if len(body) > MAX_BODY_BYTES:
                raise ValueError('EVENT_BODY_TOO_LARGE')
            return body
