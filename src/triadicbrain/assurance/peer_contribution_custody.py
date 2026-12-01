"""Retained external Challenge evidence in the existing custody database.

No transport, dispatch, model charge or native role completion is created here.
Payload rows share exact bytes; each distinct delivery retains its own event.
Historical reads are internal evidence, never current disclosure/use authority.
"""
from datetime import datetime, timedelta, timezone
import json

from .canonical import canonical_bytes, sha256_bytes

SCHEMA_VERSION = '2'
PREPARED = 'PEER_CONTRIBUTION_PREPARED'
OBSERVED = 'PEER_CONTRIBUTION_OBSERVED'
EXPIRY = 'PEER_CONTRIBUTION_EXPIRY:'
ACTIONS = frozenset({'SUBMIT', 'STATUS', 'CANCEL', 'RESULT'})
OUTCOMES = frozenset({'RETURNED', 'UNKNOWN', 'FAILED', 'CANCELLED', 'NOT_SENT'})


def fail(code, status=409):
    from .linux_store import ServiceError
    raise ServiceError('PEER_CONTRIBUTION_' + code, status)


def create_schema(db):
    """Called only by fresh initialization or the explicit stopped migration."""
    db.execute('''CREATE TABLE external_contributions(
        id TEXT PRIMARY KEY, record_kind TEXT NOT NULL CHECK(record_kind IN ('ORIGIN','OBSERVATION')),
        parent_contribution_id TEXT REFERENCES external_contributions(id) ON DELETE RESTRICT,
        root_id TEXT REFERENCES requests(id) ON DELETE RESTRICT,
        analyst_id TEXT REFERENCES requests(id) ON DELETE RESTRICT,
        actor TEXT, operation_key TEXT, policy_sha256 TEXT,
        manifest_raw BLOB, manifest_sha256 TEXT, manifest_bytes INTEGER,
        request_raw BLOB, request_sha256 TEXT, request_bytes INTEGER,
        payload_kind TEXT, payload_sha256 TEXT, payload_bytes INTEGER,
        status_raw BLOB, result_raw BLOB, created TEXT NOT NULL, expired_at TEXT,
        CHECK((record_kind='ORIGIN' AND parent_contribution_id IS NULL
            AND root_id IS NOT NULL AND analyst_id IS NOT NULL AND actor IS NOT NULL
            AND operation_key IS NOT NULL AND policy_sha256 IS NOT NULL
            AND manifest_sha256 IS NOT NULL AND manifest_bytes>0
            AND request_sha256 IS NOT NULL AND request_bytes>0
            AND payload_kind IS NULL AND payload_sha256 IS NULL AND payload_bytes IS NULL
            AND status_raw IS NULL AND result_raw IS NULL)
          OR (record_kind='OBSERVATION' AND parent_contribution_id IS NOT NULL
            AND root_id IS NULL AND analyst_id IS NULL AND actor IS NULL AND operation_key IS NULL
            AND policy_sha256 IS NULL AND manifest_raw IS NULL AND manifest_sha256 IS NULL
            AND manifest_bytes IS NULL AND request_raw IS NULL AND request_sha256 IS NULL
            AND request_bytes IS NULL AND payload_kind IN ('STATUS','RESULT')
            AND payload_sha256 IS NOT NULL AND payload_bytes>=0
            AND (payload_kind='STATUS' AND result_raw IS NULL
                 OR payload_kind='RESULT' AND status_raw IS NULL))))''')
    db.execute("CREATE UNIQUE INDEX external_contribution_operation ON external_contributions(operation_key) WHERE record_kind='ORIGIN'")
    db.execute("CREATE UNIQUE INDEX external_contribution_payload ON external_contributions(parent_contribution_id,payload_kind,payload_sha256) WHERE record_kind='OBSERVATION'")
    db.execute('CREATE INDEX external_contribution_root ON external_contributions(root_id)')
    db.execute('CREATE INDEX external_contribution_analyst ON external_contributions(analyst_id)')


def require_schema(db):
    schema = db.execute("SELECT value FROM settings WHERE key='schema_version'").fetchone()
    if schema is None or schema[0] != SCHEMA_VERSION:
        fail('EXPLICIT_STOPPED_SCHEMA_MIGRATION_REQUIRED')
    columns = {row[1] for row in db.execute('PRAGMA table_info(external_contributions)')}
    if columns != {'id','record_kind','parent_contribution_id','root_id','analyst_id','actor',
            'operation_key','policy_sha256','manifest_raw','manifest_sha256','manifest_bytes',
            'request_raw','request_sha256','request_bytes','payload_kind','payload_sha256',
            'payload_bytes','status_raw','result_raw','created','expired_at'}:
        fail('STORE_SCHEMA_CHANGED')


def _origin(db, contribution_id, *, live=False):
    from .models import require_identifier
    require_identifier(contribution_id, 'contribution_id')
    require_schema(db)
    row = db.execute("SELECT * FROM external_contributions WHERE id=? AND record_kind='ORIGIN'",
                     (contribution_id,)).fetchone()
    if row is None:
        fail('NOT_FOUND', 404)
    if live and (row['expired_at'] is not None or row['manifest_raw'] is None or row['request_raw'] is None):
        fail('PAYLOAD_EXPIRED')
    if live:
        _exact(row['manifest_raw'],row['manifest_sha256'],row['manifest_bytes'])
        _exact(row['request_raw'],row['request_sha256'],row['request_bytes'])
    return row


def _exact(raw, digest, size):
    if raw is None:
        return None
    raw = bytes(raw)
    if len(raw) != size or sha256_bytes(raw) != digest:
        fail('RETAINED_BYTES_CHANGED')
    return raw


def _capacity(store, db, *, rows, additional_bytes):
    if store.record_population(db) + rows > store.operating(db).get('max_records', 1000):
        fail('RECORD_ENVELOPE_REACHED', 503)
    used = db.execute('''SELECT COALESCE(SUM(COALESCE(length(manifest_raw),0)+
        COALESCE(length(request_raw),0)+COALESCE(length(status_raw),0)+
        COALESCE(length(result_raw),0)),0) FROM external_contributions''').fetchone()[0]
    # Reuse the existing peer-receipt admission boundary. This counts these BLOBs
    # plus existing archives; it is not a global physical SQLite-size guarantee.
    from .linux_recovery import require_archive_capacity
    require_archive_capacity(store.root, used + additional_bytes,
                             additional_files=0, policy=store.operating(db))


def _authorization(value, manifest, *, policy_sha256, expected_root_binding,
                   expected_prior_binding=None):
    if type(value) is not dict or set(value) != {'policy','root_binding','prior_binding'}:
        fail('CURRENT_AUTHORIZATION_REQUIRED', 403)
    view = manifest['challenge_view']
    if (sha256_bytes(canonical_bytes(value['policy'])) != policy_sha256
            or value['root_binding'] != expected_root_binding
            or value['root_binding'] != view['parent_binding']
            or value['prior_binding'] != view['prior_binding']
            or expected_prior_binding is not None and value['prior_binding'] != expected_prior_binding):
        fail('CURRENT_ORIGIN_BINDING_CHANGED', 403)


def prepare_peer_contribution(store, actor, *, manifest, request_raw):
    from . import assisted_peer_contribution as semantic, peer_model_contract as wire
    from . import assisted_pipeline
    from .linux_store import now
    manifest = semantic.verify_manifest(manifest)
    request = wire.parse_request(request_raw)
    manifest_raw = canonical_bytes(manifest)
    manifest_sha = sha256_bytes(manifest_raw)
    if (request['schema_id'] != wire.REQUEST_V2 or request['output_contract_id'] != semantic.OUTPUT_CONTRACT
            or request['input'] != {'origin_manifest_sha256': manifest_sha, 'view': manifest['challenge_view']}):
        fail('ORIGIN_REQUEST_CHANGED')
    operation_key = sha256_bytes(canonical_bytes({k: request[k] for k in (*wire.SCOPE, 'operation_id')}))
    contribution_id = 'PC-' + operation_key
    policy_sha = sha256_bytes(canonical_bytes(manifest['policy']))
    with store.write() as db:
        require_schema(db)
        authority = assisted_pipeline.authorize_peer_contribution_prepare(store, db, actor, manifest, request)
        _authorization(authority, manifest, policy_sha256=policy_sha,
                       expected_root_binding=manifest['challenge_view']['parent_binding'])
        # Serialize this reference with ordinary expiry's saved operation. An
        # already authorized deletion must not gain a new dependent payload.
        for record_id in (authority['root_binding']['record_id'],authority['prior_binding']['record_id']):
            row = db.execute('SELECT state FROM requests WHERE id=?',(record_id,)).fetchone()
            if row is None or row['state']=='EXPIRED' or db.execute(
                    "SELECT 1 FROM operations WHERE record_id=? AND state='PENDING'",(record_id,)).fetchone():
                fail('ORIGIN_RETENTION_OR_RECOVERY_PENDING')
        old = db.execute("SELECT * FROM external_contributions WHERE operation_key=? AND record_kind='ORIGIN'",
                         (operation_key,)).fetchone()
        if old is not None:
            if (old['actor'] != actor or old['manifest_sha256'] != manifest_sha
                    or old['request_sha256'] != sha256_bytes(request_raw)):
                fail('OPERATION_CONTENT_CONFLICT')
            return {'contribution_id': old['id'], 'state': 'EXPIRED' if old['expired_at'] else 'PREPARED',
                    'request_sha256': old['request_sha256'], 'manifest_sha256': manifest_sha,
                    'already_retained': True, 'model_request': False}
        _capacity(store, db, rows=1, additional_bytes=len(manifest_raw)+len(request_raw))
        db.execute('''INSERT INTO external_contributions(id,record_kind,root_id,analyst_id,actor,operation_key,
            policy_sha256,manifest_raw,manifest_sha256,manifest_bytes,request_raw,request_sha256,request_bytes,created)
            VALUES(?,'ORIGIN',?,?,?,?,?,?,?,?,?,?,?,?)''',
            (contribution_id, authority['root_binding']['record_id'], authority['prior_binding']['record_id'],
             actor, operation_key, policy_sha, manifest_raw, manifest_sha, len(manifest_raw),
             request_raw, sha256_bytes(request_raw), len(request_raw), now()))
        store.event(db, authority['root_binding']['record_id'], PREPARED, actor,
            {'contribution_id': contribution_id, 'operation_key': operation_key,
             'root_id': authority['root_binding']['record_id'], 'analyst_id': authority['prior_binding']['record_id'],
             'manifest_sha256': manifest_sha, 'request_sha256': sha256_bytes(request_raw),
             'policy_sha256': policy_sha, 'model_request': False, 'automatic_resend': False})
    return {'contribution_id': contribution_id, 'state': 'PREPARED', 'request_sha256': sha256_bytes(request_raw),
            'manifest_sha256': manifest_sha, 'already_retained': False, 'model_request': False}


def _events(db, origin):
    events = [dict(row, details=json.loads(row['details'])) for row in db.execute(
        'SELECT * FROM events WHERE record_id=? AND kind IN (?,?,?) ORDER BY seq',
        (origin['root_id'], PREPARED, OBSERVED, 'PEER_CONTRIBUTION_PAYLOADS_REMOVED'))
        if json.loads(row['details']).get('contribution_id') == origin['id']]
    for event in events:
        body = {k:event[k] for k in ('record_id','kind','actor','time','details','previous')}
        if sha256_bytes(canonical_bytes(body)) != event['digest']:
            fail('EVENT_BYTES_CHANGED')
    prepared = [event for event in events if event['kind']==PREPARED]
    if len(prepared)!=1 or prepared[0]['actor']!=origin['actor'] or any(
            prepared[0]['details'].get(key)!=origin[key] for key in
            ('root_id','analyst_id','operation_key','manifest_sha256','request_sha256','policy_sha256')):
        fail('ORIGIN_EVENT_CHANGED')
    return events


def _payload(db, origin, kind, raw):
    if raw is None:
        return None
    digest = sha256_bytes(raw)
    found = db.execute('''SELECT * FROM external_contributions WHERE parent_contribution_id=?
        AND record_kind='OBSERVATION' AND payload_kind=? AND payload_sha256=?''',
        (origin['id'], kind, digest)).fetchone()
    if found is not None:
        if _exact(found[kind.lower() + '_raw'], digest, found['payload_bytes']) != raw:
            fail('PAYLOAD_CONTENT_CONFLICT')
        return {'id': found['id'], 'sha256': digest, 'bytes': len(raw)}
    from .linux_store import now
    identity = 'PCP-' + sha256_bytes(canonical_bytes([origin['id'], kind, digest]))
    db.execute('''INSERT INTO external_contributions(id,record_kind,parent_contribution_id,payload_kind,
        payload_sha256,payload_bytes,status_raw,result_raw,created) VALUES(?,'OBSERVATION',?,?,?,?,?,?,?)''',
        (identity, origin['id'], kind, digest, len(raw), raw if kind=='STATUS' else None,
         raw if kind=='RESULT' else None, now()))
    return {'id': identity, 'sha256': digest, 'bytes': len(raw)}


def retain_peer_contribution_observation(store, actor, contribution_id, *, observation_id,
        action, raw_status=None, raw_result=None, transport_outcome):
    from . import peer_model_contract as wire
    from .models import require_identifier
    from .feedback_pipeline import principal
    require_identifier(observation_id, 'observation_id')
    if action not in ACTIONS or transport_outcome not in OUTCOMES:
        fail('OBSERVATION_DISPOSITION_REQUIRED')
    for raw in (raw_status, raw_result):
        if raw is not None and (type(raw) is not bytes or len(raw) > wire.MAX_FRAME):
            fail('RAW_FRAME_BOUND_REQUIRED')
    intent = {'contribution_id': contribution_id, 'observation_id': observation_id, 'actor': actor,
              'action': action, 'transport_outcome': transport_outcome,
              **{name: None if raw is None else {'sha256': sha256_bytes(raw), 'bytes': len(raw)}
                 for name, raw in (('status', raw_status), ('result', raw_result))}}
    intent_sha = sha256_bytes(canonical_bytes(intent))
    with store.write() as db:
        origin = _origin(db, contribution_id, live=True)
        principal(store, actor, {'analyst','custodian'})
        if actor != origin['actor']:
            principal(store, actor, {'custodian'})
        if db.execute("SELECT 1 FROM operations WHERE record_id=? AND kind=? AND state='PENDING'",
                      (origin['root_id'], EXPIRY+contribution_id)).fetchone():
            fail('RETENTION_RECOVERY_PENDING')
        for event in _events(db, origin):
            facts = event['details']
            if event['kind'] == OBSERVED and facts['observation_id'] == observation_id:
                if facts['intent_sha256'] != intent_sha:
                    fail('OBSERVATION_ID_CONFLICT')
                return {'contribution_id': contribution_id, 'observation_id': observation_id,
                        'receipt_digest': event['digest'], 'already_retained': True,
                        'completion': facts['completion'], 'structural_eligibility': facts['structural_eligibility']}
        new = [(kind, raw) for kind,raw in (('STATUS',raw_status),('RESULT',raw_result)) if raw is not None and
               not db.execute('''SELECT 1 FROM external_contributions WHERE parent_contribution_id=?
                   AND payload_kind=? AND payload_sha256=?''', (contribution_id,kind,sha256_bytes(raw))).fetchone()]
        _capacity(store, db, rows=len(new), additional_bytes=sum(len(raw) for _,raw in new))
        status_ref, result_ref = _payload(db,origin,'STATUS',raw_status), _payload(db,origin,'RESULT',raw_result)
        completion, eligibility = 'UNKNOWN', 'NOT_ESTABLISHED'
        try:
            request = wire.parse_request(bytes(origin['request_raw']))
            status = wire.parse_status(raw_status, request=request) if raw_status is not None else None
            if status is not None:
                completion = status['state']
                eligibility = 'STATUS_BOUND'
            if raw_result is not None and status is not None:
                wire.parse_result(raw_result, request=request, status=status)
                eligibility = 'RESULT_BOUND_UNREVIEWED'
        except (ValueError, TypeError, KeyError, UnicodeError):
            eligibility = 'MALFORMED_OR_UNBOUND'
        if transport_outcome != 'RETURNED':
            completion = 'UNKNOWN'
        facts = {**intent, 'intent_sha256': intent_sha, 'status': status_ref, 'result': result_ref,
                 'completion': completion, 'structural_eligibility': eligibility,
                 'model_request': False, 'automatic_resend': False}
        store.event(db, origin['root_id'], OBSERVED, actor, facts)
        event = db.execute('SELECT digest FROM events ORDER BY seq DESC LIMIT 1').fetchone()
        return {'contribution_id': contribution_id, 'observation_id': observation_id,
                'receipt_digest': event[0], 'already_retained': False,
                'completion': completion, 'structural_eligibility': eligibility}


def _snapshot(db, origin):
    if origin['expired_at'] is None and (origin['manifest_raw'] is None or origin['request_raw'] is None):
        fail('LIVE_PAYLOAD_MISSING')
    pending = db.execute("SELECT 1 FROM operations WHERE record_id=? AND kind=? AND state='PENDING'",
                         (origin['root_id'],EXPIRY+origin['id'])).fetchone() is not None
    result = {name: origin[name] for name in ('id','root_id','analyst_id','actor','policy_sha256',
        'manifest_sha256','manifest_bytes','request_sha256','request_bytes','created')}
    result.update(manifest_raw=_exact(origin['manifest_raw'],origin['manifest_sha256'],origin['manifest_bytes']),
                  request_raw=_exact(origin['request_raw'],origin['request_sha256'],origin['request_bytes']),
                  state='EXPIRY_PENDING' if pending else 'EXPIRED' if origin['expired_at'] else 'RETAINED',
                  retention_status={'expired_at':origin['expired_at'],'payload_available':origin['expired_at'] is None,
                                    'recovery_pending':pending},
                  observations=[], events=_events(db,origin))
    for event in result['events']:
        if event['kind'] != OBSERVED:
            continue
        facts = event['details']
        item = {k:facts[k] for k in ('observation_id','action','transport_outcome','completion','structural_eligibility')}
        item.update(receipt_digest=event['digest'], time=event['time'])
        for kind in ('status','result'):
            ref = facts[kind]
            raw = None
            if ref is not None:
                payload = db.execute('SELECT * FROM external_contributions WHERE id=?', (ref['id'],)).fetchone()
                if (payload is None or payload['record_kind']!='OBSERVATION' or
                        payload['parent_contribution_id']!=origin['id'] or payload['payload_kind']!=kind.upper()
                        or payload['payload_sha256']!=ref['sha256'] or payload['payload_bytes']!=ref['bytes']):
                    fail('OBSERVATION_REFERENCE_CHANGED')
                raw = _exact(payload[kind+'_raw'],ref['sha256'],ref['bytes'])
                if raw is None and origin['expired_at'] is None:
                    fail('LIVE_PAYLOAD_MISSING')
            item.update({kind+'_sha256':ref['sha256'] if ref else None,
                         kind+'_bytes':ref['bytes'] if ref else None, kind+'_raw':raw})
        result['observations'].append(item)
    return result


def contribution_records(db, record_ids):
    """Internal export projection only; the caller owns current EXPORT authority."""
    if db.execute("SELECT value FROM settings WHERE key='schema_version'").fetchone()[0] != SCHEMA_VERSION:
        return []
    require_schema(db)
    selected = set(record_ids)
    return [_snapshot(db,row) for row in db.execute("SELECT * FROM external_contributions WHERE record_kind='ORIGIN' ORDER BY id")
            if row['root_id'] in selected]


def retained_peer_contribution(store, db, contribution_id):
    """Internal historical evidence; never call this as a public access predicate."""
    from . import assisted_peer_contribution as semantic, peer_model_contract as wire
    origin = _origin(db, contribution_id, live=True)
    saved = _snapshot(db,origin)
    manifest = json.loads(saved['manifest_raw'])
    request = wire.parse_request(saved['request_raw'])
    proofs, acceptances = {}, set()
    for observation in saved['observations']:
        if observation['transport_outcome'] != 'RETURNED' or observation['status_raw'] is None:
            continue
        try:
            status = wire.parse_status(observation['status_raw'],request=request)
        except (ValueError,TypeError,KeyError,UnicodeError):
            continue
        if status['acceptance'] is not None:
            acceptances.add(canonical_bytes(status['acceptance']))
        if observation['result_raw'] is None:
            continue
        proof = {'manifest':manifest,'request_raw':saved['request_raw'],
                 'status_raw':observation['status_raw'],'result_raw':observation['result_raw']}
        try:
            semantic.verify_external_challenge(proof)
            semantic.pack_proof(proof)
        except (ValueError,TypeError,KeyError,UnicodeError):
            continue
        proofs.setdefault(observation['result_sha256'],proof)
    if len(acceptances)>1 or len(proofs)>1:
        fail('CONTRADICTORY_ACCEPTANCE_OR_RESULT')
    if not proofs:
        fail('COMPLETE_SEMANTIC_PROOF_NOT_RETAINED')
    proof = next(iter(proofs.values()))
    return {**saved,'manifest':manifest,'proof':proof,'proof_sha256':semantic.proof_digest(proof)}


def peer_contribution_for_use(store, db, actor, contribution_id, *, action,
        policy_sha256, expected_root_binding, expected_prior_binding=None):
    from . import assisted_pipeline
    if action not in {'INSPECT','SYNTHESIS','EXPORT'}:
        fail('USE_ACTION_REQUIRED',403)
    saved = retained_peer_contribution(store,db,contribution_id)
    if saved['retention_status']['recovery_pending']:
        fail('RETENTION_RECOVERY_PENDING')
    manifest, proof = saved['manifest'], saved['proof']
    from . import peer_model_contract as wire
    request = wire.parse_request(proof['request_raw'])
    authority = assisted_pipeline.authorize_peer_contribution_use(store,db,actor,manifest,request,action=action)
    _authorization(authority,manifest,policy_sha256=policy_sha256,
                   expected_root_binding=expected_root_binding,expected_prior_binding=expected_prior_binding)
    return {'contribution_id':contribution_id,'proof':proof,'proof_sha256':saved['proof_sha256'],
            'root_binding':authority['root_binding'],'prior_binding':authority['prior_binding'],
            'retention_status':saved['retention_status'],'origin':'PEER_CHALLENGE',
            'native_review':'NOT_PERFORMED','execution_authority':False,'new_call_authority':False}


def has_live_contributions(db, record_id):
    if db.execute("SELECT value FROM settings WHERE key='schema_version'").fetchone()[0] != SCHEMA_VERSION:
        return False
    return db.execute("SELECT 1 FROM external_contributions WHERE record_kind='ORIGIN' AND (root_id=? OR analyst_id=?) AND expired_at IS NULL LIMIT 1",
                      (record_id,record_id)).fetchone() is not None


def _require_no_assisted_copy(db, contribution_id):
    # Existing v7 requests explicitly select the contribution. Never invent an
    # expiry of copied assisted evidence or bypass its current chain hold.
    for job in db.execute('SELECT input FROM assisted_jobs'):
        if json.loads(job['input']).get('contribution_id') == contribution_id:
            fail('ASSISTED_CHAIN_RETENTION_REQUIRES_EXPLICIT_MIGRATION')


def expire_peer_contribution(store, actor, contribution_id, confirmation):
    """Custodian-authorized payload expiry; does not erase assisted/export copies."""
    from .feedback_pipeline import principal
    from .linux_store import now
    if confirmation != 'DELETE-EXPIRED-CONTRIBUTION-PAYLOADS:'+contribution_id:
        fail('EXACT_DELETION_CONFIRMATION_REQUIRED')
    with store.write() as db:
        principal(store,actor,{'custodian'})
        origin = _origin(db,contribution_id,live=True)
        for record_id in (origin['root_id'],origin['analyst_id']):
            row = db.execute('SELECT * FROM requests WHERE id=?',(record_id,)).fetchone()
            if row is None or row['legal_hold'] or row['state'] in {'QUEUED','DISPATCHING'}:
                fail('RETENTION_HOLD_OR_ACTIVE_ORIGIN')
            if db.execute("SELECT 1 FROM operations WHERE record_id=? AND state='PENDING'",(record_id,)).fetchone():
                fail('RETENTION_RECOVERY_PENDING')
            expiry = datetime.fromisoformat(row['created'].replace('Z','+00:00')) + timedelta(days=json.loads(row['profile'])['retention_days'])
            if datetime.now(timezone.utc)<expiry:
                fail('RETENTION_NOT_EXPIRED')
        # An admitted Synthesis contains copies in its governed publication/view.
        # This first slice preserves that chain rather than claiming their erasure.
        _require_no_assisted_copy(db,contribution_id)
        value = {'contribution_id':contribution_id,'actor':actor,'root_id':origin['root_id'],
                 'manifest_sha256':origin['manifest_sha256'],'request_sha256':origin['request_sha256'],'time':now()}
        db.execute("INSERT INTO operations VALUES(?,? ,?,'PENDING',NULL)",
                   (origin['root_id'],EXPIRY+contribution_id,canonical_bytes(value)))
        store.event(db,origin['root_id'],'PEER_CONTRIBUTION_EXPIRY_AUTHORIZED',actor,value)
    return finish_expiry(store,value)


def finish_expiry(store, value):
    """Only the existing saved PENDING operation can complete an interrupted expiry."""
    from .linux_store import now
    contribution_id = value['contribution_id']
    with store.lock:
        with store.write() as db:
            origin = _origin(db,contribution_id)
            operation = db.execute("SELECT * FROM operations WHERE record_id=? AND kind=?",
                (origin['root_id'],EXPIRY+contribution_id)).fetchone()
            if operation is None or operation['state']!='PENDING' or operation['body']!=canonical_bytes(value):
                fail('SAVED_EXPIRY_REQUIRED')
            _require_no_assisted_copy(db,contribution_id)
            for record_id in (origin['root_id'],origin['analyst_id']):
                if db.execute('SELECT legal_hold FROM requests WHERE id=?',(record_id,)).fetchone()[0]:
                    fail('RETENTION_HOLD_OR_ACTIVE_ORIGIN')
            db.execute('''UPDATE external_contributions SET manifest_raw=NULL,request_raw=NULL,status_raw=NULL,
                result_raw=NULL,expired_at=COALESCE(expired_at,?) WHERE id=? OR parent_contribution_id=?''',
                (now(),contribution_id,contribution_id))
        store._compact_expired_payloads()
        with store.write() as db:
            changed = db.execute("UPDATE operations SET state='COMPLETED' WHERE record_id=? AND kind=? AND state='PENDING' AND body=?",
                (origin['root_id'],EXPIRY+contribution_id,canonical_bytes(value))).rowcount
            if changed:
                store.event(db,origin['root_id'],'PEER_CONTRIBUTION_PAYLOADS_REMOVED',value['actor'],
                    {'contribution_id':contribution_id,'manifest_sha256':value['manifest_sha256'],
                     'request_sha256':value['request_sha256'],'originals_available':False,
                     'device_secure_erasure_claim':False,'separate_exports_or_backups_erased':False})
    return {'contribution_id':contribution_id,'state':'EXPIRED','originals_available':False}
