"""Governed stages over the existing custody journal, not a second record engine."""
from __future__ import annotations
import base64
from contextlib import closing,contextmanager
import json
import os
from pathlib import Path
import shutil
import uuid

from .canonical import canonical_bytes,sha256_bytes,read_ordinary_bytes
from . import governed_bridge as bridge
from .linux_profiles import assess


def validate_configuration(config):
    """Pure contract validation; filesystem ownership remains in initialize."""
    if config is None:return None
    if type(config) is not dict or set(config)!={'schema_id','privacy_policy_id','evaluation_exchange'} or config['schema_id']!='control-anchor.governed-service.v1':
        raise ValueError('GOVERNED_CONFIGURATION_INVALID')
    if type(config['privacy_policy_id']) is not str or not config['privacy_policy_id'] or len(config['privacy_policy_id'])>128:
        raise ValueError('GOVERNED_PRIVACY_POLICY_REQUIRED')
    if type(config['evaluation_exchange']) is not str or not config['evaluation_exchange']:
        raise ValueError('ORDINARY_EVALUATOR_EXCHANGE_REQUIRED')
    return config


def initialize(store):
    config=validate_configuration(store.config.get('governed'))
    if config is None:return
    path=Path(config['evaluation_exchange'])
    if not path.is_absolute() or not path.is_dir() or any(p.is_symlink() for p in (path,*path.parents)):
        raise ValueError('ORDINARY_EVALUATOR_EXCHANGE_REQUIRED')
    if path==store.root or path.is_relative_to(store.root) or store.root.is_relative_to(path):
        raise ValueError('EVALUATOR_EXCHANGE_MUST_BE_SEPARATE_FROM_CUSTODY')
    with store.write() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS governed_admissions(
            record_id TEXT PRIMARY KEY,body BLOB NOT NULL,digest TEXT NOT NULL)''')
        db.execute('''CREATE TABLE IF NOT EXISTS evaluations(record_id TEXT PRIMARY KEY,state TEXT NOT NULL,
                input_manifest BLOB NOT NULL,input_digest TEXT NOT NULL,published_name TEXT NOT NULL,
                analysis_binding BLOB,actor TEXT,claimed_at TEXT,claim_id TEXT,result BLOB,completed_at TEXT,error TEXT)''')


def admission(store,request,profile):
    if profile['schema_id'] not in {'control-anchor.linux-profile.v2','control-anchor.linux-profile.v3','control-anchor.linux-profile.v4'}:
        raise ValueError('GOVERNED_ROUTE_REQUIRES_EXECUTABLE_PROFILE_V2')
    config=store.config['governed'];kwargs={'privacy_policy_id':config['privacy_policy_id'],'plan':profile['ucc_plan']}
    observing=profile['schema_id']=='control-anchor.linux-profile.v4'
    if observing:kwargs['business_control_effect']=profile['business_control_effect']
    result=(bridge.prepare_event_admission(request,**kwargs) if request.get('event') is not None else
        bridge.prepare_model_admission(request,model_identity=store.config['provider_profile']['model'],**kwargs))
    if observing:
        from .linux_profiles import profile_digest
        result['observation_profile_sha256']=profile_digest(profile)
    return result


def record_admission(store,db,request,body,actor):
    raw=canonical_bytes(body);digest=sha256_bytes(raw)
    db.execute('INSERT INTO governed_admissions VALUES(?,?,?)',(request['id'],raw,digest))
    store.event(db,request['id'],'AEGIS_CANONICAL_INPUT_AND_UCC_ADMISSION',actor,
        {'governed_admission_sha256':digest,'native_request_sha256':body['native_request_sha256'],
         'ucc_plan_sha256':body['ucc_plan_sha256'],'source_event_time':body['source_event_time'],
         'cognitive_memory':'DISABLED','model_call':False,'authority_source':'Authenticated application plus active custodian policy; source text grants no authority'})
    if request.get('event') is not None:
        store.event(db,request['id'],'NON_MODEL_EVENT_RECORDED',actor,
            {'event_sha256':sha256_bytes(canonical_bytes(request['event'])),'model_dispatches':0})


def publication_boundary(store):
    boundary=getattr(store,'publication_boundary',None)
    if boundary is None and os.name=='nt':
        raise ValueError('WINDOWS_PUBLICATION_BOUNDARY_REQUIRED')
    return boundary


def publish_files(store,name,files):
    """An installed Windows boundary is explicit; Linux keeps its mode policy."""
    boundary=publication_boundary(store)
    if boundary is not None:
        value=boundary.publish(name,files)
        expected=sorted([{'path':p,'bytes':len(raw),'sha256':sha256_bytes(raw)} for p,raw in files],key=lambda r:r['path'])
        if type(value) is not dict or set(value)!={'files','boundary'} or value['files']!=expected:
            raise ValueError('EVALUATOR_PUBLICATION_BOUNDARY_RESULT_INVALID')
        return value['files']
    root=Path(store.config['governed']['evaluation_exchange'])/name;root.mkdir(mode=0o750)
    rows=[]
    for rel,raw in files:
        path=root/rel;path.parent.mkdir(parents=True,exist_ok=True,mode=0o750)
        with path.open('xb') as f:f.write(raw)
        path.chmod(0o640)
        rows.append({'path':rel,'bytes':len(raw),'sha256':sha256_bytes(raw)})
    return sorted(rows,key=lambda r:r['path'])


@contextmanager
def open_publication(store,name,manifest):
    boundary=publication_boundary(store)
    if boundary is None:
        yield Path(store.config['governed']['evaluation_exchange'])/name
    else:
        with boundary.open_publication(name,manifest) as root:yield root


def record_file_stage_failure(store,record_id,exc,*,stage):
    """After rollback, preserve failure separately from capture and sink ACK."""
    from .provider_transport import safe_exception_type
    cleanup=getattr(exc,'publication_cleanup',{})
    cleanup_status=cleanup.get('status') if type(cleanup) is dict else None
    if cleanup_status not in {'NOT_OBSERVED','NOT_ATTEMPTED','NO_OWNED_HANDLES','OWNED_HANDLES_CLOSED','UNKNOWN'}:
        cleanup_status='UNKNOWN'
    details={'stage':stage,'exception_type':safe_exception_type(exc),
        'source_and_partial_outputs_retained':True,'automatic_retry':False,
        'publication_cleanup':{'status':cleanup_status or 'NOT_OBSERVED'}}
    observation=getattr(exc,'publication_observation',None)
    if type(observation) is dict:
        try:
            raw=canonical_bytes(observation)
            if len(raw)<=65536:details['native_boundary_observation_sha256']=sha256_bytes(raw)
        except (ValueError,TypeError):pass
    try:
        with store.write() as db:
            store.event(db,record_id,'EVALUATOR_FILE_STAGE_FAILED','custody',details)
        exc.file_stage_failure_record_ack='ACKNOWLEDGED'
    except BaseException as preservation:
        exc.file_stage_failure_record_ack='UNKNOWN'
        exc.file_stage_failure_record_exception_type=safe_exception_type(preservation)


def _new_publication(store,record_id,private,context,native):
    name=record_id+'-'+uuid.uuid4().hex
    files=[('governed_context.json',canonical_bytes(context))]
    if native:
        for row in bridge.evaluator_input_inventory(private/'native'):
            raw=read_ordinary_bytes(private/'native'/row['path'])
            if sha256_bytes(raw)!=row['sha256']:raise ValueError('EVALUATOR_PUBLICATION_SOURCE_CHANGED')
            files.append(('native/'+row['path'],raw))
    rows=publish_files(store,name,files)
    return name,{'schema_id':'control-anchor.evaluator-inputs.v1','record_id':record_id,'files':rows}


def advance(store):
    """One deterministic stage; errors stop projection and remain visible."""
    from .linux_store import decode_request,now
    with store.lock:
        with closing(store.connect()) as db:
            row=db.execute("SELECT * FROM requests WHERE state IN ('CAPTURED','FAILED','REFUSED','UNKNOWN','CANCELLED','EVENT_RECORDED') AND projection IS NULL AND NOT EXISTS (SELECT 1 FROM events WHERE events.record_id=requests.id AND kind='OPTIONAL_ANALYSIS_NOT_REQUESTED') ORDER BY rowid LIMIT 1").fetchone()
            if row is None:return None
            saved=db.execute('SELECT * FROM governed_admissions WHERE record_id=?',(row['id'],)).fetchone()
            job=db.execute('SELECT * FROM evaluations WHERE record_id=?',(row['id'],)).fetchone()
        if saved is None or sha256_bytes(saved['body'])!=saved['digest']:
            raise ValueError('GOVERNED_ADMISSION_MISSING_OR_CHANGED')
        # Actual response bytes are already durably retained. Assessment errors
        # are appended separately; they do not suppress that reply or redispatch.
        observation=store.record_business_assessment(row['id'])
        if job is not None:
            if job['state'] in {'READY','CLAIMED'}:return None
            if job['state']!='COMPLETE':raise ValueError('GOVERNED_EVALUATION_REQUIRES_REVIEW:'+str(job['error']))
            return _complete_projection(store,row,job)
        request=decode_request(row['request']);admitted=json.loads(saved['body']);profile=json.loads(row['profile'])
        response=row['extracted'].decode('utf-8') if row['extracted'] else None
        context=(bridge.observation_context(request,response)
            if profile['schema_id']=='control-anchor.linux-profile.v4' else bridge.source_context(request,response))
        policies=assess(profile,request['evidence'],row['id'],context=context)
        if profile.get('analysis_mode') == 'CAPTURE_ONLY':
            with store.write() as db:
                store.event(db,row['id'],'OPTIONAL_ANALYSIS_NOT_REQUESTED','custody',{
                    'profile_sha256':row['profile_sha'],'policy_results':policies,
                    'human_review':'PENDING' if profile['human_review_required'] else 'NOT_REQUIRED_BY_EFFECTIVE_PROFILE',
                    'coherence':'NOT_EXECUTED','sophia':'NOT_EXECUTED','atlas':'NOT_EXECUTED','tel':'NOT_EXECUTED',
                    'reason':'Effective user-authored profile selects retained transport and UCC evidence only',
                    'business_release_authorized':False})
            return {'id':row['id'],'stage':'CAPTURE_AND_POLICY_EVIDENCE_RETAINED','optional_analysis':'NOT_REQUESTED'}
        try:
            private=store.root/'governed'/row['id'];private.parent.mkdir(exist_ok=True)
            private.mkdir() # A partial previous stage is retained, never silently reused.
            native=row['state']=='CAPTURED';binding=None
            if native:
                with closing(store.connect()) as db:
                    capture=db.execute("SELECT details FROM events WHERE record_id=? AND kind='PROVIDER_CAPTURE_COMMITTED'",(row['id'],)).fetchone()
                normalized=json.loads(capture[0])['normalization']
                binding=bridge.build_model_analysis(request,admitted,normalized,private/'native')
                if store.config.get('provider_dispatch_policy')=='EXPLICIT_PER_RECORD':
                    with closing(store.connect()) as db:
                        contracts=db.execute("SELECT details FROM events WHERE record_id=? AND kind='SONYA_CAPTURE_CONTRACT_BOUND_BEFORE_PROVIDER'",(row['id'],)).fetchall()
                    if len(contracts)!=1:raise ValueError('SONYA_PREDISPATCH_CONTRACT_MISSING')
                    expected=json.loads(contracts[0][0])
                    actual=read_ordinary_bytes(private/'native/sonya/adapter_contract.json')
                    if actual!=canonical_bytes(expected['adapter_contract']) or sha256_bytes(actual)!=expected['adapter_contract_sha256']:
                        raise ValueError('SONYA_PREDISPATCH_CAPTURE_CONTRACT_CHANGED')
    
            envelope={'schema_id':'control-anchor.evaluator-context.v1','record_id':row['id'],
                'request':request,'admission':admitted,'provider_state':row['state'],
                'policy_results':policies,'execution_context':context,'native_analysis':native,'analysis_binding':binding}
            if observation is not None:
                envelope.update(schema_id='control-anchor.evaluator-context.v2',
                    observation_profile=profile,observation_assessment=observation,
                    custody_request_sha256=row['request_sha'],retained_response_sha256=row['response_sha'])
            name,manifest=_new_publication(store,row['id'],private,envelope,native)
            raw=canonical_bytes(manifest);digest=sha256_bytes(raw)
            with store.write() as db:
                db.execute('INSERT INTO evaluations(record_id,state,input_manifest,input_digest,published_name,analysis_binding) VALUES(?,?,?,?,?,?)',
                    (row['id'],'READY',raw,digest,name,canonical_bytes(binding)))
                store.event(db,row['id'],'COHERENCE_ANALYSIS_AND_EVALUATOR_INPUTS_BOUND','custody',
                    {'native_analysis_executed':native,'input_manifest_sha256':digest,
                     'analysis_binding_sha256':sha256_bytes(canonical_bytes(binding)),
                     'model_call':False,'raw_provider_body_published':False})
            return {'id':row['id'],'stage':'EVALUATOR_INPUTS_READY'}
        except BaseException as exc:
            record_file_stage_failure(store,row['id'],exc,stage='GOVERNED_ANALYSIS_OR_PUBLICATION')
            raise


def claim(store,actor):
    from .linux_store import now
    with store.write() as db:
        if store.config.get('peer_verification') is not None:
            from .peer_verification import evaluator_busy
            if evaluator_busy(store,db):return None
        job=db.execute("SELECT * FROM evaluations WHERE state='READY' ORDER BY rowid LIMIT 1").fetchone()
        if job is None:return None
        stamp=now();claim_id=uuid.uuid4().hex
        db.execute("UPDATE evaluations SET state='CLAIMED',actor=?,claimed_at=?,claim_id=? WHERE record_id=? AND state='READY'",(actor,stamp,claim_id,job['record_id']))
        store.event(db,job['record_id'],'SOPHIA_EVALUATION_CLAIMED',actor,{'input_manifest_sha256':job['input_digest'],'claim_id':claim_id})
        return {'record_id':job['record_id'],'published_name':job['published_name'],'manifest':json.loads(job['input_manifest']),
                'input_manifest_sha256':job['input_digest'],'claim_id':claim_id}


def validate_retained_evaluator_execution(execution, *, native_algorithm=True):
    """Pure retained identity shape, not live peer/OS authentication.

    Independent exporters corroborate this declaration against the existing
    claimed/committed custody event; they must not manufacture a pipe peer.
    """
    from .linux_store import ServiceError
    algorithms={'algorithm_sha256'}|({'native_algorithm_sha256'} if native_algorithm else set())
    if type(execution) is not dict:
        raise ServiceError('EVALUATOR_EXECUTION_IDENTITY_INVALID',422)
    if execution.get('platform')=='WINDOWS':
        expected={'platform','sid','pid','creation_time','python'}|algorithms
        if set(execution)!=expected:
            raise ServiceError('EVALUATOR_EXECUTION_IDENTITY_INVALID',422)
        from .windows_security import validate_sid
        try:validate_sid(execution['sid'])
        except (ValueError,TypeError):
            raise ServiceError('WINDOWS_EVALUATOR_SID_INVALID',422) from None
        if (type(execution['pid']) is not int or not 0<execution['pid']<=0xffffffff or
                type(execution['creation_time']) is not int or not 0<execution['creation_time']<2**64):
            raise ServiceError('WINDOWS_EVALUATOR_PROCESS_OR_ROLE_MISMATCH',422)
    else:
        if set(execution)!={'uid','gid','pid','python'}|algorithms:
            raise ServiceError('EVALUATOR_EXECUTION_IDENTITY_INVALID',422)
        if execution['uid']!=21007 or execution['gid']!=22000 or type(execution['pid']) is not int or execution['pid']<=0:
            raise ServiceError('EVALUATOR_EXECUTION_ROLE_MISMATCH',422)
    if type(execution['python']) is not str or not 1<=len(execution['python'])<=128:
        raise ServiceError('EVALUATOR_EXECUTION_RUNTIME_INVALID',422)
    return execution


def validate_evaluator_execution(execution, actor, peer, *, native_algorithm=True):
    """Bind the Windows declaration to the maintained server-observed peer.

    This live caller never substitutes a retained declaration for an OS peer.
    Pure export inspection has its own separately named shape-only helper.
    """
    from .linux_store import ServiceError
    if type(execution) is not dict:
        raise ServiceError('EVALUATOR_EXECUTION_IDENTITY_INVALID',422)
    algorithms={'algorithm_sha256'}|({'native_algorithm_sha256'} if native_algorithm else set())
    if execution.get('platform')=='WINDOWS':
        if set(execution)!={'platform','sid','pid','creation_time','python'}|algorithms or type(peer) is not dict or set(peer)!={
                'sid','pid','creation_time','bridge_authorization_identity'}:
            raise ServiceError('WINDOWS_EVALUATOR_OBSERVED_PIPE_PEER_REQUIRED',422)
        validate_retained_evaluator_execution(execution,native_algorithm=native_algorithm)
        if (any(type(peer.get(k)) is not type(execution[k]) or peer[k]!=execution[k]
                    for k in ('sid','pid','creation_time')) or
                peer['bridge_authorization_identity']!=actor):
            raise ServiceError('WINDOWS_EVALUATOR_PROCESS_OR_ROLE_MISMATCH',422)
    else:
        if peer is not None:
            raise ServiceError('WINDOWS_PIPE_REQUIRES_WINDOWS_EXECUTION_IDENTITY',422)
        validate_retained_evaluator_execution(execution,native_algorithm=native_algorithm)
    return execution


def complete(store,actor,record_id,result,execution,*,claim_id,peer=None):
    from .linux_store import ServiceError,now
    from sophia.triadic.governed_evaluation import authenticate_inputs
    if type(result) is not dict or len(canonical_bytes(result))>512*1024:
        raise ServiceError('EVALUATION_RESULT_OR_IDENTITY_INVALID',422)
    validate_evaluator_execution(execution,actor,peer)
    with store.write() as db:
        job=db.execute('SELECT * FROM evaluations WHERE record_id=?',(record_id,)).fetchone()
        if job is None or job['actor']!=actor or job['state']!='CLAIMED' or job['claim_id']!=claim_id:raise ServiceError('EVALUATION_NOT_OWNED_OR_ALREADY_COMPLETED')
        manifest=json.loads(job['input_manifest'])
        with open_publication(store,job['published_name'],manifest) as published:
            context,_=authenticate_inputs(published,manifest)
        fields={'schema_id','record_id','input_manifest_sha256','disposition','native_audit','native_audit_executed',
            'policy_input_bindings_recomputed','policy_predicates_reexecuted_by_sophia','nonpass_policy_controls',
            'input_files_unchanged','human_decision','memory_write','model_request','limitations'}
        observing=context['schema_id']=='control-anchor.evaluator-context.v2'
        if observing:
            fields |= {'observation_assessment_sha256','observation_input_bindings_recomputed',
                       'business_control_effect','assessment_results_are_business_authority','compatibility_plan'}
            if (result.get('schema_id')!='control-anchor.sophia-governed-evaluation.v3'
                    or result.get('observation_assessment_sha256')!=sha256_bytes(canonical_bytes(context['observation_assessment']))
                    or result.get('observation_input_bindings_recomputed') is not True
                    or result.get('business_control_effect')!='OBSERVE_AND_REPORT_ONLY'
                    or result.get('assessment_results_are_business_authority') is not False
                    or result.get('compatibility_plan')!='DEFINITION_ONLY_NOT_EXECUTED'
                    or result.get('policy_input_bindings_recomputed') is not False):
                raise ServiceError('OBSERVATION_EVALUATION_BINDING_INVALID',422)
        reconstruction=context['admission']['native_request']['meta'].get('retrosynthesis')
        if reconstruction is not None:
            fields.add('retrosynthesis')
            if result.get('schema_id')!=('control-anchor.sophia-governed-evaluation.v3' if observing else 'control-anchor.sophia-governed-evaluation.v2') or result.get('retrosynthesis')!=reconstruction:
                raise ServiceError('EVALUATION_RECONSTRUCTION_SUBSTITUTION',422)
        if (type(result) is not dict or set(result)!=fields or
                result['policy_input_bindings_recomputed'] is not (False if observing else True) or
                result['policy_predicates_reexecuted_by_sophia'] is not False):
            raise ServiceError('EVALUATION_RESULT_CONTRACT_INVALID',422)
        nonpass=[r['ucc_result']['control_id'] for r in context['policy_results'] if 'ucc_result' in r and r['ucc_result']['result']!='PASS']
        if result['nonpass_policy_controls']!=nonpass:raise ServiceError('EVALUATION_POLICY_RESULT_SUBSTITUTION',422)
        native=context['native_analysis']
        if native:
            packet=result['native_audit']
            if type(packet) is not dict or packet.get('schema_id')!='uvlm.sophia.totality.audit_packet.v1' or packet.get('disposition') not in {'PASS','HOLD','REJECT'}:
                raise ServiceError('NATIVE_EVALUATION_CONTRACT_INVALID',422)
            for item in manifest['files']:
                if item['path'].startswith('native/') and packet.get('input_digests',{}).get(item['path'][7:],{}).get('file_sha256')!=item['sha256']:
                    raise ServiceError('NATIVE_EVALUATION_INPUT_SUBSTITUTION',422)
            expected=packet['disposition']
        else:
            if result['native_audit'] is not None:raise ServiceError('INAPPLICABLE_NATIVE_EVALUATION_FABRICATED',422)
            expected='PASS' if context['provider_state']=='EVENT_RECORDED' else 'HOLD'
        if nonpass and expected=='PASS':expected='HOLD'
        if result['disposition']!=expected:raise ServiceError('EVALUATION_DISPOSITION_SUBSTITUTION',422)
        from sophia.triadic import governed_evaluation,totality_audit
        if execution['algorithm_sha256']!=sha256_bytes(Path(governed_evaluation.__file__).read_bytes()) or execution['native_algorithm_sha256']!=sha256_bytes(Path(totality_audit.__file__).read_bytes()):
            raise ServiceError('EVALUATOR_IMPLEMENTATION_IDENTITY_MISMATCH',422)
        from atlas.triadic.governed_posture import build_governed_posture
        build_governed_posture(result,record_id=record_id,input_manifest_sha256=job['input_digest'])
        if result['native_audit_executed'] != (json.loads(job['analysis_binding']) is not None):
            raise ServiceError('EVALUATOR_NATIVE_EXECUTION_BINDING_INVALID',422)
        body=canonical_bytes(result);stamp=now()
        db.execute("UPDATE evaluations SET state='COMPLETE',result=?,completed_at=? WHERE record_id=?",(body,stamp,record_id))
        store.event(db,record_id,'SOPHIA_EVALUATION_COMMITTED',actor,{'input_manifest_sha256':job['input_digest'],
            'result_sha256':sha256_bytes(body),'disposition':result['disposition'],'execution_identity':execution,'claim_id':claim_id,
            'identity_limit':'Authenticated service role plus separately measured OS deployment; not independent administrator or hardware attestation'})
    return {'record_id':record_id,'evaluation_committed':True}


def fail(store,actor,record_id,reason,*,claim_id):
    from .linux_store import ServiceError,now
    if type(reason) is not str or not reason or len(reason)>256:raise ServiceError('EVALUATION_FAILURE_REASON_INVALID',422)
    with store.write() as db:
        job=db.execute('SELECT * FROM evaluations WHERE record_id=?',(record_id,)).fetchone()
        if not job or job['state']!='CLAIMED' or job['actor']!=actor or job['claim_id']!=claim_id:raise ServiceError('EVALUATION_FAILURE_NOT_OWNED')
        db.execute("UPDATE evaluations SET state='FAILED',error=?,completed_at=? WHERE record_id=?",(reason,now(),record_id))
        store.event(db,record_id,'SOPHIA_EVALUATION_FAILED',actor,{'reason':reason,'input_manifest_sha256':job['input_digest'],'automatic_retry':False})
    return {'record_id':record_id,'failure_preserved':True}


def recover(store,actor,record_id,expected_request_sha256,reason,worker_stopped):
    """Explicit file-stage recovery; never resets or redispatches a model job."""
    from .linux_store import ServiceError
    if worker_stopped is not True or type(reason) is not str or not reason.strip() or len(reason)>512:
        raise ServiceError('EXPLICIT_STOPPED_EVALUATOR_RECOVERY_REQUIRED',422)
    with store.lock,store.write() as db:
        row=db.execute('SELECT * FROM requests WHERE id=?',(record_id,)).fetchone()
        if not row or row['request_sha']!=expected_request_sha256 or row['projection'] or row['state'] in {'QUEUED','DISPATCHING','EXPIRED'}:
            raise ServiceError('GOVERNED_RECOVERY_BINDING_OR_STATE_INVALID')
        job=db.execute('SELECT * FROM evaluations WHERE record_id=?',(record_id,)).fetchone()
        preserved=None
        if job:
            if job['state'] not in {'CLAIMED','FAILED'}:raise ServiceError('NO_INTERRUPTED_EVALUATION_TO_RECOVER')
            from sophia.triadic.governed_evaluation import authenticate_inputs
            with open_publication(store,job['published_name'],json.loads(job['input_manifest'])) as published:
                authenticate_inputs(published,json.loads(job['input_manifest']))
            preserved={k:job[k] for k in ('state','claim_id','actor','claimed_at','completed_at','error','input_digest')}
            db.execute("UPDATE evaluations SET state='READY',actor=NULL,claimed_at=NULL,claim_id=NULL,result=NULL,completed_at=NULL,error=NULL WHERE record_id=?",(record_id,))
        else:
            partial=store.root/'governed'/record_id
            if not partial.is_dir() or partial.is_symlink():raise ServiceError('NO_ORDINARY_PARTIAL_ANALYSIS_TO_RECOVER')
            for path in partial.rglob('*'):
                if path.is_symlink() or path.is_file() and path.stat().st_nlink!=1:raise ServiceError('PARTIAL_ANALYSIS_IDENTITY_UNSAFE')
            failed=store.root/'governed-failures';failed.mkdir(exist_ok=True)
            target=failed/(record_id+'-'+uuid.uuid4().hex);partial.rename(target)
            preserved={'partial_analysis_path':target.relative_to(store.root).as_posix()}
        store.event(db,record_id,'EXPLICIT_GOVERNED_FILE_STAGE_RECOVERY',actor,{'prior':preserved,'reason':reason,
            'operator_declares_old_worker_stopped':True,'request_sha256':expected_request_sha256,
            'new_model_dispatch':False,'previous_evaluation_claim_invalidated':bool(job)})
    return {'record_id':record_id,'file_stage_recovery_authorized':True,'model_redispatch':False,'preserved':preserved}


def _complete_projection(store,row,job):
    from atlas.triadic.governed_posture import build_governed_posture
    result=json.loads(job['result']);private=store.root/'governed'/row['id']
    posture,html=build_governed_posture(result,record_id=row['id'],input_manifest_sha256=job['input_digest'])
    native=result['native_audit_executed'];native_atlas=None;tel=None
    if native:
        from coherence.totality.canonical import canonical_json_bytes
        from coherence.totality.cli import finalize_route_tel
        from atlas.triadic.totality_posture import assign_totality_posture
        # The independent result is copied without reserialization into another
        # invented result. Its canonical content is also bound in the service event.
        native_root=private/'native';packet=canonical_json_bytes(result['native_audit'])
        path=native_root/'sophia_audit_packet.json'
        from coherence.totality.seal import seal_run,verify_sealed_run
        from .installed_components import current_identity
        sealed=any((native_root/name).exists() for name in ('run_manifest.json','sealed_artifact_manifest.json','checksums.sha256'))
        if sealed:
            # A crash may occur after sealing but before the custody projection
            # commits. Authenticate and reuse those immutable results; never
            # invoke writers against a seal or repair a partial/altered seal.
            verify_sealed_run(native_root)
            if read_ordinary_bytes(path)!=packet:raise ValueError('NATIVE_EVALUATION_RESULT_CHANGED')
            native_atlas=json.loads(read_ordinary_bytes(native_root/'atlas_posture_packet.json'))
            tel=json.loads(read_ordinary_bytes(native_root/'tel_finalization_receipt.json'))
        else:
            if path.exists():
                if read_ordinary_bytes(path)!=packet:raise ValueError('NATIVE_EVALUATION_RESULT_CHANGED')
            else:
                with path.open('xb') as f:f.write(packet)
            native_atlas=assign_totality_posture(native_root)
            tel=finalize_route_tel(native_root)
            seal_run(native_root,repository_identity=current_identity())
            verify_sealed_run(native_root)
    binding={'schema_id':'control-anchor.joined-route.v1','input_manifest':json.loads(job['input_manifest']),
        'input_manifest_sha256':job['input_digest'],'analysis_binding':json.loads(job['analysis_binding']),
        'evaluation':result,'evaluator_actor':job['actor'],'evaluation_claimed_at':job['claimed_at'],
        'evaluation_completed_at':job['completed_at'],'atlas':posture,'native_atlas':native_atlas,'native_tel':tel,
        'memory':'DISABLED; required evidence retention remains independent','human_review':('PENDING' if json.loads(row['profile']).get('human_review_required',True) else 'NOT_REQUIRED_BY_EFFECTIVE_PROFILE'),
        'raw_provider_scope':'Exact application-layer bodies in custody; secret headers excluded; no packet-capture or provider-side retention claim'}
    if json.loads(row['profile'])['schema_id']=='control-anchor.linux-profile.v4':
        binding['business_control_effect']='OBSERVE_AND_REPORT_ONLY'
        binding['business_assessment']=store.record_business_assessment(row['id'])
    for name,raw in [('joined-route.json',canonical_bytes(binding)),('governed-review.html',html)]:
        path=private/name
        if path.exists():
            if read_ordinary_bytes(path)!=raw:raise ValueError('JOINED_ROUTE_OUTPUT_CHANGED')
        else:
            with path.open('xb') as f:f.write(raw)
    with store.write() as db:
        details={'joined_route_sha256':sha256_bytes(canonical_bytes(binding)),'human_review':('PENDING' if json.loads(row['profile']).get('human_review_required',True) else 'NOT_REQUIRED_BY_EFFECTIVE_PROFILE'),'native_tel_executed':native}
        prior=db.execute("SELECT details,actor FROM events WHERE record_id=? AND kind='ATLAS_EXPLANATION_AND_TEL_ROUTE_BOUND'",(row['id'],)).fetchall()
        if prior:
            expected=dict(details,event_runtime_sha256=sha256_bytes(canonical_bytes(store.runtime_context(db))))
            if len(prior)!=1 or prior[0]['actor']!='custody' or json.loads(prior[0]['details'])!=expected:raise ValueError('JOINED_ROUTE_EVENT_BINDING_CHANGED')
        else:store.event(db,row['id'],'ATLAS_EXPLANATION_AND_TEL_ROUTE_BOUND','custody',details)
    return store.publish_projection(row,governed=binding)
