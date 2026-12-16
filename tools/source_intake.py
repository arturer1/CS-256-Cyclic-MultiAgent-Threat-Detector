"""Offline provenance/lineage checks for proposed dataset extensions.

Passing these checks establishes file and declaration consistency only, never
label validity, independent sampling, expert review or detector performance.
"""
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

VERSION = 'source_extension_intake_v1'
NATIVE_ENDPOINTS = {'spam_ham': {'spam','ham','unknown'},
                    'anonymous_ftp_access': {'allowed','denied','unknown'},
                    'source_flow_class': None}


def policy():
    return {'version': VERSION, 'preserve_originals': True,
            'native_labels_only': True, 'cross_endpoint_mapping_implemented': False,
            'lineage_grouping': 'Connected declared source/ancestor and exact/whitespace-normalized record-content groups; never a proof of independent draws.',
            'independent_sample_size_from_ids': False, 'automatic_scoring_admission': False,
            'collection_or_model_calls': False}


def inspect_manifest(path, against=()):
    path=Path(path).resolve()
    paths=[path]+[Path(p).resolve() for p in against]
    problems=[];records=[]
    def problem(code, detail, location):
        problems.append({'code':code,'detail':detail,'location':str(location)})
    for location in paths:
        doc=json.loads(location.read_text(encoding='utf-8'))
        if not isinstance(doc,dict):raise ValueError('Intake manifest must be an object')
        if doc.get('version')!=VERSION:
            problem('version','Unrecognized intake version',location);continue
        sources={}
        for source in doc.get('sources',[]):
            key=source.get('source_id')
            if not key or key in sources:
                problem('source_identity','Unique nonempty source_id required',location)
            sources[key]=source
            for name in ('name','version','origin_reference'):
                if not source.get(name):problem('source_documentation','Missing '+name,location)
        if not sources:problem('uncollected_sources','No source observations have been supplied',location)
        frame=doc.get('sampling_frame',{})
        for name in ('unit','frame','selection_rule','exclusion_rule','group_definition','independence_justification'):
            if not isinstance(frame.get(name),str) or not frame[name].strip():
                problem('sampling_frame','Unspecified '+name,location)
        if not doc.get('records'):problem('uncollected_records','No records have been supplied',location)
        seen=set()
        for row in doc.get('records',[]):
            rid=row.get('record_id');source_id=row.get('source_id');source=sources.get(source_id,{})
            where=f'{location}#{rid}'
            if not rid or rid in seen:problem('record_identity','Unique nonempty record_id required',where)
            seen.add(rid)
            if source_id not in sources:problem('source_identity','Record source is not declared',where)
            if row.get('split') not in ('development','validation','test'):
                problem('split','Explicit development/validation/test split required',where)
            if row.get('origin') not in ('external','measured','derived','synthetic'):
                problem('origin','Explicit observation origin required',where)
            ancestors=row.get('ancestor_groups',[])
            if not row.get('source_group') or not isinstance(ancestors,list) or not ancestors or any(not isinstance(a,str) or not a.strip() for a in ancestors):
                problem('lineage','Source group and nonempty ancestor_groups required',where)
                ancestors=[]
            endpoint=source.get('label_endpoint')
            label=row.get('source_label')
            if endpoint not in NATIVE_ENDPOINTS or row.get('evaluation_endpoint')!=endpoint:
                problem('endpoint_mapping','Only preserved native source endpoints are implemented; spam/flow/property labels cannot become incident or host-risk truth',where)
            elif not isinstance(label,str) or not label or (NATIVE_ENDPOINTS[endpoint] is not None and label not in NATIVE_ENDPOINTS[endpoint]):
                problem('source_label','Unrecognized native label',where)
            if row.get('evaluation_label')!=label:
                problem('label_changed','Source labels must remain unchanged; derived incident labels need a separate semantic protocol',where)
            if row.get('origin')=='derived' and (not row.get('parent_record_ids') or not row.get('transformation_manifest')):
                problem('transformation','Derived records need parent IDs and a hashed transformation manifest',where)
            tokens={('source_group',source_id,str(row.get('source_group')))}
            tokens.update(('ancestor',source_id,str(a)) for a in ancestors)
            tokens.update(('record',source_id,str(a)) for a in [rid]+row.get('parent_record_ids',[]))
            artifacts=list(row.get('artifacts',[]))
            if row.get('transformation_manifest'):
                artifacts.append({**row['transformation_manifest'],'kind':'transformation'})
            if not any(a.get('kind')=='original_record' for a in artifacts):
                problem('original_missing','An immutable original record is required',where)
            for item in artifacts:
                reference=item.get('path')
                if not isinstance(reference,str):
                    problem('artifact','Relative artifact path required',where);continue
                target=(location.parent/reference).resolve()
                if Path(reference).is_absolute() or not target.is_relative_to(location.parent):
                    problem('artifact_escape','Artifacts must stay inside their intake directory',where);continue
                if not target.is_file():
                    problem('artifact_missing',reference,where);continue
                raw=target.read_bytes();digest=hashlib.sha256(raw).hexdigest()
                if item.get('sha256')!=digest:problem('artifact_changed',reference,where)
                if item.get('kind') in ('original_record','derived_record'):
                    tokens.add(('exact_record',digest))
                    try:
                        normalized=re.sub(r'\s+',' ',raw.decode('utf-8')).strip().casefold()
                        tokens.add(('normalized_record',hashlib.sha256(normalized.encode()).hexdigest()))
                    except UnicodeDecodeError:pass
            records.append({'location':where,'record_id':rid,'tokens':tokens,'row':row,
                            'is_candidate':location==path})
        for source in sources.values():
            for kind in ('documentation','license'):
                artifact=source.get(kind)
                if not isinstance(artifact,dict):
                    problem('source_documentation','Hashed '+kind+' artifact required',location);continue
                name=artifact.get('path','');target=(location.parent/name).resolve()
                if not name or Path(name).is_absolute() or not target.is_relative_to(location.parent) or not target.is_file():
                    problem('source_documentation','Missing or escaping '+kind+' artifact',location)
                elif hashlib.sha256(target.read_bytes()).hexdigest()!=artifact.get('sha256'):
                    problem('artifact_changed',kind,location)
    known={(r['row'].get('source_id'),r['record_id']) for r in records}
    for record in records:
        row=record['row']
        for parent in row.get('parent_record_ids',[]):
            if (row.get('source_id'),parent) not in known:
                problem('parent_missing','Parent record must be present in this or a comparison manifest',record['location'])
    # Transitive connected components prevent indirect derivative leakage.
    parents=list(range(len(records)));owners={}
    def root(i):
        while parents[i]!=i:
            parents[i]=parents[parents[i]];i=parents[i]
        return i
    for i,record in enumerate(records):
        for token in record['tokens']:
            if token in owners:parents[root(i)]=root(owners[token])
            else:owners[token]=i
    groups=defaultdict(list)
    for i,record in enumerate(records):groups[root(i)].append(record)
    for group in groups.values():
        if len({r['row'].get('split') for r in group})>1:
            problem('lineage_split_leakage','Connected originals/derivatives/source groups cross splits',
                    ', '.join(r['location'] for r in group))
    candidates=[r for r in records if r['is_candidate']]
    return {'version':VERSION,'manifest':str(path),'manifest_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
            'mechanical_checks_passed':not problems,'problems':problems,
            'candidate_records':len(candidates),'comparison_manifests':len(paths)-1,
            'candidate_declared_source_groups':len({(r['row'].get('source_id'),r['row'].get('source_group')) for r in candidates}),
            'candidate_connected_lineage_groups':sum(any(r['is_candidate'] for r in g) for g in groups.values()),
            'origin_counts':dict(Counter(r['row'].get('origin') for r in candidates)),
            'independent_population_sample_size':None,'independent_sampling_established':False,
            'expert_validity_established':False,'scoring_admission_authorized':False,
            'scope':'Integrity and conservative declared/duplicate lineage checks only. Unknown ancestry, semantic labels, near-duplicates beyond this heuristic and sampling independence remain unverified. No dataset imported or scored.',
            'real_model_calls':0,'live_tool_calls':0}


def validate_extension_plan(plan, root='.'):
    if plan.get('source_extension_intake_policy')!=policy():
        raise ValueError('Source extension intake policy must be declared')
    packet=plan.get('source_extension_packet',{});base=Path(root).resolve()
    path=(base/packet.get('path','')).resolve()
    if not path.is_relative_to(base) or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest()!=packet.get('sha256'):
        raise ValueError('Source extension packet is missing or changed')
    if packet.get('status')!='uncollected_preparation' or packet.get('independent_coverage_established') is not False:
        raise ValueError('Prepared packet is not independent source evidence')
    for item in plan.get('datasets',[]):
        if item['id'] not in ('DS_EXTERNAL_EMAIL','DS_EXTERNAL_NETWORK','DS_HYBRID') or item['availability']=='planned':continue
        intake=item.get('source_intake',{});location=(base/intake.get('path','')).resolve()
        if not location.is_relative_to(base) or not location.is_file() or hashlib.sha256(location.read_bytes()).hexdigest()!=intake.get('sha256'):
            raise ValueError('External candidate needs source-bound intake evidence')
        if not inspect_manifest(location)['mechanical_checks_passed']:
            raise ValueError('External candidate fails source/label/lineage intake')
        doc=json.loads(location.read_text(encoding='utf-8'))
        if doc.get('prepared_dataset_binding')!={'path':item.get('path'),'sha256':item.get('sha256')}:
            raise ValueError('Intake must bind the exact prepared external dataset')

