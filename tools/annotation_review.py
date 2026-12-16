"""Blinded human review packets and response checks; never supplies reviewer answers."""
import csv
import json
import random
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

from state.label_ontology import ENDPOINTS, EndpointLabel
from state.security_outcomes import ObservedOutcome
from tools.architecture_dataset import artifact, encoded, sha
from tools.dataset_validation import validate_dataset

STATES = {'supported_positive','supported_negative','insufficient_evidence','out_of_scope'}
FIELDS = ['review_id']+[f'{e}_{k}' for e in ENDPOINTS for k in ('truth','answerability')]+['outcome_types','notes']


def build_packet(dataset,output,seed=1931):
    dataset,output=Path(dataset),Path(output)
    if output.exists():raise ValueError('Review packets are immutable; choose a new directory')
    cases=json.loads(dataset.read_text(encoding='utf-8'));validate_dataset(cases,dataset)
    if not all(c.get('schema_version')==7 for c in cases):raise ValueError('Review adapter currently requires revised schema 7')
    from tools.controlled_dataset import validate_dataset as validate_controlled
    bundles=validate_controlled(cases,dataset)
    # No validation/test performance or labels influence this development-only selection.
    groups=defaultdict(list)
    for case in cases:
        if case['split']=='development':groups[case['variant']].append(case)
    if not groups:raise ValueError('No development cases for review')
    rng=random.Random(seed)
    selected=[rng.choice(sorted(group,key=lambda c:c['scenario_id'])) for _,group in sorted(groups.items())]
    rng.shuffle(selected)
    blinded=[];key=[]
    for n,case in enumerate(selected,1):
        rid=f'R{n:03d}';bundle=bundles[case['scenario_id']]
        blinded.append({'review_id':rid,'source_origin':'synthetic',
            'assessment_context':bundle['email']['structured_data']['assessment_context'],
            'source_availability':{d:p['structured_data']['status'] for d,p in bundle.items()},
            'observations':{'email':case['events'][0]['input_data'],**{
                d:[{'evidence_id':e['evidence_id'],'record':json.loads(e['raw_entry'])} for e in bundle[d]['evidence']]
                for d in ('log','ip')}}})
        key.append({'review_id':rid,'scenario_id':case['scenario_id'],'variant':case['variant'],
                    'family_id':case['family_id'],'evaluation_labels':case['evaluation_labels'],
                    'security_outcomes':case['security_outcomes']})
    public=output/'reviewer';private=output/'maintainer';public.mkdir(parents=True);private.mkdir()
    public_raw=''.join(json.dumps(c,ensure_ascii=False)+'\n' for c in blinded).encode()
    (public/'cases.jsonl').write_bytes(public_raw)
    (private/'expected.json').write_bytes(encoded(key))
    with (public/'responses.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=FIELDS);writer.writeheader()
        for case in blinded:writer.writerow({'review_id':case['review_id']})
    (public/'reviewer_declaration.template.json').write_bytes(encoded({
        'reviewer_id':'','review_date':'','review_method':'human_independent',
        'independent_of_generation':None,'policy_position':'','notes':''}))
    manifest={'version':'blinded_review_v1','dataset_sha256':sha(dataset.read_bytes()),'selected_cases':len(key),
        'selection':'One seeded example per variant, development split only; no performance-based selection.',
        'seed':seed,'cases_sha256':sha(public_raw),'expected_sha256':sha((private/'expected.json').read_bytes()),
        'coverage':{'variants':len(groups),'families':len({k['family_id'] for k in key}),
                    'truth_states':dict(Counter(k['evaluation_labels']['endpoints']['threat_activity']['truth'] for k in key))},
        'scope':'Representative policy/case review only. New or changed families need recurring review; no final-test or expert-equivalence claim.'}
    (output/'manifest.json').write_bytes(encoded(manifest))
    kinds=sorted(ObservedOutcome.model_fields['kind'].annotation.__args__)
    instructions='''# Independent annotation review

Only this reviewer folder is intended for the reviewer. Do not inspect the
maintainer answer key or project labels before completing the exercise.
Records and approval trust are simulated; assess the stated policy, not whether
these are authentic captures. Wrapper IDs, expected answers, family/variant
names, architecture and agent outputs are withheld. Visible source content can
still reveal the case type, so this is wrapper blinding, not proven full blinding.

Read each case in cases.jsonl and complete every row in responses.csv. For each
endpoint specify truth and answerability separately:

- Truth: supported_positive, supported_negative, insufficient_evidence, out_of_scope.
- Answerability: answerable, unanswerable, out_of_scope. A latent positive world
  fact need not be answerable from the observations; explain any such distinction.
- Threat activity: a policy-defined attack attempt/request; not successful compromise.
- Threat association: the same-victim threat interaction under the stated protocol;
  benign co-occurrence or shared infrastructure is insufficient.
- Causation and vulnerability applicability require their own supporting facts;
  do not turn an untested endpoint into a negative or infer host safety.

Use semicolon-separated outcome_types from this vocabulary:
'''+', '.join(kinds)+'''.

Use notes to flag missing/contradictory evidence, policy ambiguities, questionable
trust/time assumptions and any counterexample. Approval coverage includes every
action/method/path/request/host/account/reference/window dimension. The current
policy uses sender Date as synthetic delivery time and stipulates approval
authenticity; explicitly judge whether these scoped assumptions are acceptable.

Complete reviewer_declaration.template.json under a new filename. Supply your
reviewer ID/date, independently declare whether you participated in generation,
and set policy_position to accepted, conditional or rejected, with conditions
or objections in notes. This form records a declaration, not verified identity.
Do not describe an LLM-generated response as an independent human review.

Do not overwrite the original dataset or adjudicate by copying expected labels.
The maintainer will compare answers, retain disagreements and request explicit
adjudication/corrections. Agreement on this sample does not approve later changes.
'''
    (public/'INSTRUCTIONS.md').write_text(instructions,encoding='utf-8')
    with zipfile.ZipFile(output/'reviewer_packet.zip','w',compression=zipfile.ZIP_DEFLATED) as archive:
        for file in sorted(public.iterdir()):archive.write(file,arcname=file.name)
    return manifest


def assess(packet,responses,declaration,output):
    packet,output=Path(packet),Path(output)
    if output.exists():raise ValueError('Review assessments are immutable')
    manifest=json.loads((packet/'manifest.json').read_text())
    if sha((packet/'reviewer/cases.jsonl').read_bytes())!=manifest['cases_sha256'] or sha((packet/'maintainer/expected.json').read_bytes())!=manifest['expected_sha256']:
        raise ValueError('Changed review packet/key')
    declared=json.loads(Path(declaration).read_text(encoding='utf-8'))
    if (declared.get('review_method')!='human_independent' or declared.get('independent_of_generation') is not True or
            not declared.get('reviewer_id','').strip() or not declared.get('review_date','').strip() or
            declared.get('policy_position') not in ('accepted','conditional','rejected')):
        raise ValueError('Independent human reviewer declaration and explicit policy position are required')
    if declared['policy_position']!='accepted' and not declared.get('notes','').strip():raise ValueError('Policy conditions/objections require notes')
    with Path(responses).open(newline='',encoding='utf-8-sig') as f:rows=list(csv.DictReader(f))
    key={k['review_id']:k for k in json.loads((packet/'maintainer/expected.json').read_text())}
    if len(rows)!=len(key) or {r.get('review_id') for r in rows}!=set(key):raise ValueError('Every selected unique review ID is required')
    vocabulary=set(ObservedOutcome.model_fields['kind'].annotation.__args__)
    disagreement=[];agreement=Counter()
    for row in rows:
        rid=row['review_id'];expected=key[rid]
        for endpoint in ENDPOINTS:
            truth,answer=row.get(endpoint+'_truth'),row.get(endpoint+'_answerability')
            if truth not in STATES:raise ValueError('Incomplete/invalid review truth; no successful-subset scoring')
            actual=EndpointLabel(truth=truth,answerability=answer,reason='Independent review response',policy='human_review')
            original=expected['evaluation_labels']['endpoints'][endpoint]
            same=actual.truth==original['truth'] and actual.answerability==original['answerability']
            agreement[endpoint]+=same
            if not same:disagreement.append({'review_id':rid,'endpoint':endpoint,'reviewer':actual.model_dump(),
                                           'original':original,'notes':row.get('notes','')})
        kinds=set(filter(None,(k.strip() for k in row.get('outcome_types','').split(';'))))
        if not kinds or not kinds<=vocabulary:raise ValueError('Every row needs explicit valid outcome types')
        expected_kinds={o['kind'] for o in expected['security_outcomes']['outcomes']}
        if kinds!=expected_kinds:disagreement.append({'review_id':rid,'endpoint':'observed_outcomes',
            'reviewer':sorted(kinds),'original':sorted(expected_kinds),'notes':row.get('notes','')})
    result={'status':'review_recorded_adjudication_pending','dataset_sha256':manifest['dataset_sha256'],
            'reviewer_declaration':declared,'declaration_identity_independently_verified':False,
            'reviewed_cases':len(rows),'agreement_counts':dict(agreement),'disagreements':disagreement,
            'responses_sha256':sha(Path(responses).read_bytes()),'packet_manifest_sha256':sha((packet/'manifest.json').read_bytes()),
            'automatic_issue_closure':False,'scope':manifest['scope']}
    output.parent.mkdir(parents=True,exist_ok=True);output.write_bytes(encoded(result));return result
