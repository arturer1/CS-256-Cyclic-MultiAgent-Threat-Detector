"""Judge frozen evaluation artifacts; never mutate detector results or feed back."""
import hashlib
import csv
import json
import random
import time
import uuid
from pathlib import Path
from datetime import datetime, timezone

from judge.config import JudgeConfig, get_judge_llm
from judge.rubric import RUBRIC, VERSION
from judge.schema import CRITERIA, JudgeAssessment
from tools.audit import audit_sink, start_sink, transport_sink, exception_details,sanitize_error
from tools.reporting import ScenarioRecorder, write_json
from tools.structured_llm import invoke_validated
from tools.token_tracker import aggregate_token_usage

EVIDENCE_FIELDS = ("evidence_id","domain","raw_entry","timestamp","entities","user_id",
                   "source_ip","destination_ip","action","outcome","alerts","ids_alert")


def load_candidate(path):
    """Read without changing original reports; disclose credential masking."""
    from tools.redaction import redact,VERSION as REDACTION_VERSION
    path=Path(path);raw=path.read_bytes();row=json.loads(raw)
    clean,manifest=redact(row)
    sidecar=path.with_name(path.name+'.redaction.json')
    recorded=None
    if sidecar.exists():
        recorded=json.loads(sidecar.read_text(encoding='utf-8'))
        if recorded.get('version')!=REDACTION_VERSION or recorded.get('artifact_sha256')!=hashlib.sha256(raw).hexdigest():
            raise ValueError('Research-redaction sidecar does not match saved candidate')
    if manifest['changed'] or (recorded and (recorded.get('changed') or recorded.get('prior_redaction_history'))):
        clean['_research_redaction_present']=True
    if clean.get('evaluation_identity',{}).get('redaction_policy')!=REDACTION_VERSION:
        clean['_legacy_redaction_unverified']=True
    return clean


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def build_payload(row):
    """Withhold wrapper labels, filenames, architecture and trace from evaluators."""
    from tools.redaction import redact
    row,redactions=redact(row)
    if redactions['changed']:row['_research_redaction_present']=True
    result = row.get("result")
    if not result or not result.get("threat_narrative"):
        raise ValueError("No completed final report to judge")
    from tools.observation_origin import source_origins,report_origin,notice
    origins=source_origins(result)
    evidence, reports, availability = {}, {}, {}
    for domain in ("email","log","ip"):
        items = result.get(domain + "_reports", [])
        if not items:
            continue
        # Source and implementation names are not part of the candidate text.
        reports[domain] = "\n\n".join(r.get("raw_analysis", "") + "\n" + json.dumps(r.get("finding", {}), ensure_ascii=False) for r in items)
        properties=[a for r in items for a in r.get('property_assessments',[])]
        if properties:
            reports[domain]+='\nSCOPED PROPERTY ASSESSMENTS:\n'+json.dumps(properties,ensure_ascii=False)
        availability[domain] = items[-1].get("structured_data", {}).get("status", "complete")
        for report in items:
            for item in report.get("evidence", []):
                evidence[item["evidence_id"]] = {k:item[k] for k in EVIDENCE_FIELDS if k in item}
                evidence[item['evidence_id']]['observation_origin']=report_origin(report)
    if not evidence:
        raise ValueError("No source evidence available for grounded judging")
    reports["final"] = result["threat_narrative"]
    payload = {"reports":reports, "source_evidence":list(evidence.values()), "source_availability":availability,
               'observation_origins':origins,'observation_origin_notice':notice(origins)}
    if result.get('assessment_context'):
        payload['assessment_context'] = result['assessment_context']
    if row.get('_research_redaction_present'):
        payload['redaction_notice']={'research_values_masked':True,
            'scope':'Configured credential values were masked in supplied/stored research artifacts. Treat masked literals as unknown; do not infer literal equality or corroboration from the shared placeholder. No architecture, labels, paths or trace details are supplied by this notice.'}
    if row.get('_legacy_redaction_unverified'):
        payload.setdefault('redaction_notice',{})['legacy_source_fidelity_unverified']=True
        payload['redaction_notice']['legacy_scope']='The historical logger policy may have masked research fields. Missing literal facts cannot be reconstructed or assumed unchanged. Treat masked literals as unknown.'
    return payload


def validate_assessment(assessment, payload):
    evidence = {e["evidence_id"]:e for e in payload["source_evidence"]}
    reports = payload["reports"]
    def citations(ids):
        if not set(ids) <= set(evidence):
            raise ValueError("Judge cited an unknown evidence ID")
    for criterion in CRITERIA:
        rating = getattr(assessment, criterion)
        citations(rating.evidence_ids)
        if any(not quote.strip() or not any(quote in text for text in reports.values()) for quote in rating.report_quotes):
            raise ValueError("Judge rating quote does not occur in the supplied reports")
        if rating.score is not None and not rating.report_quotes:
            raise ValueError("Scored criteria require exact report quotes")
        if criterion in ("grounding","correlation_reasoning") and rating.score is not None and not rating.evidence_ids:
            raise ValueError("Grounding/correlation ratings require source citations or a null score")
        if assessment.status == "insufficient_evidence" and rating.score is not None:
            raise ValueError("Insufficient-evidence assessments must use null scores")
    if assessment.status == "insufficient_evidence" and not assessment.limitations:
        raise ValueError("Explain why evidence is insufficient")
    if assessment.status == "assessed" and not any(getattr(assessment,c).score is not None for c in CRITERIA):
        raise ValueError("Assessed reports require at least one assessable criterion")
    seen = set()
    for claim in assessment.claims:
        identity = (claim.report,claim.quote,claim.claim_type,claim.assertion)
        if identity in seen:
            raise ValueError("Duplicate judge claim review")
        seen.add(identity)
        citations(claim.evidence_ids)
        if claim.report not in reports or claim.quote not in reports[claim.report]:
            raise ValueError("Judge claim quote does not occur in its attributed report")
        if (claim.claim_type == "factual") != (claim.assertion == "not_applicable"):
            raise ValueError("Only correlation claims can assert linked/unlinked")
        if claim.assessment in ("supported","contradicted") and not claim.evidence_ids:
            raise ValueError("Supported/contradicted claims require source citations")
        if claim.claim_type == "correlation" and claim.assessment == "supported":
            domains = {evidence[i]["domain"] for i in claim.evidence_ids}
            if len(domains) < 2:
                raise ValueError("Supported correlation conclusions require two source domains")


def summarize(rows):
    usable = [r for r in rows if r["status"] == "success"]
    assessed = [r for r in usable if r["assessment"]["status"] == "assessed"]
    criteria = {}
    for criterion in CRITERIA:
        scores = [r["assessment"][criterion]["score"] for r in assessed if r["assessment"][criterion]["score"] is not None]
        criteria[criterion] = {"scored":len(scores), "mean":sum(scores)/len(scores) if scores else None,
                               'candidates':len(rows),'unscored':len(rows)-len(scores),
                               'coverage_percent':100*len(scores)/len(rows) if rows else None,
                               'denominator_policy':'Mean conditional on scored ratings; no score is imputed for failure, insufficient evidence or missing report. Not detector accuracy.',
                               "scale":"1–5; ordinal LLM rubric rating, not accuracy"}
    links = [c for r in usable for c in r["assessment"]["claims"] if c["claim_type"] == "correlation" and c["assertion"] == "linked"]
    counts = {name:sum(c["assessment"] == name for c in links) for name in
              ("supported","contradicted","unsupported","insufficient_evidence")}
    return {"candidates":len(rows), "assessed":len(assessed),
            "insufficient_evidence":len(usable)-len(assessed),
            "failed":sum(r["status"] == "failed" for r in rows), "skipped":sum(r["status"] == "skipped" for r in rows),
            "dry_run":sum(r["status"] == "dry_run" for r in rows), "criteria":criteria,
            "positive_link_claims":{"reviewed":len(links), **counts,
                "supported_fraction_all_reviewed":counts["supported"]/len(links) if links else None,
                "denominator":"All judge-extracted positive link claims, including insufficient evidence; completeness is not guaranteed"},
            "reported_tokens_including_failures":sum(r.get("token_usage", {}).get("total_tokens",0) for r in rows),
            "latency_seconds":sum(r.get("latency_seconds",0) for r in rows)}


def candidate_architectures(run):
    profile = run/'comparison_profile.json'
    if not profile.exists():
        return ('baseline','cyclic')
    names = json.loads(profile.read_text(encoding='utf-8')).get('architectures', [])
    if not names or len(set(names)) != len(names) or any(name not in ('baseline','baseline_revise','cyclic') for name in names):
        raise ValueError('Invalid comparison-profile architecture list')
    return tuple(names)


def paired_ratings(rows, names):
    values = {}
    for criterion in CRITERIA:
        eligible = {a: {r['source_scenario_id']: r['assessment'][criterion]['score'] for r in rows
                       if r['architecture'] == a and r['status'] == 'success' and r['assessment']['status'] == 'assessed'
                       and r['assessment'][criterion]['score'] is not None} for a in names}
        paired_ids = set.intersection(*(set(items) for items in eligible.values()))
        values[criterion] = {'paired_cases': len(paired_ids), **{
            a: sum(eligible[a][key] for key in paired_ids)/len(paired_ids) if paired_ids else None for a in names}}
    return values


def judge_saved_run(run_directory, config=None, dry_run=False, llm=None, seed=42):
    evaluation_started=time.perf_counter()
    run = Path(run_directory).resolve()
    if not run.is_dir():
        raise ValueError("Saved evaluation run directory not found")
    architectures = candidate_architectures(run)
    if not dry_run:
        config = config or JudgeConfig.from_env()
        config.validate(require_key=llm is None)
    elif config is not None:
        config.validate(require_key=False)
    # Read ONLY original architecture rows. Never consume prior judge artifacts.
    candidates = []
    for architecture in architectures:
        for path in sorted((run/architecture).glob("[0-9][0-9][0-9][0-9].json")):
            candidates.append((architecture,path,load_candidate(path)))
    if not candidates:
        raise ValueError("No baseline/cyclic scenario artifacts found in this run")
    identities = [(a,r.get("scenario_id")) for a,p,r in candidates]
    if len(set(identities)) != len(identities):
        raise ValueError("Duplicate scenario IDs within an architecture prevent paired judging")
    random.Random(seed).shuffle(candidates)
    judge_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "_" + uuid.uuid4().hex[:8]
    output = run/"judge"/judge_id
    output.mkdir(parents=True)
    manifest = {"protocol":"LLM-judged report quality; not expert-validated accuracy", "rubric_version":VERSION,
                "rubric_hash":hashlib.sha256(RUBRIC.encode()).hexdigest(), "seed":seed,
                "judge_config":config.public() if config else None, "dry_run":dry_run, "candidates":[]}
    generator_models = {}
    for architecture in architectures:
        path = run/architecture/"summary.json"
        if path.exists():
            generator_models[architecture] = json.loads(path.read_text(encoding="utf-8")).get("model")
    manifest["generator_models"] = generator_models
    manifest["same_model_as_generator"] = bool(config and config.model in generator_models.values())
    write_json(output/"manifest.json",manifest)
    (output/"rubric.txt").write_text(RUBRIC,encoding="utf-8")
    model = llm
    rows = []
    for index,(architecture,path,source) in enumerate(candidates):
        attempt_started=time.perf_counter()
        candidate_id = uuid.uuid4().hex
        row = {"scenario_id":candidate_id, "status":"pending", "calls":[], "http_events":[], "errors":[], "token_usage":{}}
        recorder = ScenarioRecorder(output,index,row,timing_start=attempt_started)
        started = time.perf_counter()
        logging_before_graph=recorder.logging_seconds
        payload = None
        mapping = {"candidate_id":candidate_id,"architecture":architecture,"scenario_id":source.get("scenario_id"),
                   "source_path":str(path.relative_to(run)), "source_hash":hashlib.sha256(path.read_bytes()).hexdigest(),
                   "artifact":f"{index:04d}.json"}
        manifest["candidates"].append(mapping)
        write_json(output/"manifest.json",manifest)
        try:
            payload = build_payload(source)
        except ValueError as exc:
            row.update(status="skipped", errors=[str(exc)])
        if payload is not None:
            row["input_hash"] = fingerprint(payload)
            write_json(recorder.artifacts/"judge_input.json",payload)
            if dry_run:
                row["status"] = "dry_run"
            else:
                tokens = (audit_sink.set(recorder.complete),start_sink.set(recorder.start),transport_sink.set(recorder.transport))
                try:
                    model = model or get_judge_llm(config)
                    assessment, _ = invoke_validated(JudgeAssessment,payload,
                        [e["evidence_id"] for e in payload["source_evidence"]], llm=model, role="judge",
                        system_instructions=RUBRIC, token_limits=config.budget(),
                        output_validator=lambda value: validate_assessment(value,payload))
                    row.update(status="success",assessment=assessment)
                    (recorder.artifacts/"judgment.txt").write_text(json.dumps(assessment,ensure_ascii=False,indent=2),encoding="utf-8")
                except Exception as exc:
                    row.update(status="failed",errors=[sanitize_error(str(exc))],error_details=exception_details(exc))
                finally:
                    audit_sink.reset(tokens[0]);start_sink.reset(tokens[1]);transport_sink.reset(tokens[2])
        row["latency_seconds"] = time.perf_counter()-started
        logging_after_graph=recorder.logging_seconds
        for call in row["calls"]:
            row["token_usage"] = aggregate_token_usage(row["token_usage"],call.get("token_usage"))
        from tools.resource_usage import trace as usage_trace
        row['provider']=config.provider if config else 'unverified'
        row['resource_usage']=usage_trace(row,row['provider'])
        recorder.finish()
        from tools.runtime_timing import attempt as capture_timing
        row['runtime_timing']=capture_timing(row,recorder,attempt_started,started,row['latency_seconds'],logging_before_graph,logging_after_graph)
        row['runtime_timing']['processing_phase']='judge_candidate_preparation_and_assessment'
        recorder.checkpoint()
        rows.append({**row,"architecture":architecture,"source_scenario_id":source.get("scenario_id")})
        print(f"Judge candidate {index + 1}/{len(candidates)}: {row['status']}")
    summary = {"rubric_version":VERSION, "judge_config":config.public() if config else None,
               "overall":summarize(rows), "by_architecture":{a:summarize([r for r in rows if r["architecture"] == a])
                                                            for a in architectures}}
    from tools.resource_usage import summarize as usage_summary
    provider=config.provider if config else 'unverified'
    summary['resource_usage']=usage_summary(rows,provider)
    summary['resource_usage_by_architecture']={a:usage_summary([r for r in rows if r['architecture']==a],provider) for a in architectures}
    from tools.runtime_timing import summarize as timing_summary
    summary['runtime_timing']=timing_summary(rows)
    summary['runtime_timing_by_architecture']={a:timing_summary([r for r in rows if r['architecture']==a]) for a in architectures}
    summary['legacy_token_total_scope']='reported_tokens_including_failures is a known-only logical-response sum. See separate judge resource_usage coverage; it is not complete physical usage or detector cost.'
    common = {r["source_scenario_id"] for r in rows if r["architecture"] == "baseline" and r["status"] == "success"} & {
              r["source_scenario_id"] for r in rows if r["architecture"] == "cyclic" and r["status"] == "success"}
    summary["common_successful_scenarios"] = {a:summarize([r for r in rows if r["architecture"] == a and r["source_scenario_id"] in common]) for a in ("baseline","cyclic")}
    summary['paired_criteria'] = paired_ratings(rows, ('baseline','cyclic'))
    if 'baseline_revise' in architectures:
        summary['revision_control_paired_criteria'] = paired_ratings(rows, ('baseline_revise','cyclic'))
    write_json(output/"summary.json",summary)
    with (output/"summary.csv").open("w",newline="",encoding="utf-8") as stream:
        writer = csv.DictWriter(stream,fieldnames=["group","criterion","scored","mean_1_to_5"])
        writer.writeheader()
        for group,values in {"overall":summary["overall"],**summary["by_architecture"]}.items():
            for criterion,values in values["criteria"].items():
                writer.writerow({"group":group,"criterion":criterion,"scored":values["scored"],"mean_1_to_5":values["mean"]})
    from tools.runtime_timing import VERSION as TIMING_POLICY
    write_json(output/'runtime_timing.json',{'version':TIMING_POLICY,'judge_function_observed_seconds':time.perf_counter()-evaluation_started,
        'client_orchestration_concurrency':1,'scope':'Separate judge function including candidate discovery/preparation, model requests, recording and reports; excludes interpreter/import startup and this final timing write. Not detector latency or calibrated judge quality.'})
    print(f"Judge artifacts: {output}")
    return output
