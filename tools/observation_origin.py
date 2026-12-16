"""Visible origin annotations without changing source records or evidence IDs."""
import json


def report_origin(report):
    value=report.get('structured_data',{}).get('observation_origin','unknown')
    return value if value in ('synthetic','measured','recorded','derived') else 'unknown'


def source_origins(result):
    return {d:sorted({report_origin(r) for r in result.get(d+'_reports',[])}) or ['unknown']
            for d in ('email','log','ip')}


def notice(origins):
    text='OBSERVATION ORIGINS: '+json.dumps(origins,sort_keys=True)
    if any('synthetic' in values for values in origins.values()):
        text+='\nSYNTHETIC EVIDENCE: Simulated source assertions, including name bindings, receiver clocks and certificate metadata. These are not empirical captures.'
    if any('unknown' in values for values in origins.values()):
        text+='\nUnspecified origin does not establish that an observation was measured.'
    return text
