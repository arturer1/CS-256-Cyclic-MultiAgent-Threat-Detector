"""Public-record citation-role diagnostics, never annotation-based runtime repair."""
import re

VERSION='citation_roles_v1'
SCOPE='Presence of cited source roles only, not correct account/path/time/endpoint, complete alias proof or semantic support. No score/answer/citation changes.'


def inspect_links(finding,records):
    available={r['evidence_id']:r for r in records}
    links=[]
    for index,link in enumerate(finding.get('interactions',[])):
        cited=[available[i] for i in link.get('evidence_ids',[]) if i in available]
        email=[r for r in cited if r.get('domain')=='email']
        checks={
            'recipient_header':any(re.match(r'^To\s*:',r.get('raw_entry',''),re.I) for r in email),
            'solicitation_url_record':any(r.get('role')=='email_artifact' and
                not re.match(r'^(?:from|to|cc|bcc|subject|date|reply-to|return-path|message-id|received|x-[\w-]+)\s*:',r.get('raw_entry',''),re.I) and
                re.search(r'https?://',r.get('raw_entry',''),re.I) for r in email),
            'receiver_observation':any(r.get('role')=='receiver_observation' for r in email),
            'anchored_execution':any(r.get('domain')=='log' and r['evidence_id']==link.get('log_evidence_id') for r in cited),
            'network_observation':any(r.get('domain')=='ip' for r in cited)}
        links.append({'interaction':index,'role_presence':checks,'all_roles_present':all(checks.values()),
                      'missing_roles':[k for k,v in checks.items() if not v]})
    return {'version':VERSION,'links':links,'links_with_all_roles':sum(l['all_roles_present'] for l in links),
            'links_with_missing_roles':sum(not l['all_roles_present'] for l in links),'scope':SCOPE}
