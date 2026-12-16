"""Capture and replay immutable lab observations without inventing ground truth."""
import hashlib
import ftplib
import ipaddress
import json
import re
import shutil
import subprocess
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from tools.evidence import record


def probe_anonymous_ftp(target, port=21):
    """One anonymous login, no file transfer and no vulnerability trigger."""
    result = {'target': target, 'port': port, 'observed_at': datetime.now(timezone.utc).isoformat(),
              'operation': 'single_anonymous_authentication', 'anonymous_login_allowed': None}
    client = ftplib.FTP(timeout=10)
    try:
        result['banner'] = client.connect(target, port)
        try:
            result['response'] = client.login('anonymous', 'lab-verification@example.invalid')
            result['anonymous_login_allowed'] = True
        except ftplib.error_perm as exc:
            result['response'] = str(exc)
            if str(exc).startswith('530'):
                result['anonymous_login_allowed'] = False
        result['status'] = 'complete' if result['anonymous_login_allowed'] is not None else 'unknown'
    except (OSError, EOFError, ftplib.Error) as exc:
        result.update(status='unavailable', error=str(exc), error_type=type(exc).__name__)
    finally:
        client.close()
    return result


def parse_scan(raw, target, observed_at):
    root = ET.fromstring(raw)
    if root.tag != 'nmaprun':
        raise ValueError('Expected Nmap XML')
    target_ip = str(ipaddress.ip_address(target.removesuffix('/32')))
    hosts = {}
    for node in root.findall('host'):
        address = next((a.get('addr') for a in node.findall('address') if a.get('addrtype') == 'ipv4'), None)
        if address != target_ip:
            continue
        status = node.find('status')
        services = []
        for port in node.findall('./ports/port'):
            state, service = port.find('state'), port.find('service')
            services.append({'port': int(port.get('portid')), 'protocol': port.get('protocol'),
                             'state': state.get('state', 'unknown') if state is not None else 'unknown',
                             **{key: service.get(key, '') if service is not None else ''
                                for key in ('name', 'product', 'version', 'extrainfo')},
                             'cpe': [c.text for c in service.findall('cpe')] if service is not None else []})
        discovery = status.get('state', 'unknown') if status is not None else 'unknown'
        reason = status.get('reason', 'unknown') if status is not None else 'unknown'
        confirmed = any(s['state'] in ('open', 'closed') for s in services) or (discovery == 'up' and reason not in ('user-set','unknown'))
        hosts[address] = {'status': 'up' if confirmed else ('unknown' if discovery == 'up' else discovery),
                          'discovery_status': discovery, 'discovery_reason': reason,
                          'reachability_confirmed': confirmed,
                          'services': services, 'observed_at': observed_at}
    completed = root.find('./runstats/finished')
    data = {'status': 'partial' if hosts else 'unavailable', 'hosts': hosts,
            'coverage': {'target': target, 'scan_arguments': root.get('args'),
                         'scaninfo': [n.attrib for n in root.findall('scaninfo')],
                         'finished': completed.attrib if completed is not None else {},
                         'limitations': 'Selected TCP observations only. Closed/filtered/absent hosts do not establish vulnerability-free status. No CVE applicability inferred.'}}
    if not hosts:
        data['error'] = 'No host observations for the requested target'
    evidence = [record('ip', host, json.dumps(details), details['observed_at'], role='scanned_host')
                for host, details in hosts.items()]
    return {'data': data, 'evidence': evidence}


def capture(lab_file, vm_name, state_id, library='data/ip_library', ports='21,22,80,443,3389,8080', ftp_probe=False, service_detection=True):
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', state_id):
        raise ValueError('State ID must use letters, numbers, hyphens or underscores')
    numbers = ports.split(',')
    if not numbers or any(not p.isdecimal() or not 1 <= int(p) <= 65535 for p in numbers):
        raise ValueError('Ports must be a comma-separated list of TCP port numbers')
    if ftp_probe and '21' not in numbers:
        raise ValueError('FTP probe requires port 21 in the scan coverage')
    lab = json.loads(Path(lab_file).read_text(encoding='utf-8'))
    vm = lab['vms'][vm_name]
    target = str(ipaddress.ip_address(vm['ip']))
    if ipaddress.ip_address(target) not in ipaddress.ip_network(lab['network']):
        raise ValueError('Target is outside the declared lab network')
    # Verify the running VM is still attached solely to the isolated interface.
    vbox = lab['vboxmanage']
    info = subprocess.run([vbox, 'showvminfo', vm['name'], '--machinereadable'],
                          capture_output=True, text=True, check=True).stdout
    values = dict(line.split('=', 1) for line in info.splitlines() if '=' in line)
    if values.get('VMState') != '"running"' or values.get('nic1') != '"hostonly"':
        raise ValueError('Lab VM must be running with its first adapter in host-only mode')
    for i in range(2,9):
        if values.get(f'nic{i}', '"none"') not in ('"none"', '"null"'):
            raise ValueError('Additional VM network adapter found; refusing capture')
    if values.get('hostonlyadapter1', '').strip('"') != lab['adapter']:
        raise ValueError('VM is attached to a different host-only adapter')
    nmap = shutil.which('nmap')
    if not nmap:
        raise ValueError('Nmap is not installed or not on PATH')
    stamp = datetime.now(timezone.utc).isoformat()
    identifier = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'_'+uuid.uuid4().hex[:8]
    directory = Path(library)/identifier
    directory.mkdir(parents=True, exist_ok=False)
    raw_path = directory/'scan.xml'
    args = [nmap, '-sT', *(['-sV'] if service_detection else []), '-Pn', '-n', '-p', ports, '--host-timeout', '120s',
            '--max-retries', '1', '-oX', str(raw_path), target]
    result = subprocess.run(args, capture_output=True, text=True, timeout=180)
    (directory/'scanner.txt').write_text(result.stdout+'\n'+result.stderr, encoding='utf-8')
    if result.returncode or not raw_path.exists():
        raise ValueError(f'Scan failed; diagnostic output retained at {directory}')
    observation = parse_scan(raw_path.read_bytes(), target, stamp)
    artifacts = ['scan.xml', 'observation.json', 'scanner.txt']
    if ftp_probe:
        probe = probe_anonymous_ftp(target)
        (directory/'ftp-probe.json').write_text(json.dumps(probe, indent=2), encoding='utf-8')
        observation['data']['protocol_observations'] = [probe]
        observation['evidence'].append(record('ip', target+':21:anonymous-authentication',
                                              json.dumps(probe), probe['observed_at'], role='protocol_observation'))
        artifacts.append('ftp-probe.json')
    (directory/'observation.json').write_text(json.dumps(observation, indent=2), encoding='utf-8')
    manifest = {'schema_version': 1, 'observation_id': identifier, 'observed_at': stamp,
                'target': target+'/32', 'state_id': state_id, 'split_group': vm['image_family'],
                'vm_name': vm['name'], 'image_provenance': vm.get('image_provenance'),
                'snapshot_state': subprocess.run([vbox,'snapshot',vm['name'],'list','--machinereadable'],
                                                 capture_output=True,text=True).stdout,
                'virtualbox_configuration': values, 'scan_command': args,
                'nmap_version': subprocess.run([nmap,'--version'],capture_output=True,text=True).stdout,
                'artifacts': {name: hashlib.sha256((directory/name).read_bytes()).hexdigest()
                              for name in artifacts},
                'ground_truth': {'review_status': 'unreviewed', 'expected_verdict': None,
                                 'tested_property': None, 'verification_files': []}}
    (directory/'manifest.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    return directory


def export_fixture(observation_dirs, output):
    destination = Path(output)
    if destination.exists():
        raise ValueError('Fixture output exists; choose a new version')
    result = {'mode': 'ip_only', 'ip': {}, 'provenance': {}}
    for directory in map(Path, observation_dirs):
        manifest = json.loads((directory/'manifest.json').read_text(encoding='utf-8'))
        for filename, expected in manifest['artifacts'].items():
            # Manifest paths are single local artifact names, never arbitrary reads.
            if Path(filename).name != filename or filename not in ('scan.xml','observation.json','scanner.txt','ftp-probe.json'):
                raise ValueError('Invalid observation artifact name')
            if hashlib.sha256((directory/filename).read_bytes()).hexdigest() != expected:
                raise ValueError(f'Observation artifact changed: {directory/filename}')
        key = hashlib.sha256(manifest['target'].encode()).hexdigest()
        if key in result['ip']:
            raise ValueError('Two states for the same target require separate fixture packs')
        result['ip'][key] = json.loads((directory/'observation.json').read_text(encoding='utf-8'))
        # No ground truth, filenames, VM identity or review notes go to the model.
        result['provenance'][key] = {'observation_id': manifest['observation_id'], 'state_id': manifest['state_id']}
    if not result['ip']:
        raise ValueError('At least one captured observation is required')
    destination.parent.mkdir(parents=True,exist_ok=True)
    destination.write_text(json.dumps(result,indent=2),encoding='utf-8')
    return destination
