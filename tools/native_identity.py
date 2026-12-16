"""Public source codecs and identity graph resolution; no labels or generators.

Shared low-level policy primitives, not independent annotation validation.
The separate semantic checker implements its own parser and path algorithm.
"""
import csv
import io
import json
from datetime import datetime, timezone


def utc_time(value):
    if not value or value == "Unknown":
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else None
    except (ValueError, TypeError):
        return None


def encode_native(rows, format_id):
    if format_id == 'json_array':
        return json.dumps(rows, sort_keys=True, ensure_ascii=False, indent=2) + '\n'
    if format_id == 'pipe_key_json_value':
        if any('|' in str(value) or '\n' in str(value) or '\r' in str(value) for row in rows for value in row.values()):
            raise ValueError('Unsupported embedded native-record separator')
        return ''.join('|'.join(k + '=' + json.dumps(v, ensure_ascii=False, separators=(',', ':'))
                                for k, v in sorted(row.items())) + '\n' for row in rows)
    if format_id == 'csv_json_cells':
        stream = io.StringIO(newline='')
        columns = sorted({k for row in rows for k in row})
        writer = csv.DictWriter(stream, columns, lineterminator='\n')
        writer.writeheader()
        writer.writerows({k: json.dumps(v, ensure_ascii=False, separators=(',', ':')) for k, v in row.items()} for row in rows)
        return stream.getvalue()
    raise ValueError('Unknown native source format')



def decode_native(text, format_id):
    if format_id == 'json_array':
        rows = json.loads(text)
    elif format_id == 'pipe_key_json_value':
        rows = []
        for line in text.splitlines():
            if not line:
                continue
            row = {}
            for item in line.split('|'):
                key, value = item.split('=', 1)
                if key in row or not key:
                    raise ValueError('Repeated or missing native key')
                row[key] = json.loads(value)
            rows.append(row)
    elif format_id == 'csv_json_cells':
        reader = csv.DictReader(io.StringIO(text, newline=''))
        if not reader.fieldnames or len(reader.fieldnames) != len(set(reader.fieldnames)):
            raise ValueError('Missing or duplicate native columns')
        rows = []
        for row in reader:
            if None in row or any(v is None for v in row.values()):
                raise ValueError('Native CSV row width mismatch')
            rows.append({k: json.loads(v) for k, v in row.items() if v != ''})
    else:
        raise ValueError('Unknown native source format')
    if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
        raise ValueError('Native source must encode record objects')
    return rows



def native_entries(text, format_id):
    rows = decode_native(text, format_id)
    if format_id == 'json_array':
        return rows, [json.dumps(r, sort_keys=True, ensure_ascii=False) for r in rows]
    lines = text.splitlines()
    if format_id == 'pipe_key_json_value':
        entries = [line for line in lines if line]
    else:
        # Constructed native CSV forbids embedded record newlines. Keeping the
        # header with each row makes a cited record self-describing.
        if len(lines) != len(rows) + 1:
            raise ValueError('Unsupported multiline native CSV record')
        entries = [lines[0] + '\n' + line + '\n' for line in lines[1:]]
    return rows, entries



def hostname(value):
    return value.casefold().rstrip('.') if isinstance(value, str) else ''



def resolve_endpoint(network, name, port, at):
    """Return a coherent endpoint and all supporting source-row indices, or None."""
    if at is None or not network or isinstance(port, bool) or not isinstance(port, int):
        return None

    def walk(current, stack):
        current = hostname(current)
        if not current or current in stack:
            return None
        applicable = []
        for index, row in enumerate(network):
            if hostname(row.get('dns_name')) != current:
                continue
            capture, low, high = map(utc_time, (row.get('timestamp'), row.get('binding_valid_from'), row.get('binding_valid_until')))
            if any(t is None for t in (capture, low, high)) or not low <= capture <= high:
                return None
            if low <= at <= high and capture <= at:
                applicable.append((index, row))
        if not applicable:
            return None
        endpoints = set(); support = set()
        for index, row in applicable:
            kind = row.get('record_type')
            if kind == 'alias':
                child = walk(row.get('alias_target'), stack | {current})
                if child is None:
                    return None
                endpoint, indices = child
                support.update(indices)
            elif kind == 'address_binding':
                endpoint = (row.get('address'), port)
            elif kind == 'service_translation':
                if row.get('service_port') != port:
                    continue
                endpoint = (row.get('address'), row.get('destination_port'))
            else:
                return None
            if not endpoint[0] or isinstance(endpoint[1], bool) or not isinstance(endpoint[1], int) or not 1 <= endpoint[1] <= 65535:
                return None
            endpoints.add(endpoint); support.add(index)
        return (endpoints.pop(), sorted(support)) if len(endpoints) == 1 else None

    return walk(name, set())

