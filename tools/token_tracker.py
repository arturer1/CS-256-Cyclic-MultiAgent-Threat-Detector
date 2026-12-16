"""Known token counts only; missing provider fields are never invented zeros."""
FIELDS=('input_tokens','output_tokens','total_tokens')


def valid_count(value):
    return isinstance(value,int) and not isinstance(value,bool) and value>=0


def normalize_usage(usage):
    if not isinstance(usage,dict):return {}
    result={}
    for key,alias in (('input_tokens','prompt_tokens'),('output_tokens','completion_tokens'),('total_tokens','total_tokens')):
        value=usage.get(key,usage.get(alias))
        if valid_count(value):result[key]=value
    if 'input_tokens' in result and 'output_tokens' in result:
        summed=result['input_tokens']+result['output_tokens']
        if 'total_tokens' not in usage or usage['total_tokens'] is None:result['total_tokens']=summed
        elif result.get('total_tokens')!=summed:result.pop('total_tokens',None)
    return result


def extract_token_usage(response):
    # Raw provider metadata precedes SDK fields that may fill omitted counts.
    metadata=getattr(response,'response_metadata',None)
    if isinstance(metadata,dict):
        for name in ('token_usage','usage'):
            if isinstance(metadata.get(name),dict):return normalize_usage(metadata[name]) or None
    return normalize_usage(getattr(response,'usage_metadata',None)) or None


def aggregate_token_usage(existing_usage,new_usage):
    """Sum known per-field values; totals are partial unless coverage proves otherwise."""
    result={k:v for k,v in (existing_usage or {}).items() if k in FIELDS and valid_count(v)}
    for key,value in (new_usage or {}).items():
        if key in FIELDS and valid_count(value):result[key]=result.get(key,0)+value
    return result
