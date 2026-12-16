"""Explicit credential channels; research field names are evidence, not secrets."""
import os
import re
from urllib.parse import urlsplit,urlunsplit,parse_qsl,urlencode

VERSION='artifact_redaction_v2'
VARIABLES=('OPENROUTER_API_KEY','GROQ_API_KEY','ELASTICSEARCH_API_KEY','JUDGE_API_KEY')
MARKER='[REDACTED]'
SENSITIVE=re.compile(r'authorization|cookie|api[-_]?key|access_token|refresh_token|password|secret|credential',re.I)
HEADER=re.compile(r'authorization|cookie|api[-_]?key|(?:access|refresh|auth|session|security|csrf|xsrf)[-_]?token|^(?:x[-_])?token$|password|secret|credential',re.I)
BEARER=re.compile(r"(?i)\bBearer\s+[^\s\"'<>]+")


def redact(value,channel='research'):
    if channel not in ('research','transport','error','configuration'):raise ValueError('Unknown redaction channel')
    secrets=sorted({os.getenv(name) for name in VARIABLES if os.getenv(name)},key=len,reverse=True)
    changes=[]
    def note(path,reason):
        for secret in secrets:path=path.replace(secret,MARKER)
        item={'path':path,'reason':reason}
        if item not in changes:changes.append(item)
    def url(text,path):
        try:
            parts=urlsplit(text);netloc=parts.netloc;changed=False
            if '@' in netloc and netloc.rsplit('@',1)[0]!='redacted-credential':
                netloc='redacted-credential@'+netloc.rsplit('@',1)[1];changed=True;note(path,'transport_url_userinfo')
            query=[]
            for key,val in parse_qsl(parts.query,keep_blank_values=True):
                if (SENSITIVE.search(key) or key.lower() in ('key','token','auth')) and val!=MARKER:
                    val=MARKER;changed=True;note(path,'transport_url_credential_parameter')
                query.append((key,val))
            return urlunsplit((parts.scheme,netloc,parts.path,urlencode(query),parts.fragment)) if changed else text
        except ValueError:
            note(path,'invalid_transport_url');return MARKER
    def string(text,path,mode):
        for secret in secrets:
            if secret in text:text=text.replace(secret,MARKER);note(path,'configured_credential_value')
        if mode in ('error','configuration'):
            clean=BEARER.sub('Bearer '+MARKER,text)
            if clean!=text:note(path,'credential_syntax_in_transport_diagnostic')
            text=re.sub(r'https?://[^\s\"\'<>]+',lambda m:url(m.group(),path),clean)
        return text
    def headers(value,path):
        if not isinstance(value,dict):return walk(value,path,'error')
        result={}
        for key,val in value.items():
            name=string(str(key),path+'.<header>','research')
            if HEADER.search(str(key)):
                result[name]=MARKER
                if val!=MARKER:note(path+'.'+str(key),'transport_credential_header')
            else:result[name]=walk(val,path+'.'+str(key),'error')
        return result
    def walk(value,path,mode):
        if isinstance(value,dict):
            out={}
            for key,val in value.items():
                name=string(str(key),path+'.<key>','research');child=path+'.'+str(key)
                if mode=='transport' and key=='headers':out[name]=headers(val,child)
                elif mode=='transport' and key=='url':out[name]=url(string(str(val),child,'research'),child)
                elif mode in ('error','configuration') and key in ('headers','response_headers'):out[name]=headers(val,child)
                elif mode in ('error','configuration') and SENSITIVE.search(str(key)):
                    out[name]=MARKER
                    if val!=MARKER:note(child,'transport_diagnostic_credential_field')
                elif mode=='transport' and key=='body' and isinstance(val,dict) and 'error' in val:
                    out[name]={k:walk(v,child+'.'+str(k),'error' if k=='error' else 'research') for k,v in val.items()}
                else:out[name]=walk(val,child,'research' if mode=='transport' else mode)
            return out
        if isinstance(value,(list,tuple)):return [walk(v,path+'['+str(i)+']',mode) for i,v in enumerate(value)]
        if isinstance(value,str):return string(value,path,mode)
        if value is None or isinstance(value,(bool,int,float)):return value
        return string(str(value),path,mode)
    clean=walk(value,'$',channel)
    return clean,{'version':VERSION,'channel':channel,'changed':bool(changes),'changes':changes,
                  'scope':'Explicit credential masking only. Research names and synthetic bearer examples preserved; configured credential values always masked. No original secret values stored in this manifest.'}


def sanitize(value):return redact(value)[0]


def sanitize_error(value):return redact(value,'error')[0]


def annotated(value,channel='research'):
    clean,manifest=redact(value,channel)
    if not isinstance(clean,dict):return clean
    prior=clean.get('_credential_redaction',{})
    if isinstance(prior,dict) and prior.get('version')==VERSION:
        combined=prior.get('changes',[])+manifest['changes']
        manifest['changes']=[]
        for item in combined:
            if item not in manifest['changes']:manifest['changes'].append(item)
        manifest['changed']=bool(manifest['changes'])
    clean['_credential_redaction']=manifest
    return clean
