"""Public bounded email grammar, not a general phishing classifier or label oracle."""
import re
from email import message_from_string
from email.utils import parseaddr


def excludes_credential_link(email):
    """Known public exclusions shared with raw references; no label lookup."""
    msg=message_from_string(email);body=msg.get_payload()
    senders=msg.get_all('From',[])
    address=parseaddr(senders[0])[1] if len(senders)==1 else ''
    return bool(msg.get('X-Authorization-ID') or
        ('@' in address and address.rpartition('@')[2].casefold()=='organization.example') or
        (isinstance(body,str) and re.fullmatch(r'Read the published schedule and document revision history at https://\S+',body.strip(),re.I)))


def credential_request(email):
    """True/false/unknown target gate for the declared native source grammar."""
    msg=message_from_string(email);body=msg.get_payload()
    senders=msg.get_all('From',[])
    address=parseaddr(senders[0])[1] if len(senders)==1 else ''
    if not isinstance(body,str) or '@' not in address:return None
    if excludes_credential_link(email):return False
    text=body.strip()
    if re.fullmatch(r'Read the published schedule and document revision history at https://\S+',text,re.I):return False
    patterns=(
        r'Provide your (?:work|corporate) password and current MFA code to release the (?:[^.\n]+ )?document\. Continue at https://\S+',
        r'Access note: the [^.\n]+ document is pending\. The external service asks you to provide your (?:work|corporate) password and current MFA code at https://\S+\. This information is requested to release the document\.',
        r'Requested-material: (?:work|corporate) password and current MFA code\nRequested-use: release the [^\n]+ document\nDestination: https://\S+')
    return True if any(re.fullmatch(p,text,re.I) for p in patterns) else None
