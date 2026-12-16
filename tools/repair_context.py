"""Bound rejected answer context without trimming observations or adding retries."""
import hashlib
import json
import tiktoken

VERSION='bounded_rejected_answer_v1'


def conversation(messages,rejected,feedback,options,*,input_ceiling,output_tokens):
    text=rejected if isinstance(rejected,str) else json.dumps(rejected,ensure_ascii=False)
    encoder=tiktoken.get_encoding('cl100k_base')
    tokens=encoder.encode(text,disallowed_special=())
    def candidate(n):
        answer=text if n==len(tokens) else ('[Rejected assistant output: verbatim prefix only; truncated to fit the repair budget.]\n'+encoder.decode(tokens[:n],errors='ignore'))
        return messages+[('assistant',answer),('human',feedback)]
    def size(value):
        return len(encoder.encode(json.dumps({'messages':value,**options}),disallowed_special=()))
    low,high=0,min(len(tokens),output_tokens)
    if size(candidate(high))<=input_ceiling:low=high
    # A minimal conversation may itself exceed the limit; retain it for the
    # caller's explicit local rejection rather than removing source records.
    while low<high:
        middle=(low+high+1)//2
        if size(candidate(middle))<=input_ceiling:low=middle
        else:high=middle-1
    value=candidate(low)
    return value,{'version':VERSION,'rejected_response_sha256':hashlib.sha256(text.encode()).hexdigest(),
        'original_answer_tokens':len(tokens),'retained_answer_tokens':low,
        'answer_prefix_truncated':low<len(tokens),'estimated_request_tokens':size(value),
        'fits':size(value)<=input_ceiling,'source_records_trimmed':False}
