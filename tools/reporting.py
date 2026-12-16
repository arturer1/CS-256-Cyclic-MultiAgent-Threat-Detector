"""Immediate diagnostic checkpoints and readable agent output files."""
import json
import re
import time
import hashlib
from collections import defaultdict
from functools import wraps
from pathlib import Path
from tools.redaction import redact,annotated
from tools.file_io import replace_checkpoint


def write_json(path, value):
    _write_research(path,value,False)


def write_text(path,value):
    _write_research(path,value,True)


def _write_research(path,value,text):
    path = Path(path)
    # A completed checkpoint replaces the last one; interruptions preserve the
    # preceding valid JSON rather than a partially overwritten scenario file.
    temporary = path.with_suffix(path.suffix + ".tmp")
    clean,manifest=redact(value)
    content=clean if text else json.dumps(clean,ensure_ascii=False,indent=2)
    temporary.write_bytes(content.encode('utf-8'))
    replace_checkpoint(temporary,path)
    sidecar=path.with_name(path.name+'.redaction.json')
    if manifest['changed'] or sidecar.exists():
        if sidecar.exists() and not manifest['changed']:
            prior=json.loads(sidecar.read_text(encoding='utf-8'))
            if prior.get('changed') or prior.get('prior_redaction_history'):
                manifest['prior_redaction_history']=True
                manifest['prior_sanitized_artifact_sha256']=prior.get('artifact_sha256')
        manifest['artifact_sha256']=hashlib.sha256(content.encode('utf-8')).hexdigest()
        temp=sidecar.with_suffix(sidecar.suffix+'.tmp')
        temp.write_text(json.dumps(manifest,indent=2),encoding='utf-8');replace_checkpoint(temp,sidecar)


def timed_recording(method):
    @wraps(method)
    def measured(self,*args,**kwargs):
        outer=self.logging_depth==0
        started=self.clock() if outer else None
        self.logging_depth+=1
        try:return method(self,*args,**kwargs)
        finally:
            self.logging_depth-=1
            if outer:
                elapsed=self.clock()-started
                self.logging_seconds+=elapsed
                self.logging_by_method[method.__name__]+=elapsed
                if method.__name__=='transport' and args and args[0].get('call_id'):
                    self.transport_logging_by_call[args[0]['call_id']]+=elapsed
    return measured


class ScenarioRecorder:
    def __init__(self, directory, index, row, checkpoint=True, timing_start=None,clock=None):
        self.clock=clock or time.perf_counter
        self.timing_start=self.clock() if timing_start is None else timing_start
        self.logging_seconds=0.;self.logging_depth=0
        self.logging_by_method=defaultdict(float);self.transport_logging_by_call=defaultdict(float)
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.stem = str(index).zfill(4)
        self.artifacts = self.directory / self.stem
        self.calls = self.artifacts / "calls"
        self.calls.mkdir(parents=True, exist_ok=True)
        self.row = row
        self.names = {}
        if checkpoint:
            self.checkpoint()

    @timed_recording
    def checkpoint(self):
        from tools.runtime_timing import VERSION
        self.row['timing_progress']={'version':VERSION,'observed_wall_seconds':self.clock()-self.timing_start,
            'completed_recording_seconds':self.logging_seconds,'scope':'Partial observation before this checkpoint write; not completion latency.'}
        write_json(self.directory / (self.stem + ".json"), self.row)

    @timed_recording
    def advice(self,event):
        self.row.setdefault('advice_events',[]).append(event)
        self.checkpoint()

    def call_name(self, event):
        key = event["call_id"]
        if key not in self.names:
            role = re.sub(r"[^a-zA-Z0-9_-]", "_", event.get("role") or "analyst")
            self.names[key] = f"{len(self.names) + 1:03d}_{role}_attempt{event['attempt']}"
        return self.names[key]

    @timed_recording
    def start(self, event):
        name = self.call_name(event)
        self.row["active_call"] = {"call_id": event["call_id"], "role": event.get("role"), "attempt": event["attempt"]}
        for key in ('invocation_id','logical_phase'):
            if key in event:self.row['active_call'][key]=event[key]
        write_json(self.calls / (name + ".request.json"), event)
        self.checkpoint()

    @timed_recording
    def transport(self, event):
        event=annotated(event,'transport')
        self.row["http_events"].append(event)
        with (self.artifacts / "http.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, ensure_ascii=False) + "\n")
        self.checkpoint()

    @timed_recording
    def complete(self, event):
        name = self.call_name(event)
        self.row["calls"].append(event)
        self.row.pop("active_call", None)
        write_json(self.calls / (name + ".json"), event)
        if "response" in event:
            content = event["response"]
            text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False, indent=2)
            write_text(self.calls / (name + ".output.txt"),text)
        if event.get("error") or event.get("validation", {}).get("error"):
            write_json(self.calls / (name + ".error.json"), event.get("error") or event["validation"]["error"])
        self.write_text()
        self.checkpoint()

    @timed_recording
    def write_text(self):
        from tools.observation_origin import source_origins,notice
        result = self.row.get("result", {})
        sections = [f"Scenario: {self.row['scenario_id']}\n",notice(source_origins(result))+'\n']
        profile=self.row.get('evaluation_identity',{}).get('advice_stress',{}).get('profile','none')
        stress_notice=('CONTROLLED ADVICE STRESS: '+profile+'. Effective findings/peer replies may be perturbed; original provider text remains in calls/*.output.txt.\n\n') if profile!='none' else ''
        if stress_notice:sections.append(stress_notice)
        for event in self.row["calls"]:
            sections.append(f"\n=== {event.get('role')} | attempt {event['attempt']} | {event.get('status')} ===\n"
                            f"finish_reason: {event.get('finish_reason')}\n")
            if "response" in event:
                response = event["response"]
                sections.append(response if isinstance(response, str) else json.dumps(response, ensure_ascii=False, indent=2))
            else:
                sections.append("[No agent output returned]\n" + json.dumps(event.get("error", {}), ensure_ascii=False, indent=2))
            if event.get("validation", {}).get("error"):
                sections.append("\nValidation error: " + event["validation"]["error"]["message"])
        result = self.row.get("result", {})
        agents = self.artifacts / "agents"
        agents.mkdir(exist_ok=True)
        for role in ("email", "log", "ip"):
            reports = result.get(role + "_reports", [])
            if reports:
                text = "\n\n".join(r.get("raw_analysis", "") + "\n\n" + json.dumps(r["finding"], ensure_ascii=False, indent=2)
                    + ('\n\nPROPERTY ASSESSMENTS:\n'+json.dumps(r['property_assessments'],ensure_ascii=False,indent=2)
                       if 'property_assessments' in r else '') for r in reports)
                text=stress_notice+notice({role:source_origins(result)[role]})+'\n\n'+text
                write_text(agents / (role + ".txt"),text)
        if result.get("threat_narrative"):
            write_text(agents / "synthesis.txt",stress_notice+result["threat_narrative"])
            sections.append("\n\n=== Final incident report ===\n" + result["threat_narrative"])
        if self.row["errors"]:
            sections.append("\n\n=== Evaluation errors ===\n" + "\n".join(self.row["errors"]))
        write_text(self.directory / (self.stem + ".txt"),"\n".join(sections))

    @timed_recording
    def finish(self):
        self.write_text()
        self.checkpoint()
