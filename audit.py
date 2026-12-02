"""Append-only, privacy-filtered proposal outbox and vocabulary-conformant traces.

Every row `append_once` writes carries `_record_key` (its idempotency key) and `_seq`, a process-wide monotonic write
sequence. `observed()` reads the outbox files back (read-only, incrementally) so the conformance check can compare what a
verification session SAYS it wrote with what is really in the files, in the order it really happened."""
import json
import threading
from datetime import datetime,timezone
from pathlib import Path
from claims import redact

ROOT=Path(__file__).resolve().parent
LOCK=threading.RLock()
# The streams a verification session writes (and conformance therefore watches). Notes, identity events and the like are not part of a run.
WATCHED=('callbacks','manager_requests','decisions','drafts','draft_reviews','escalations','soc_routes','exceptions','confirmations')
_SEQ=[0]
_INDEX={}      # outbox file -> {'offset': bytes already indexed, 'rows': {run_id: [{'key','seq','number_type'}]}}
_MAX_INDEXED_FILES=96

def next_seq():
    """The next value of the process-wide write sequence. Outbox rows and session steps draw from it, so their order is comparable."""
    with LOCK:
        _SEQ[0]+=1;return _SEQ[0]

def append_once(stream,record,key=None,root=None):
    """Append `record` to the stream unless a row with the same idempotency key exists. Returns the row's write sequence (`_seq`):
    the new one when this call wrote the row, the original one when it was already there (None for a row without one)."""
    path=Path(root or ROOT)/'outbox'/f'{stream}.jsonl';path.parent.mkdir(parents=True,exist_ok=True)
    record=redact(record);record.setdefault('recorded_at',datetime.now(timezone.utc).isoformat().replace('+00:00','Z'));identity=key or record['run_id']
    with LOCK:
        if path.exists():
            for line in path.read_text(encoding='utf-8').splitlines():
                if not line.strip():continue
                row=json.loads(line)
                if row.get('_record_key')==identity:return row.get('_seq')
        seq=next_seq()
        with path.open('a',encoding='utf-8') as f:f.write(json.dumps(dict(record,_record_key=identity,_seq=seq))+'\n')
        return seq

def _rows(path):
    """The incremental index of one outbox file: only the bytes appended since the last call are read, and only complete lines are consumed."""
    key=str(path)
    with LOCK:
        state=_INDEX.pop(key,None) or {'offset':0,'rows':{}}
        try:size=path.stat().st_size
        except OSError:size=0
        if size<state['offset']:state={'offset':0,'rows':{}}      # the file shrank or was replaced: start again
        if size>state['offset']:
            with path.open('rb') as handle:
                handle.seek(state['offset']);chunk=handle.read(size-state['offset'])
            end=chunk.rfind(b'\n')
            if end>=0:
                for raw in chunk[:end+1].splitlines():
                    if not raw.strip():continue
                    try:row=json.loads(raw.decode('utf-8',errors='replace'))
                    except ValueError:continue
                    if isinstance(row,dict) and row.get('run_id'):state['rows'].setdefault(str(row['run_id']),[]).append({'key':row.get('_record_key'),'seq':row.get('_seq'),'number_type':row.get('number_type')})
                state['offset']+=end+1
        _INDEX[key]=state
        while len(_INDEX)>_MAX_INDEXED_FILES:_INDEX.pop(next(iter(_INDEX)))
        return state['rows']

def observed(run_ids,root=None,streams=WATCHED):
    """What is really in the outbox for these runs, read back from the files: {stream: [{'key','run_id','seq','number_type'}]} ordered by
    write sequence (a row without one sorts first, i.e. as if written before everything). Read-only."""
    wanted={str(run_id) for run_id in run_ids};found={}
    for stream in streams:
        rows=_rows(Path(root or ROOT)/'outbox'/f'{stream}.jsonl');found[stream]=sorted(({**row,'run_id':run_id} for run_id in wanted for row in rows.get(run_id,[])),key=lambda row:-1 if row['seq'] is None else row['seq'])
    return found

def persist(result,root=None,defer_handoff=False):
    r=result['receipt'];base={'run_id':r['run_id'],'call_id':r['call_id'],'ticket':r['ticket'],'analyst':r['analyst'],'request_type':r['request_type']}
    for i,p in enumerate(r['callback_evidence']):append_once('callbacks',{**base,**p},r['run_id']+':'+p['number_type'],root)
    if r['manager']:append_once('manager_requests',{**base,**r['manager']},root=root)
    if result['decision'] in {'dana','soc'} and not defer_handoff:
        append_once('escalations' if result['decision']=='dana' else 'soc_routes',{**base,'rule':result['rule'],'outcome':result['outcome'],'evidence_references':r['evidence_references'],'caller_script':result['caller_script']},root=root)
    append_once('decisions',r,root=root)
    write_trace(result,root)

def finalize_handoff(result,root=None):
    """Write the IAM / SOC hand-off mirror. Returns its write sequence (None when the decision has no hand-off)."""
    r=result['receipt']
    if result['decision'] in {'dana','soc'}:
        return append_once('escalations' if result['decision']=='dana' else 'soc_routes',{k:r[k] for k in ['run_id','call_id','ticket','analyst','request_type','rule','outcome','evidence_references','caller_script','policy'] if k in r},root=root)

def write_trace(result,root=None):
    folder=Path(root or ROOT)/'traces';folder.mkdir(parents=True,exist_ok=True)
    path=folder/(result['receipt']['run_id']+'.jsonl')
    path.write_text(''.join(json.dumps(redact(row))+'\n' for row in result['trace']),encoding='utf-8')
