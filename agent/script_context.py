"""Bounded 4104 metadata for verified, completed Sysmon lifetimes."""
import json
import ntpath
from Sensor.powershell_4104 import _datetime,read_script_blocks_status
from agent.lineage import guid,parent

def observations(db,event):
    """Summarize only the same source lifetime. No response eligibility."""
    key=guid(event.get("process_guid"))
    start=_datetime(event.get("event_time_utc"))
    if not key or not start or event.get("event_id")!=1:
        return []
    with db._conn() as conn:
        rows=conn.execute("SELECT payload FROM events WHERE process_guid=? AND event_id IN (1,5,7,10,13) ORDER BY record_id LIMIT 258",
                          (event["process_guid"].lower(),)).fetchall()
    records=[json.loads(x[0]) for x in rows]
    births=[x for x in records if x["event_id"]==1]
    if len(records)>257 or len(births)!=1 or births[0]["record_id"]!=event["record_id"]:
        return []
    result=[]
    for x in records:
        if x["event_id"]==5:
            break
        stamp=_datetime(x.get("event_time_utc"))
        if (not x.get("observation_only") or x["pid"]!=event["pid"] or not stamp
                or not 0<=(stamp-start).total_seconds()<=90):
            continue
        data=x["event_data"]
        result.append(dict(event_id=x["event_id"],record_id=x["record_id"],
            image=ntpath.basename(data.get("ImageLoaded") or data.get("TargetImage") or "")[:64]))
        if len(result)==5:
            break
    return result

def record_closed(db,event,directory):
    from agent.lineage import local_tree
    creation,_=db.get_creation_and_related(event["process_guid"])
    if not creation or creation["pid"]!=event["pid"] or not guid(event["process_guid"]):
        return
    tree=local_tree(db,creation)
    if str(tree.get("exit_record"))!=str(event["record_id"]):
        return
    ctx=dict(identity_status="BOUND",lineage=tree,powershell_4104_status="NOT_QUERIED")
    enrich(db,creation,ctx)
    row=dict(record_id=creation["record_id"],exit_record=event["record_id"],
             status=ctx["powershell_4104_status"],scripts=ctx.get("script_metadata",[]),
             observations=observations(db,creation))
    with (directory/"closed_evidence.jsonl").open("a",encoding="utf8") as stream:
        stream.write(json.dumps(row)+"\n")

def enrich(db,event,context,reader=read_script_blocks_status):
    tree=context['lineage']
    if context.get('identity_conflict') or context.get('identity_status')!='BOUND':
        return
    sources=[(event['record_id'],tree.get('exit_record'),'self')]
    sources.extend((x['record_id'],x['exit_record'],'child') for x in tree.get('children',[])[:4])
    metadata=[]
    queried=False
    unavailable=False
    with db._conn() as conn:
        for rid,end,role in sources:
            if not end:
                continue
            pair=conn.execute('SELECT payload FROM events WHERE record_id IN (?,?) ORDER BY record_id',(int(rid),int(end))).fetchall()
            if len(pair)!=2:
                continue
            start,stop=[json.loads(x[0]) for x in pair]
            if ntpath.basename(start.get('image','')).lower() not in ('powershell.exe','pwsh.exe'):
                continue
            key=guid(start.get('process_guid'))
            lo,hi=_datetime(start.get('event_time_utc')),_datetime(stop.get('event_time_utc'))
            if (not key or start['event_id']!=1 or stop['event_id']!=5 or
                key!=guid(stop.get('process_guid')) or start['pid']!=stop['pid'] or
                (parent(start) if role=='child' else key)!=guid(event['process_guid']) or
                not lo or not hi or not 0<=(hi-lo).total_seconds()<=90):
                unavailable=True
                continue
            queried=True
            blocks,status=reader(start)
            unavailable |= status not in ('AVAILABLE','EMPTY')
            for b in blocks:
                stamp=_datetime(b.get('time_utc'))
                if stamp and lo<=stamp<=hi and b.get('record_id'):
                    metadata.append(dict(event_id=4104,role=role,creation=str(rid),
                        record_id=str(b['record_id']),offset_ms=round((stamp-lo).total_seconds()*1000,2)))
                else:
                    unavailable=True
    if queried and not metadata and not unavailable:
        context['powershell_4104_status']='EMPTY'
    if metadata or unavailable:
        context['powershell_4104']=metadata[:5]
        context['powershell_4104_status']=('PARTIAL' if metadata else 'UNAVAILABLE') if unavailable else 'AVAILABLE'
        context['script_metadata']=metadata[:5]
