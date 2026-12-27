"""Durable Windows Sysmon EID1/5/8/11/13 reader for DACN.

The EventRecordID cursor is persisted *after* the consumer has accepted each
record. This avoids losing events during a restart or while the AI host is off.
An initial installation begins at the latest event instead of replaying history.
"""
from __future__ import annotations

import json
import logging
import os
import time
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from datetime import datetime, timezone
from typing import Any, Dict, Generator, List, Optional

LOG = logging.getLogger(__name__)
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe"}
CORRELATION_IDS = (8, 11, 13)
EVENT_XPATH = "(EventID=1 or EventID=5 or EventID=8 or EventID=11 or EventID=13)"
DEFAULT_CURSOR_PATH = Path(__file__).resolve().parents[1] / "data" / "sysmon_cursor.json"


def parse_sysmon_event(xml_content: str) -> Dict[str, Any]:
    """Read structured EventData correctly even when XML is escaped."""
    root = ET.fromstring(xml_content)
    system = root.find("e:System", NS)
    if system is None:
        raise ValueError("Sysmon event is missing System")
    record_text = system.findtext("e:EventRecordID", default="", namespaces=NS)
    event_id_text = system.findtext("e:EventID", default="", namespaces=NS)
    if not record_text.isdigit() or not event_id_text.isdigit():
        raise ValueError("Sysmon event is missing numeric RecordID/EventID")
    fields = {
        el.attrib["Name"]: el.text or ""
        for el in root.findall(".//e:EventData/e:Data", NS)
        if el.attrib.get("Name")
    }
    pid_text = fields.get("SourceProcessId", fields.get("ProcessId", "0"))
    timestamp = system.find("e:TimeCreated", NS)
    event_id = int(event_id_text)
    image = fields.get("Image", fields.get("SourceImage", ""))
    process_guid = fields.get("SourceProcessGUID", fields.get("SourceProcessGuid", "")) if event_id in (8,10) else fields.get("ProcessGuid", "")
    return {
        "source": f"Sysmon_EID{event_id}",
        "event_id": event_id,
        "record_id": record_text,
        "pid": int(pid_text) if pid_text.isdigit() else 0,
        "image": image,
        "command_line": fields.get("CommandLine", ""),
        "user": fields.get("User", ""),
        "parent_image": fields.get("ParentImage", ""),
        "process_guid": process_guid,
        "utc_time": fields.get("UtcTime", ""),
        "event_data": fields,
        "event_time_utc": timestamp.attrib.get("SystemTime", "") if timestamp is not None else "",
        "timestamp": time.time(),
        "sensor_received_utc": datetime.now(timezone.utc).isoformat(),
    }


class EventSensorAgent:
    SYSMON_CHANNEL = SYSMON_CHANNEL

    def __init__(self, polling_interval: float = 1.0, state_path: Optional[Path] = None, *, extended=False):
        self.extended = extended
        self._observed_ids = set()
        self._initial_floor = 0
        self.xpath = f"({EVENT_XPATH} or EventID=3 or EventID=7 or EventID=10 or EventID=15 or EventID=19 or EventID=20 or EventID=21)" if extended else EVENT_XPATH
        self.polling_interval = max(0.1, float(polling_interval))
        self.state_path = Path(state_path) if state_path is not None else DEFAULT_CURSOR_PATH
        self.last_record_id = self._read_cursor()
        self._initialized = self.last_record_id is not None
        self._initial_floor = self.last_record_id or 0
        self._checkpoint_dirty = False
        self._checkpoint_at = time.monotonic()
        self._checkpoint_interval = 1.0

    def _read_cursor(self) -> Optional[int]:
        try:
            if self.state_path.exists():
                value = int(json.loads(self.state_path.read_text(encoding="utf-8-sig"))["last_record_id"])
                return max(0, value)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            LOG.warning("Cannot read Sysmon cursor %s: %s", self.state_path, exc)
            raise RuntimeError("Unreadable Sysmon cursor, refusing a silent reset") from exc
        return None

    def _advance_cursor(self, record_id: int, accepted=False):
        self.last_record_id = max(
            self.last_record_id or 0, record_id
        )
        if accepted:
            self._checkpoint_dirty = True
        self._flush_checkpoint()

    def _flush_checkpoint(self, force=False):
        if not self._checkpoint_dirty:
            return
        elapsed = time.monotonic() - self._checkpoint_at
        if not force and elapsed < self._checkpoint_interval:
            return
        self._save_cursor(self.last_record_id)
        self._checkpoint_dirty = False
        self._checkpoint_at = time.monotonic()

    def _save_cursor(self, record_id: int) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.state_path.with_suffix(".tmp")
        with temp.open("w", encoding="utf-8") as f:
            json.dump({"last_record_id": record_id}, f)
            f.flush()
            os.fsync(f.fileno())
        for retry in range(6):
            try:
                os.replace(temp, self.state_path)
                break
            except PermissionError:
                if retry == 5:
                    raise
                __import__("time").sleep(
                    0.05 * (2 ** retry)
                )
        self.last_record_id = record_id

    @staticmethod
    def _win32evtlog():
        import win32evtlog  # type: ignore[import-not-found]
        return win32evtlog

    def _iter_event_xml(self, query: str, reverse: bool = False, include_acquired_at: bool = False):
        event_log = self._win32evtlog()
        flags = event_log.EvtQueryChannelPath | (
            event_log.EvtQueryReverseDirection if reverse else event_log.EvtQueryForwardDirection
        )
        handle = event_log.EvtQuery(self.SYSMON_CHANNEL, flags, query)
        try:
            while True:
                try:
                    items = event_log.EvtNext(handle, 64)
                except Exception as exc:
                    # EvtNext may signal the end of the result set with ERROR_NO_MORE_ITEMS.
                    if getattr(exc, "winerror", None) == 259 or getattr(exc, "args", (None,))[0] == 259:
                        break
                    raise
                if not items:
                    break
                # Timestamp immediately after EvtNext returns its batch, BEFORE rendering.
                # Query path uses this to separate Windows/EventLog delivery latency
                # from Python parsing and immediate FAST_RULE handling.
                batch_acquired_utc = datetime.now(timezone.utc).isoformat()
                for item in items:
                    try:
                        xml = event_log.EvtRender(item, event_log.EvtRenderEventXml)
                        yield (xml, batch_acquired_utc) if include_acquired_at else xml
                    finally:
                        if hasattr(event_log, "EvtClose"):
                            event_log.EvtClose(item)
        finally:
            if hasattr(event_log, "EvtClose"):
                event_log.EvtClose(handle)

    def _latest_record_id(self) -> Optional[int]:
        for xml in self._iter_event_xml(f"*[System[{self.xpath}]]", reverse=True):
            return int(parse_sysmon_event(xml)["record_id"])
        return None

    def doc_su_kien_sysmon_moi_nhat(self) -> List[Dict[str, Any]]:
        """Compatibility method: reads eligible events and advances cursor."""
        result = []
        for item in self._scan():
            result.append(item)
        self._flush_checkpoint(force=True)
        return result

    def _accept(self, xml: str, delivery_source: str = "query", *,
                acquired_utc: Optional[str] = None,
                subscription_signal_utc: Optional[str] = None,
                query_started_utc: Optional[str] = None):
        """Advance the durable cursor only AFTER the consumer resumes the generator."""
        event = parse_sysmon_event(xml)
        event["sensor_delivery_source"] = delivery_source
        event["event_acquired_utc"] = acquired_utc
        event["subscription_signal_utc"] = subscription_signal_utc if delivery_source == "subscription" else None
        event["query_started_utc"] = query_started_utc if delivery_source == "query" else None
        current = int(event["record_id"])
        basename = event["image"].replace("/", "\\").rsplit("\\", 1)[-1].lower()
        def trace_delivery(accepted: bool):
            if event["event_id"] == 1 and basename in {"powershell.exe", "pwsh.exe"}:
                # Includes deduplicated events: query can win the cursor race.
                LOG.info("Sysmon delivery EID1 record=%s source=%s accepted=%s "
                         "created=%s acquired=%s signal=%s parsed=%s",
                         current, delivery_source, accepted,
                         event.get("event_time_utc"), acquired_utc, subscription_signal_utc,
                         event.get("sensor_received_utc"))
        eid = event["event_id"]
        # Additional metadata cannot enter an actionable process workflow.
        doc = eid == 1 and basename not in SHELLS and bool(re.search(
            r"\.(?:chm|hta|msc)(?:\b|$)", event["command_line"], re.I))
        detached = self.extended and (eid in (19,20,21) or doc or
                    (eid == 8 and basename not in {"powershell.exe","pwsh.exe"}))
        if detached:
            from agent.lineage import guid
            ceiling = max(current, self.last_record_id or 0)
            if current <= self._initial_floor or current in self._observed_ids or current < ceiling-512:
                return
            fields = event["event_data"]
            source = guid(event.get("process_guid"))
            target = guid(fields.get("TargetProcessGuid") or fields.get("TargetProcessGUID"))
            event.update(observation_only=True, late=current < ceiling,
                         process_bound=bool(source and event["pid"]>0),
                         document_reference=doc, user="", command_line="",
                         event_data={k:fields[k] for k in ("ParentProcessGuid","ParentProcessId",
                                     "Operation","EventType") if k in fields})
            if target:
                event["event_data"]["TargetProcessGuid"] = target
            yield event
            self._observed_ids = {r for r in self._observed_ids if r >= ceiling-512}
            self._observed_ids.add(current)
            if current > (self.last_record_id or 0):
                self._advance_cursor(current, accepted=True)
            return
        if current <= (self.last_record_id or 0):
            trace_delivery(False)
            return
        eid = event["event_id"]
        extra = False
        if self.extended and eid in (3,7,10,13,15):
            from agent.lineage import guid
            extra = bool(guid(event["process_guid"]) and event["pid"] > 0)
            if extra and not (eid == 13 and basename in {"powershell.exe","pwsh.exe"}):
                # Observation only. Never retain registry contents or call stacks.
                fields = event["event_data"]
                if eid == 3:
                    keep = ("DestinationIp","DestinationPort","DestinationHostname","Protocol","Initiated")
                elif eid == 15:
                    keep = ("TargetFilename","Hash","CreationUtcTime","Contents")
                else:
                    keep = ("ImageLoaded","TargetProcessGUID","TargetProcessGuid","TargetImage",
                            "TargetProcessId","EventType","Signed")
                event["event_data"] = {k: (fields[k][:256] if k == "Contents" else fields[k])
                                       for k in keep if k in fields}
                event.update(user="",command_line="",observation_only=True)
        relevant = (
            extra or (eid in (1, 5) and basename in SHELLS)
            or (eid in CORRELATION_IDS and basename in {"powershell.exe", "pwsh.exe"}
                and bool(event["process_guid"]))
        )
        if relevant:
            yield event  # caller applies FAST_RULE Hold before any diagnostic log I/O
        trace_delivery(True)
        self._advance_cursor(current, accepted=relevant)

    def _scan(self):
        if not self._initialized:
            newest = self._latest_record_id()
            if newest is not None:
                self._save_cursor(newest)
                self._initial_floor = newest
                LOG.info("First launch: baselined Sysmon EventRecordID=%s", newest)
            self._initialized = True
            return
        last = self.last_record_id or 0
        query = f"*[System[({self.xpath}) and (EventRecordID>{last})]]"
        query_started = datetime.now(timezone.utc).isoformat()
        for xml, acquired in self._iter_event_xml(query, include_acquired_at=True):
            yield from self._accept(xml, delivery_source="query",
                                    acquired_utc=acquired,
                                    query_started_utc=query_started)
        self._flush_checkpoint()

    def _listen_subscribed(self):
        """Wake on new Sysmon events (Windows pull subscription), with cursor reconciliation.

        The subscription is an optimization, not a source of truth. A persisted
        EventRecordID + periodic EvtQuery reconciles missed notifications.
        """
        import win32event  # type: ignore[import-not-found]
        import win32evtlog  # type: ignore[import-not-found]
        import win32con  # type: ignore[import-not-found]

        if not self._initialized:
            yield from self._scan()  # keep original first-install baseline behavior
        signal = win32event.CreateEvent(None, True, False, None)
        subscription = None
        try:
            subscription = win32evtlog.EvtSubscribe(
                self.SYSMON_CHANNEL,
                win32evtlog.EvtSubscribeToFutureEvents,
                SignalEvent=signal,
                Query=f"*[System[{self.xpath}]]",
            )
            # Catch events created between baseline and subscription setup.
            yield from self._scan()
            LOG.info("Sysmon EvtSubscribe pull notification active; 0.25s reconciliation; delivery_source audit enabled")
            while True:
                result = win32event.WaitForSingleObject(signal, 250)
                if result == win32con.WAIT_OBJECT_0:
                    # Event signalled by Windows: measure the interval to EvtNext.
                    signal_utc = datetime.now(timezone.utc).isoformat()
                    while True:
                        try:
                            handles = win32evtlog.EvtNext(subscription, 64, 0)
                            acquired_utc = datetime.now(timezone.utc).isoformat()
                        except Exception as exc:
                            if getattr(exc, "winerror", None) == 259 or getattr(exc, "args", (None,))[0] == 259:
                                break
                            raise
                        if not handles:
                            break
                        for handle in handles:
                            try:
                                xml = win32evtlog.EvtRender(handle, win32evtlog.EvtRenderEventXml)
                                yield from self._accept(xml, delivery_source="subscription",
                                                        acquired_utc=acquired_utc,
                                                        subscription_signal_utc=signal_utc)
                            finally:
                                handle.Close()
                    win32event.ResetEvent(signal)
                elif result != win32con.WAIT_TIMEOUT:
                    raise RuntimeError(f"Sysmon subscription wait failed: {result}")
                # Source of truth: durable cursor query, including events lost in
                # the narrow drain/reset race window.
                yield from self._scan()
        finally:
            if subscription is not None:
                subscription.Close()
            if hasattr(signal, "Close"):
                signal.Close()
            else:
                import win32api  # type: ignore[import-not-found]
                win32api.CloseHandle(signal)

    def quat_lang_nghe_lien_tuc(self, mode: str = "subscribe") -> Generator[Dict[str, Any], None, None]:
        LOG.info("Sysmon sensor started: %s (mode=%s, poll %.2fs)",
                 self.SYSMON_CHANNEL, mode, self.polling_interval)
        if mode == "subscribe" and os.name == "nt":
            try:
                yield from self._listen_subscribed()
            except Exception:
                LOG.exception("Sysmon subscription unavailable; fallback to durable polling")
        while True:
            try:
                yield from self._scan()
            except Exception:
                LOG.exception("Sysmon collection failed; retrying")
            time.sleep(self.polling_interval)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    for event in EventSensorAgent().quat_lang_nghe_lien_tuc():
        print(event)
