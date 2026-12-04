"""REAL-3 (PREREG-REAL-3): PowerShell 4103 Payload and 800 text become
script views; service installs (7045 / 4697) and WMI command / script
consumers (Sysmon 20) become kind-scoped views; the two new rules fire
only on their own kind, never on ordinary process command lines."""
import json

from umbra_core import api, ocsf
from umbra_core.detectors import VIEW_KIND_RULES


def _line(**kw):
    base = {"Hostname": "WS01.corp.example", "EventTime": "2026-12-01 10:00:00",
            "@timestamp": "2026-12-01T10:00:00.000Z"}
    base.update(kw)
    return json.dumps(base)


def _events(*lines):
    return ocsf.normalise("\n".join(lines) + "\n")["events"]


def test_4103_payload_and_800_text_are_script_views():
    ev = _events(
        _line(EventID=4103, Channel="Microsoft-Windows-PowerShell/Operational", SourceName="Microsoft-Windows-PowerShell",
              AccountName="alice", ContextInfo="Host Application = powershell.exe -noP",
              Payload="CommandInvocation(Invoke-Mimikatz): \"Invoke-Mimikatz\" ParameterBinding: value=\"sekurlsa::logonpasswords\""),
        _line(EventID=800, Channel="Windows PowerShell", SourceName="PowerShell",
              Message="Pipeline execution details for command line: Get-NetSession -ComputerName dc01"))
    texts = [e.get("cmd_line", "") for e in ev if e.get("activity") == "script"]
    assert any("sekurlsa::logonpasswords" in t for t in texts)
    assert any("Get-NetSession" in t for t in texts)


def test_service_install_and_wmi_consumer_views():
    ev = _events(
        _line(EventID=7045, Channel="System", SourceName="Service Control Manager", AccountName="alice",
              ServiceName="Updater", ImagePath="%COMSPEC% /C start /b powershell.exe -noP -enc SQBFAFgA"),
        _line(EventID=20, Channel="Microsoft-Windows-Sysmon/Operational", SourceName="Microsoft-Windows-Sysmon",
              User="CORP\\alice", Type="Command Line", Name=' "Updater"',
              Destination=' "powershell.exe -noP -enc SQBFAFgA"'))
    kinds = {e.get("activity") for e in ev}
    assert {"service_install", "wmi_consumer"} <= kinds


def test_kind_rules_fire_only_on_their_kind():
    test = VIEW_KIND_RULES["rule_service_install"][2]
    assert test("%COMSPEC% /C start /b powershell.exe -enc AAAA")
    assert not test(r"C:\Windows\System32\svchost.exe -k netsvcs")
    assert VIEW_KIND_RULES["rule_service_install"][0] == "service_install"
    assert VIEW_KIND_RULES["rule_wmi_subscription"][0] == "wmi_consumer"


def test_end_to_end_service_install_finding():
    ev = _events(_line(EventID=7045, Channel="System", SourceName="Service Control Manager", AccountName="alice",
                       ServiceName="Updater", ImagePath="cmd.exe /c echo x > \\\\.\\pipe\\y"))
    out = api.detect_events(ev, "2026-10-26", {})
    assert any(f.detector_id == "rule_service_install" and f.sub_technique == "T1543.003" for f in out.findings)


def test_win_xml_with_single_quoted_namespace_parses():
    """REAL-4: Splunk exports write xmlns='...' (single quotes)."""
    x = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
         "<Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
         "<TimeCreated SystemTime='2023-01-21T13:02:33.687750100Z'/><Computer>ws01</Computer></System>"
         "<EventData><Data Name='Image'>C:\\Windows\\System32\\cmd.exe</Data>"
         "<Data Name='CommandLine'>cmd.exe /c whoami</Data><Data Name='User'>CORP\\alice</Data></EventData></Event>")
    ev = ocsf.normalise(x + "\n")["events"]
    assert ev and ev[0]["class_uid"] == 1007 and ev[0]["cmd_line"] == "cmd.exe /c whoami"
