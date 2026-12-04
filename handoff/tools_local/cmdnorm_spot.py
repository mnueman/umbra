import base64
import sys

sys.path.insert(0, sys.argv[1])
from umbra_core.cmdline import cmdline_views  # noqa: E402
from umbra_core.exec_cred import CRED_RULES, match_subs  # noqa: E402
from umbra_core.impair import impair_variant  # noqa: E402
from umbra_core.lsass_tool import tool_variant  # noqa: E402

q = '"C:\\Windows\\System32\\reg.exe" save HKLM\\sam C:\\t\\s'
print("views:", cmdline_views(q))
print("quoted full path reg save ->", match_subs(CRED_RULES, q))
print("bare reg save             ->", match_subs(CRED_RULES, "reg.exe save HKLM\\sam C:\\t\\s"))
print("unquoted full path        ->", match_subs(CRED_RULES, "C:\\Windows\\System32\\reg.exe save HKLM\\sam C:\\t\\s"))
print("caret                     ->", match_subs(CRED_RULES, "r^eg.exe save HKLM\\sam C:\\t\\s"))
enc = base64.b64encode("reg.exe save HKLM\\sam C:\\t\\s".encode("utf-16le")).decode()
print("-enc                      ->", match_subs(CRED_RULES, "powershell.exe -enc " + enc))
print("impair quoted wevtutil    ->", impair_variant('"C:\\Windows\\System32\\wevtutil.exe" cl Security'))
print("lsass quoted comsvcs      ->", tool_variant('"C:\\Windows\\System32\\rundll32.exe" C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\t\\l.dmp full'))
