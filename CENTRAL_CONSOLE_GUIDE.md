# Central Management Console Guide (v1.3.0)

Launch (optional, internal LAN only, disabled by default):
```powershell
python console_main.py --host 127.0.0.1 --port 8443
```
No remote shell, arbitrary command execution, or unrestricted file transfer exists. Agents initiate outbound mTLS connections to the console using certificates issued by the internal ECDSA CA.
