# Lateral Movement

Lateral movement refers to an attacker being able to pivot within a compromised network through systems and accounts. This includes the use of remote management tools and protocols. For more information see [MITRE](https://attack.mitre.org/tactics/TA0008/).

# Remote Desktop Protocol

The remote desktop protocol can be used by attackers to remote onto Windows devices using legitimate credentials. Once on the remote system the attack can perform actions in the context of the logged on user.

The below query lists inbound RDP connections for a device.

`DeviceNetworkEvents`<br />
`| where LocalPort == "3389"` <br />
`// | where DeviceName =='DeviceNameHere' // Enter target devicename here` <br />
`| distinct TimeGenerated, DeviceName, RemoteIP`<br />

This query lists outbound RDP connections made by a device.

`DeviceNetworkEvents`<br />
`| where RemotePort == "3389" `<br />
`| where InitiatingProcessVersionInfoFileDescription == "Remote Desktop Connection"` <br />

`| distinct TimeGenerated, InitiatingProcessAccountUpn, DeviceName, RemoteIP,RemoteUrl` <br />

We can also check for logon type 10 in security logs.

`SecurityEvent` <br />
`| where LogonType == '10'` <br />
`// | where DeviceName =='DeviceNameHere' // Enter target devicename here` <br />
`| distinct TimeGenerated,TargetAccount,WorkstationName` <br />

# WMI

Windows Management Instrumentation can be used to execute malicious code either locally or remotely on the Windows operating system. Besides local access, remote access is provided by remote services such as WinRM or DCOM. For more information see [T1047](https://attack.mitre.org/techniques/T1047/).

Inbound WMI via DCOM.

`DeviceNetworkEvents` <br />
`| where LocalPort == "135"` <br />
`| where LocalIP <> "127.0.0.1"` <br />
`// | where DeviceName =='DeviceNameHere' // Enter target devicename here` <br />
`| distinct TimeGenerated,DeviceName,RemoteIP,RemoteUrl,InitiatingProcessCommandLine` <br />

Inbound WMI via WinRM (HTTP).

`DeviceNetworkEvents` <br />
`| where LocalPort == "5985"` <br />
`| where LocalIP <> "127.0.0.1"` <br />
`// | where DeviceName =='DeviceNameHere' // Enter target devicename here` <br />
`| distinct TimeGenerated,DeviceName,RemoteIP,RemoteUrl,InitiatingProcessCommandLine` <br />

Inbound WMI via WinRM (HTTPS).

`DeviceNetworkEvents` <br />
`| where LocalPort == "5986"` <br />
`| where LocalIP <> "127.0.0.1"` <br />
`// | where DeviceName =='DeviceNameHere' // Enter target devicename here` <br />
`| distinct TimeGenerated,DeviceName,RemoteIP,RemoteUrl,InitiatingProcessCommandLine` <br />

Outbound WMI via DCOM.

`DeviceNetworkEvents` <br />
`| where RemotePort == "135"` <br />
`| where InitiatingProcessFileName has_any ("wmiprvse.exe","wmic.exe")` <br />
`| where LocalIP <> "127.0.0.1"` <br />
`// | where DeviceName =='DeviceNameHere' // Enter target devicename here` <br />
`| distinct TimeGenerated,DeviceName,RemoteIP,RemoteUrl,InitiatingProcessCommandLine` <br />

Outbound WMI via WinRM (HTTP).

`DeviceNetworkEvents` <br />
`| where RemotePort == "5985" ` <br />
`| where InitiatingProcessFileName has_any ("wmiprvse.exe","wmic.exe","wsmprovhost.exe")` <br />
`| where LocalIP <> "127.0.0.1"` <br />
`// | where DeviceName =='DeviceNameHere' // Enter target devicename here` <br />
`| distinct TimeGenerated,DeviceName,RemoteIP,RemoteUrl,InitiatingProcessCommandLine` <br />

Outbound WMI via WinRM (HTTPS).

`DeviceNetworkEvents` <br />
`| where RemotePort == "5986" ` <br />
`| where InitiatingProcessFileName has_any ("wmiprvse.exe","wmic.exe","wsmprovhost.exe")` <br />
`| where LocalIP <> "127.0.0.1"` <br />
`// | where DeviceName =='DeviceNameHere' // Enter target devicename here` <br />
`| distinct TimeGenerated,DeviceName,RemoteIP,RemoteUrl,InitiatingProcessCommandLine` <br />

Search Device Processes for WMI.

`DeviceProcessEvents`
`| where ProcessCommandLine has_any ("wmiprvse.exe","wmic.exe")` <br />
`// | where DeviceName =='DeviceNameHere' // Enter target devicename here` <br />
`| distinct TimeGenerated,DeviceName,InitiatingProcessParentFileName,InitiatingProcessVersionInfoOriginalFileName,InitiatingProcessCommandLine` <br />

# Windows PowerShell Remoting

`powershell.exe Cmdline = *-CompluterName* | *Enter-PSSession*`

# Remote Services: SMB/Windows Admin Shares

Attackers can use SMB shares to move laterally throughout a network by transferring files or executing malicious code via remote execution. For more information see [MITRE](https://attack.mitre.org/techniques/T1021/002/).

The below query looks for outbound SMB network connections from an endpoint.

`DeviceNetworkEvents` ` <br />
`| where RemotePort == "445"` ` <br />
`| where AdditionalFields.SignatureName == "SMB_Client"` <br />
`// | where DeviceName =='DeviceNameHere' // Enter target devicename here` <br />
`| distinct TimeGenerated,DeviceName,RemoteIP` <br />

This looks for inbound SMB network connections on an endpoint.

`DeviceNetworkEvents` ` <br />
`| where LocalPort == "445"` <br />
`| where AdditionalFields.SignatureName == "SMB_Client"` <br />
`// | where DeviceName =='DeviceNameHere' // Enter target devicename here` <br />
`| distinct TimeGenerated,DeviceName,RemoteIP` <br />

The below looks for device file events where the file is located in a share.

`DeviceFileEvents` ` <br />
`| where FolderPath contains "\\\\"` <br />
`// | where DeviceName =='DeviceNameHere' // Enter target devicename here` <br />
`| distinct TimeGenerated,ActionType,DeviceName,InitiatingProcessAccountName,FolderPath` <br />

We can also check security events for SMB related logon events.

`SecurityEvent` <br />
`| where EventID == "4624"` <br />
`| where LogonType == "5"` <br />
`| distinct TimeGenerated,Computer` <br />



