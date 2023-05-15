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

# Windows Remoting

# Remote Services: SMB/Windows Admin Shares