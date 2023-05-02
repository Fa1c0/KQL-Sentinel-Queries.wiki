# Execution

Execution refers to the ability of an attacker to execute code on the target system. Below are some of the most common but this is by far not a complete list. For more information see [MITRE](https://attack.mitre.org/techniques/T1059/).

## PowerShell

PowerShell is used commonly for execution on Windows systems, where it is included as part of the OS. In addition to executing code, PS (PowerShell) can be used to download items from the internet or obfuscate payloads a Base64. PS has been used to create a number of offensive tools, including PowerSploit and EmpireC2. For procedure examples see [MITRE](https://attack.mitre.org/techniques/T1059/001/).

The below query returns PS process command lines.

**DeviceProcessEvents <br />**
**// | where DeviceName =='DeviceNameHere' // Enter target devicename here <br />**
**| where ProcessCommandLine startswith "powershell.exe" <br />**
**| distinct TimeGenerated,  InitiatingProcessFileName, InitiatingProcessAccountName, DeviceName, ProcessCommandLine <br />**

Commands might also be ran from the PS integrated scripting environment.

DeviceProcessEvents
// | where DeviceName =='DeviceNameHere' // Enter target devicename here
| where ProcessCommandLine contains "PowerShell_ISE.exe"
| distinct TimeGenerated,  InitiatingProcessFileName, InitiatingProcessAccountName, DeviceName, ProcessCommandLine



## MSHTA

Description of how powershell can be abused.

**DeviceProcessEvents <br />**
**//| where DeviceName contains ""// Hostname that you are investigating here <br />**

## Rundll32

Description of how powershell can be abused.

**DeviceProcessEvents <br />**
**//| where DeviceName contains ""// Hostname that you are investigating here <br />*

## Visual Basic

Description of how powershell can be abused.

**DeviceProcessEvents <br />**
**//| where DeviceName contains ""// Hostname that you are investigating here <br />**