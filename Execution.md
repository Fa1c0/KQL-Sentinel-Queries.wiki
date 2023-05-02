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

**DeviceProcessEvents <br />**
**// | where DeviceName =='DeviceNameHere' // Enter target devicename here <br />**
**| where ProcessCommandLine contains "PowerShell_ISE.exe" <br />**
**| distinct TimeGenerated,  InitiatingProcessFileName, InitiatingProcessAccountName, DeviceName, ProcessCommandLine <br />**

## Artifacts

Event logs can be parsed from PS using: <br />
**get-eventlog -LogName 'Windows PowerShell' <br />**

User PS history can be found here: <br />
**C:\Users\[username]\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt <br />**

Transactional logging data can be found here: <br />
**HKLM\SOFTWARE\Policies\Microsoft\Powershell\Transcription\OutputDirectory <br />**

## MSHTA

Mshta.exe can be used to download files or execute malicious .hta files. HTA applications are rarely today in enterprise environments and their use is anomalous. They are on occasion used for legacy or bespoke applications within organisations. For a list of LOLBin examples please see [LOLBAS](https://lolbas-project.github.io/lolbas/Binaries/Mshta/).

The following looks for execution of an MSHTA file.

**DeviceProcessEvents <br />**
**// | where DeviceName =='DeviceNameHere' // Enter target devicename here <br />**
**| where ProcessCommandLine contains "mshta.exe" <br />**
**| distinct TimeGenerated,  InitiatingProcessFileName, InitiatingProcessAccountName, DeviceName, ProcessCommandLine <br />**

This query looks for MSHTA file download.

**DeviceProcessEvents <br />**
**// | where DeviceName =='DeviceNameHere' // Enter target devicename here <br />**
**| where ProcessCommandLine contains "mshta.exe http" <br />**
**| distinct TimeGenerated,  InitiatingProcessFileName, InitiatingProcessAccountName, DeviceName, ProcessCommandLine <br />**

## Artifacts

We can search for .hta files using this query.

**DeviceFileEvents <br />**
**| where FileName hassuffix ".hta" <br />**
**//| where DeviceName contains ""// Hostname that you are investigating here <br />**

## Rundll32

Description of how powershell can be abused.

**DeviceProcessEvents <br />**
**//| where DeviceName contains ""// Hostname that you are investigating here <br />*

## Visual Basic

Description of how powershell can be abused.

**DeviceProcessEvents <br />**
**//| where DeviceName contains ""// Hostname that you are investigating here <br />**