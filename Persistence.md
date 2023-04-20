# Task Scheduler

Attackers can abuse Windows task scheduler to run their chosen persistence mechanism on a recurring basis, thereby maintaining access - see [MITRE](https://attack.mitre.org/techniques/T1053/) for TTPs. According to [Microsoft](https://learn.microsoft.com/en-us/windows/win32/taskschd/about-the-task-scheduler), task scheduler;

_The Task Scheduler service allows you to perform automated tasks on a chosen computer. With this service, you can schedule any program to run at a convenient time for you or when a specific event occurs. The Task Scheduler monitors the time or event criteria that you choose and then executes the task when those criteria are met._

The below queries can be used to search for persistence in Sentinel KQL logs.

## Taskeng.exe

Taskeng.exe runs the Task Scheduler Service, a task-tracking utility belonging to the Windows Vista/7/8/10 operating systems. On older windows versions any task that runs will spawn a “taskeng.exe” (short for Task Engine) process and the “taskeng.exe” process will spawn the executable(s) requested by the task. The below query will return the command line process but you will need to resolve the GUID. We search for the following, where GUID represents the software being ran and must be resolved. <br />

taskeng.exe {​​GUID}​​ [User SID]:[Domain]\[User Name] :[Options] <br />

This query will return the process command line. <br />

**DeviceProcessEvents <br />**
**//| where DeviceName contains ""// Hostname that you are investigating here <br />**
**| where ProcessCommandLine contains "taskeng.exe" <br />**
**| distinct TimeGenerated,AccountName,FolderPath,ProcessCommandLine <br />**
**// taskeng.exe {​​​​​GUID}​​​​​ [User SID]:[Domain]\[User Name] :[Options] <br />**

Alternatively we can search for logs where taskeng.exe is the parent process file.

**DeviceProcessEvents <br />**
**//| where DeviceName contains ""// Hostname that you are investigating here <br />**
**| where InitiatingProcessParentFileName contains "taskeng.exe" <br />**
**| distinct TimeGenerated,DeviceName,AccountName,FolderPath,ProcessCommandLine <br />**


## Svchost.exe

From Windows 10 ver 1511 tasks are run by svchost.exe, this is responsible for the Task Scheduler service. Each time a task runs the exec is a child of _svchost.exe -k netsvcs -p -s Schedule_. We therefore search for processes that have this as their parent process (the flags must match exactly). <br />

**DeviceProcessEvents <br />**
**//| where DeviceName contains "" // Host name that you are investigating here <br />**
**| where  InitiatingProcessCommandLine contains "svchost.exe -k netsvcs -p" <br />**
**| distinct TimeGenerated,DeviceName,AccountName,FolderPath,ProcessCommandLine <br />**

**// Win 10 ver 1703 > <br />**
**DeviceProcessEvents <br />**
**//| where DeviceName contains "" // Host name that you are investigating here <br />**
**| where  InitiatingProcessCommandLine contains "svchost.exe -k netsvcs -p -s Schedule" <br />**
**| distinct TimeGenerated,DeviceName,AccountName,FolderPath,ProcessCommandLine <br />**

## Schtasks Create

The schtask ultility is used to create or edit a job either locally or on a remote computer. Microsoft provide a full list of the syntax  [here.](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create) We are specifically looking for the /create parameter, where a task has been created from the command line and not via the GUI. Per MITRE'S [description](https://attack.mitre.org/techniques/T1053/005/) of sub technique T1035, schtask can be used for persistence, lateral movement or to run a process as another user. For Sentinel KQL we are specifially interested in looking for schtask scheduling tasks with /create. <br />

**DeviceProcessEvents <br />**
**//| where DeviceName contains "" // Host name that you are investigating here <br />**
**| where  InitiatingProcessCommandLine contains "schtasks.exe /create" <br />**
**| distinct TimeGenerated,DeviceName,AccountName,InitiatingProcessCommandLine,ProcessCommandLine <br />**
**// Syntax: schtasks /create /sc <scheduletype> /tn <taskname> /tr <taskrun> [/s <computer> [/u [<domain>\]<user> [/p <password>]]] [/ru {[<domain>\]<user> | system}] [/rp <password>] [/mo <modifier>] [/d <day>[,<day>...] | *] [/m <month>[,<month>...]] [/i <idletime>] [/st <starttime>] [/ri <interval>] [/rl <level>] [{/et <endtime> | /du <duration>} [/k]] [/sd <startdate>] [/ed <enddate>] [/it] [/np] [/z] [/f] <br />**

## Artifacts

Job files for scheduled tasks can be found in:<br />

**C:\Windows\Tasks\ <br />**
**C:\Windows\System32\Tasks\ <br />**

# Reg Run Keys & Startup Folder

Attackers can achieve persistence by using a registry run key to execute a program or by adding it to the startup folder. Per [Microsoft](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys?redirectedfrom=MSDN), the Run registry key will run every time a user logs on or RunOnce for a single execution.

## Reg Key Add

The below query will detect Registry keys being added. Due to the volume of data returned it is best to specify a target machine.

**DeviceRegistryEvents <br />**
**//| where DeviceName contains "" // Host name that you are investigating here <br />**
**| where ActionType contains "RegistryValueSet" <br />**
**| where RegistryKey contains "CurrentVersion\\Run" <br />**
**| where RegistryKey !contains "CurrentVersion\\RunOnce" <br />**
**| distinct TimeGenerated,InitiatingProcessAccountName,RegistryValueData,RegistryKey <br />**


## Artifacts

The Startup folder will contain programs set to start on log on.

**C:\Users\$username\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\ <br />**

The below registry locations store Windows run keys, note they can be for either the user or machine.

**HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run <br />**
**HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce <br />**
**HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run <br />**
**HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnce <br />**

These can be used to specify startup folder files for persistence.

**HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders <br />**
**HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders <br />**
**HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders <br />**
**HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders <br />**

Lastly, the below can be used to specify service startup automatically on boot.

**HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce <br />**
**HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce <br />**
**HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunServices <br />**
**HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunServices <br />**

# Windows Service

Attackers can leverage services as a way to maintain persistence. By modifying existing services or creating new ones, an attacker can have a service run on boot that enables persistence. For further information see [MITRE](https://attack.mitre.org/techniques/T1543/003/). The following query looks for the creation of new services, which could be a sign of persistence.

## Service Installed

We can monitor for the creation services, for further details check [Microsoft](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4697).

DeviceEvents
**//| where DeviceName contains "" // Host name that you are investigating here <br />**
**| where ActionType contains "ServiceInstalled" <br />**
**| extend ServiceType_ = tostring(AdditionalFields.ServiceType) <br />**
**| extend ServiceStartType_ = tostring(AdditionalFields.ServiceStartType) <br />**
**| extend ServiceName_ = tostring(AdditionalFields.ServiceName) <br />**
**| extend ServiceAccount_ = tostring(AdditionalFields.ServiceAccount) <br />**
**| distinct TimeGenerated,DeviceName,ServiceAccount_,ServiceName_,ServiceType_,ServiceStartType_ <br />**

## Artifacts

Check the below reg key for suspicious services.

**HKLM\SYSTEM\CurrentControlSet\Services <br />**

# WMI Event Subscription

Windows Management Instrumentation can be used to maintain persistence by executing content triggered by event subscription. A malicious payload can be executed when a defined event occurs. The execution is proxied by WmiPrvSe.exe. The below query checks for malicious WMI Event Subscription creation, Event ID 5861. For more information see [MITRE](https://attack.mitre.org/techniques/T1546/003/).

## WMI Event Creation

The query matches when a WMI EventFilter, EventConsumer, and FilterToConsumer binding are created by, indicating when malware is executed and creates a new WMI Event Subscription for persistence. See [here](https://www.elastic.co/security-labs/hunting-for-persistence-using-elastic-security-part-1) for more information.

**DeviceEvents <br />**
**| where ActionType contains "WmiBindEventFilterToConsumer" or ActionType contains "EventConsumer" <br />**

## Atrifacts

Check the below for mof file creation.

**C:\Windows\System32\wbem\*.mof <br />**