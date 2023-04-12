# About the Task Scheduler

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

