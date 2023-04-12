## Taskeng.exe

Taskeng.exe runs the Task Scheduler Service, a task-tracking utility belonging to the Windows Vista/7/8/10 operating systems. On older windows versions any task that runs will spawn a “taskeng.exe” (short for Task Engine) process and the “taskeng.exe” process will spawn the executable(s) requested by the task. The below query will return the command line process but you will need to resolve the GUID. We search for the following, where GUID represents the software being ran and must be resolved. <br />

taskeng.exe {​​GUID}​​ [User SID]:[Domain]\[User Name] :[Options] <br />

This query will return the process command line. <br />

**DeviceProcessEvents <br />**
**| where ProcessCommandLine contains "taskeng.exe" <br />**
**| where DeviceName contains // Target device here <br />**
**| distinct TimeGenerated,AccountName,FolderPath,ProcessCommandLine <br />**
**// taskeng.exe {​​​​​GUID}​​​​​ [User SID]:[Domain]\[User Name] :[Options] <br />**

## Svchost.exe

From Windows 10 ver 1511 tasks are run by svchost.exe, this is responsible for the Task Scheduler service. Each time a task runs the exec is a child of svchost.exe -k netsvcs -p -s Schedule. We therefore search for processes that have this as their parent process (the flags must match exactly).