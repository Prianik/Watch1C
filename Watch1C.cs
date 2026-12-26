using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management;
using System.Reflection;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;

namespace Watch1CService
{
    public class Watch1C : ServiceBase
    {
        private const string SvcName = "Watch1C";
        private const string LogSuffix = "_1c-start.csv";

        private static readonly UTF8Encoding Utf8WithBom = new UTF8Encoding(true);

        private static readonly string[] DefaultProcesses = new string[]
        {
            "1cv8.exe",
            "1cv8c.exe",
            "1cv8s.exe",
            "1cestart.exe"
        };

        private ManagementEventWatcher _watcher;
        private Timer _cleanupTimer;

        private string _logDir = @"C:\Logs";
        private readonly List<string> _processes = new List<string>();
        private readonly HashSet<string> _processSet =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private int _retentionDays = 30;
        private string _lastCleanupDate = String.Empty;
        private readonly object _fileLock = new object();
        private volatile bool _stopping;

        public Watch1C()
        {
            ServiceName = SvcName;
            CanStop = true;
            CanShutdown = true;
            AutoLog = true;
        }

        public static void Main(string[] args)
        {
            if (args != null && args.Length > 0)
            {
                string command = args[0].Trim().TrimStart('-', '/').ToLowerInvariant();

                if (command == "install")
                {
                    InstallService();
                    return;
                }

                if (command == "uninstall")
                {
                    UninstallService();
                    return;
                }

                Console.WriteLine("Usage:");
                Console.WriteLine("  Watch1C.exe -install    (install and start service)");
                Console.WriteLine("  Watch1C.exe -uninstall  (stop and remove service)");
                return;
            }

            ServiceBase.Run(new Watch1C());
        }

        private static void InstallService()
        {
            string exePath = Assembly.GetExecutingAssembly().Location;
            string iniPath = Path.Combine(Path.GetDirectoryName(exePath), "Watch1C.ini");

            if (!File.Exists(iniPath))
            {
                Console.WriteLine("WARNING: Watch1C.ini not found next to exe. Default settings will be used.");
            }

            string createArgs = "create " + SvcName +
                                " binPath= \"" + exePath + "\"" +
                                " start= auto" +
                                " DisplayName= \"Watch1C Process Logger\"";

            int result = RunSc(createArgs);
            if (result != 0)
            {
                Console.WriteLine("Failed to install service. Exit code: " + result);
                Console.WriteLine("Make sure Command Prompt is running as Administrator.");
                return;
            }

            Console.WriteLine("Service " + SvcName + " installed.");
            RunSc("start " + SvcName);
        }

        private static void UninstallService()
        {
            try
            {
                using (ServiceController controller = new ServiceController(SvcName))
                {
                    try
                    {
                        if (controller.Status != ServiceControllerStatus.Stopped &&
                            controller.Status != ServiceControllerStatus.StopPending)
                        {
                            controller.Stop();
                        }

                        controller.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
                    }
                    catch (InvalidOperationException)
                    {
                        // Service is already stopped or does not exist.
                    }
                    catch (System.ServiceProcess.TimeoutException)
                    {
                        Console.WriteLine("Timed out waiting for service to stop (30 seconds).");
                        return;
                    }
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine("Warning while stopping service: " + ex.Message);
            }

            int result = RunSc("delete " + SvcName);
            if (result == 0)
                Console.WriteLine("Service " + SvcName + " removed.");
            else
                Console.WriteLine("Failed to remove service. Exit code: " + result);
        }

        private static int RunSc(string arguments)
        {
            try
            {
                ProcessStartInfo info = new ProcessStartInfo("sc.exe", arguments);
                info.UseShellExecute = false;
                info.CreateNoWindow = true;
                info.RedirectStandardOutput = true;
                info.RedirectStandardError = true;

                StringBuilder output = new StringBuilder();
                StringBuilder error = new StringBuilder();

                using (Process process = new Process())
                {
                    process.StartInfo = info;
                    process.OutputDataReceived += delegate(object s, DataReceivedEventArgs e)
                    {
                        if (e.Data != null)
                            output.AppendLine(e.Data);
                    };
                    process.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e)
                    {
                        if (e.Data != null)
                            error.AppendLine(e.Data);
                    };

                    process.Start();
                    process.BeginOutputReadLine();
                    process.BeginErrorReadLine();

                    if (!process.WaitForExit(30000))
                    {
                        try { process.Kill(); }
                        catch { }
                        Console.WriteLine("sc.exe timed out.");
                        return -1;
                    }

                    // Flush remaining async output.
                    process.WaitForExit();

                    string outText = output.ToString().Trim();
                    string errText = error.ToString().Trim();

                    if (outText.Length > 0)
                        Console.WriteLine(outText);

                    if (errText.Length > 0)
                        Console.WriteLine(errText);

                    return process.ExitCode;
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine("Failed to run sc.exe: " + ex.Message);
                return -1;
            }
        }

        protected override void OnStart(string[] args)
        {
            _stopping = false;

            try
            {
                LoadIni();

                if (_processes.Count == 0)
                    throw new InvalidOperationException("Processes list is empty.");

                Directory.CreateDirectory(_logDir);

                if (_retentionDays > 0)
                    CleanupOldLogs(DateTime.Now);

                StringBuilder filter = new StringBuilder();
                for (int i = 0; i < _processes.Count; i++)
                {
                    if (i > 0)
                        filter.Append(" OR ");

                    filter.Append("ProcessName = '");
                    filter.Append(_processes[i].Replace("'", "''"));
                    filter.Append("'");
                }

                string query = "SELECT * FROM Win32_ProcessStartTrace WHERE " + filter;

                _watcher = new ManagementEventWatcher(
                    new ManagementScope(@"\\.\root\cimv2"),
                    new WqlEventQuery(query));

                _watcher.EventArrived += OnProcessCreated;
                _watcher.Start();

                ScheduleNextCleanup();
            }
            catch (Exception ex)
            {
                _stopping = true;
                StopWatcher();
                StopCleanupTimer();

                WriteInternalError("Failed to start service: " + ex);
                throw;
            }
        }

        protected override void OnStop()
        {
            _stopping = true;
            StopCleanupTimer();
            StopWatcher();
            base.OnStop();
        }

        protected override void OnShutdown()
        {
            OnStop();
            base.OnShutdown();
        }

        private void StopWatcher()
        {
            ManagementEventWatcher watcher = _watcher;
            _watcher = null;

            if (watcher == null)
                return;

            try
            {
                watcher.EventArrived -= OnProcessCreated;
                watcher.Stop();
            }
            catch (Exception ex)
            {
                WriteInternalError("Error stopping WMI watcher: " + ex.Message);
            }
            finally
            {
                watcher.Dispose();
            }
        }

        private void ScheduleNextCleanup()
        {
            if (_stopping || _retentionDays <= 0)
                return;

            DateTime now = DateTime.Now;
            DateTime nextMidnight = now.Date.AddDays(1);
            TimeSpan due = nextMidnight - now;

            if (due < TimeSpan.FromSeconds(1))
                due = TimeSpan.FromSeconds(1);

            Timer timer = _cleanupTimer;
            if (timer == null)
            {
                _cleanupTimer = new Timer(
                    CleanupTimerCallback,
                    null,
                    due,
                    TimeSpan.FromMilliseconds(Timeout.Infinite));
            }
            else
            {
                try
                {
                    timer.Change(due, TimeSpan.FromMilliseconds(Timeout.Infinite));
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }

        private void StopCleanupTimer()
        {
            Timer timer = _cleanupTimer;
            _cleanupTimer = null;

            if (timer != null)
            {
                try { timer.Dispose(); }
                catch { }
            }
        }

        private void CleanupTimerCallback(object state)
        {
            if (_stopping || _retentionDays <= 0)
                return;

            CleanupOldLogs(DateTime.Now);
            ScheduleNextCleanup();
        }

        private void LoadIni()
        {
            string iniPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Watch1C.ini");

            _logDir = @"C:\Logs";
            _retentionDays = 30;
            _processes.Clear();
            _processSet.Clear();

            if (!File.Exists(iniPath))
            {
                AddDefaultProcesses();
                return;
            }

            string[] lines = File.ReadAllLines(iniPath, Encoding.UTF8);

            foreach (string rawLine in lines)
            {
                string line = rawLine.Trim();

                if (line.Length == 0 ||
                    line.StartsWith(";", StringComparison.Ordinal) ||
                    line.StartsWith("#", StringComparison.Ordinal) ||
                    line.StartsWith("[", StringComparison.Ordinal))
                    continue;

                int equalsIndex = line.IndexOf('=');
                if (equalsIndex <= 0)
                    continue;

                string key = line.Substring(0, equalsIndex).Trim().ToLowerInvariant();
                string value = line.Substring(equalsIndex + 1).Trim();

                if (key == "logdir")
                {
                    string dir = value.Trim('"').Trim();
                    if (dir.Length > 0)
                        _logDir = Environment.ExpandEnvironmentVariables(dir);
                }
                else if (key == "processes")
                {
                    _processes.Clear();
                    _processSet.Clear();

                    string[] items = value.Split(',');
                    foreach (string item in items)
                        AddProcess(item);
                }
                else if (key == "retentiondays")
                {
                    int days;
                    if (Int32.TryParse(value, NumberStyles.Integer,
                        CultureInfo.InvariantCulture, out days) && days >= 0)
                    {
                        _retentionDays = days;
                    }
                    else
                    {
                        throw new FormatException("Invalid RetentionDays value: " + value);
                    }
                }
            }

            if (_processes.Count == 0)
                throw new InvalidOperationException(
                    "Processes parameter is missing or empty in Watch1C.ini.");
        }

        private void AddDefaultProcesses()
        {
            foreach (string process in DefaultProcesses)
                AddProcess(process);
        }

        private void AddProcess(string process)
        {
            if (String.IsNullOrWhiteSpace(process))
                return;

            string name = process.Trim().Trim('"');
            if (name.Length == 0)
                return;

            if (name.IndexOf('\\') >= 0 || name.IndexOf('/') >= 0)
                throw new FormatException(
                    "Only executable file names (without paths) are allowed in Processes: " + name);

            if (!name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                name += ".exe";

            if (_processSet.Add(name))
                _processes.Add(name);
        }

        private void OnProcessCreated(object sender, EventArrivedEventArgs e)
        {
            if (_stopping)
                return;

            try
            {
                ManagementBaseObject eventData = e.NewEvent;

                string processName = Convert.ToString(eventData["ProcessName"]);
                string processId = Convert.ToString(eventData["ProcessID"], CultureInfo.InvariantCulture);

                if (String.IsNullOrEmpty(processName) || !_processSet.Contains(processName))
                    return;

                string parentProcessId = Convert.ToString(
                    eventData["ParentProcessID"], CultureInfo.InvariantCulture);
                string sessionId = Convert.ToString(
                    eventData["SessionID"], CultureInfo.InvariantCulture);

                string user = TryGetUserFromSid(eventData["Sid"] as byte[]);
                string commandLine;
                string ownerFallback;
                GetProcessDetails(processId, String.IsNullOrEmpty(user), out ownerFallback, out commandLine);

                if (String.IsNullOrEmpty(user))
                    user = String.IsNullOrEmpty(ownerFallback) ? "Unavailable" : ownerFallback;

                DateTime now = DateTime.Now;
                string dateText = now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                string timeText = now.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture);
                string logPath = Path.Combine(_logDir, dateText + LogSuffix);

                lock (_fileLock)
                {
                    if (_stopping)
                        return;

                    bool isNewFile = !File.Exists(logPath);
                    if (isNewFile)
                        Directory.CreateDirectory(_logDir);

                    using (StreamWriter writer = new StreamWriter(logPath, true, Utf8WithBom))
                    {
                        if (isNewFile)
                        {
                            writer.WriteLine(
                                "Time;User;Process;PID;ParentPID;SessionID;CommandLine");
                        }

                        writer.WriteLine(
                            CsvEscape(timeText) + ";" +
                            CsvEscape(user) + ";" +
                            CsvEscape(processName) + ";" +
                            CsvEscape(processId) + ";" +
                            CsvEscape(parentProcessId) + ";" +
                            CsvEscape(sessionId) + ";" +
                            CsvEscape(commandLine));
                    }
                }
            }
            catch (Exception ex)
            {
                WriteInternalError("Event handling error: " + ex);
            }
        }

        private static string TryGetUserFromSid(byte[] sidBytes)
        {
            if (sidBytes == null || sidBytes.Length == 0)
                return null;

            try
            {
                SecurityIdentifier sid = new SecurityIdentifier(sidBytes, 0);
                return sid.Translate(typeof(NTAccount)).Value;
            }
            catch
            {
                return null;
            }
        }

        private void GetProcessDetails(
            string processId,
            bool needOwner,
            out string user,
            out string commandLine)
        {
            user = String.Empty;
            commandLine = String.Empty;

            uint pid;
            if (!UInt32.TryParse(processId, NumberStyles.Integer,
                CultureInfo.InvariantCulture, out pid))
                return;

            try
            {
                string path = "Win32_Process.Handle='" +
                              pid.ToString(CultureInfo.InvariantCulture) + "'";

                using (ManagementObject process = new ManagementObject(path))
                {
                    process.Get();

                    object commandLineValue = process["CommandLine"];
                    if (commandLineValue != null)
                        commandLine = Convert.ToString(commandLineValue);

                    if (needOwner)
                    {
                        object[] ownerArgs = new object[2];
                        object result = process.InvokeMethod("GetOwner", ownerArgs);

                        int returnCode = Convert.ToInt32(result, CultureInfo.InvariantCulture);
                        if (returnCode == 0)
                        {
                            string account = Convert.ToString(ownerArgs[0]);
                            string domain = Convert.ToString(ownerArgs[1]);

                            if (!String.IsNullOrEmpty(account))
                                user = String.IsNullOrEmpty(domain)
                                    ? account
                                    : domain + "\\" + account;
                        }
                        else
                        {
                            user = "GetOwner:" + returnCode.ToString(CultureInfo.InvariantCulture);
                        }
                    }
                }
            }
            catch (ManagementException ex)
            {
                if (ex.ErrorCode != ManagementStatus.NotFound)
                {
                    WriteInternalError(
                        "Failed to query PID " + processId + ": " + ex.Message);
                }
            }
            catch (Exception ex)
            {
                WriteInternalError(
                    "Error querying PID " + processId + ": " + ex.Message);
            }
        }

        private static string CsvEscape(string value)
        {
            if (value == null)
                value = String.Empty;

            value = value.Replace("\r", " ").Replace("\n", " ");
            return "\"" + value.Replace("\"", "\"\"") + "\"";
        }

        private void CleanupOldLogs(DateTime now)
        {
            if (_retentionDays <= 0 || _stopping)
                return;

            string today = now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

            lock (_fileLock)
            {
                if (_lastCleanupDate == today)
                    return;

                try
                {
                    if (!Directory.Exists(_logDir))
                    {
                        _lastCleanupDate = today;
                        return;
                    }

                    DateTime cutoff = now.Date.AddDays(-_retentionDays);
                    string[] files = Directory.GetFiles(_logDir, "*" + LogSuffix);
                    int expectedLength = 10 + LogSuffix.Length;

                    foreach (string file in files)
                    {
                        string fileName = Path.GetFileName(file);
                        DateTime logDate;

                        if (fileName.Length != expectedLength ||
                            !DateTime.TryParseExact(
                                fileName.Substring(0, 10),
                                "yyyy-MM-dd",
                                CultureInfo.InvariantCulture,
                                DateTimeStyles.None,
                                out logDate))
                            continue;

                        if (logDate.Date < cutoff)
                            File.Delete(file);
                    }

                    _lastCleanupDate = today;
                }
                catch (Exception ex)
                {
                    WriteInternalError("Log cleanup error: " + ex);
                }
            }
        }

        private void WriteInternalError(string message)
        {
            string line = DateTime.Now.ToString(
                "yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture) +
                " " + message + Environment.NewLine;

            if (!TryAppendError(_logDir, line))
                TryAppendError(AppDomain.CurrentDomain.BaseDirectory, line);
        }

        private bool TryAppendError(string directory, string line)
        {
            if (String.IsNullOrEmpty(directory))
                return false;

            try
            {
                Directory.CreateDirectory(directory);
                string errorPath = Path.Combine(directory, "Watch1C_error.log");

                lock (_fileLock)
                    File.AppendAllText(errorPath, line, Utf8WithBom);

                return true;
            }
            catch
            {
                return false;
            }
        }
    }
}

//C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:exe /out:C:\Watch1C\Watch1C.exe /r:System.ServiceProcess.dll /r:System.Management.dll C:\Watch1C\Watch1C.cs
