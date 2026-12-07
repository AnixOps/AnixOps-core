// A stand-in for anixops-mesh.exe for the installer tests on Windows
// (mesh-node-installer-test-windows.ps1, mesh-device-smoke-windows.ps1).
// The real node is not listed as runnable by `capabilities` yet, so the
// installer would stop before it creates a service; this program reports
// `run` and behaves as a Windows service the installer can start, replace
// and put back. Built with the .NET Framework compiler on the runner:
//
//   csc /out:X.exe /r:System.ServiceProcess.dll mesh-installer-standin.cs
//   add /define:BUILD_B for a build with other bytes (an upgrade), or
//   /define:BROKEN for a build whose `run` and `device` exit at once.
//
// `run --config F` serves as the service AnixOpsMesh: it loads wintun.dll
// from its own folder (so the file is locked while it runs, as with the
// real node) and leaves the marker host-changed behind, which only
// `restore-host` removes. Every call is appended to events.log in
// C:\Users\Public\anixops-standin.

using System;
using System.IO;
using System.Runtime.InteropServices;
using System.ServiceProcess;

static class StandIn
{
#if BROKEN
    const string Build = "broken";
#elif BUILD_B
    const string Build = "b";
#else
    const string Build = "a";
#endif
    const string Dir = @"C:\Users\Public\anixops-standin";

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr LoadLibrary(string file);

    static void Event(string text)
    {
        Directory.CreateDirectory(Dir);
        File.AppendAllText(Path.Combine(Dir, "events.log"), Build + " " + text + "\n");
    }

    class Node : ServiceBase
    {
        public Node() { ServiceName = "AnixOpsMesh"; }

        protected override void OnStart(string[] args)
        {
            string dll = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "wintun.dll");
            bool loaded = LoadLibrary(dll) != IntPtr.Zero;
            Event("run loaded-wintun=" + loaded);
            Directory.CreateDirectory(Dir);
            File.WriteAllText(Path.Combine(Dir, "host-changed"), Build);
        }

        protected override void OnStop() { Event("stop"); }
    }

    static int Main(string[] args)
    {
        string command = args.Length > 0 ? args[0] : "";
        switch (command)
        {
            case "version":
                Console.WriteLine("standin-" + Build);
                return 0;
            case "capabilities":
                Console.WriteLine("{\"version\":\"standin-" + Build + "\",\"commands\":[\"capabilities\",\"detect\",\"device\",\"device-status\",\"enroll\",\"import\",\"restore-host\",\"rollback\",\"run\",\"takeover\",\"version\"]}");
                return 0;
            case "restore-host":
                Event("restore-host");
                File.Delete(Path.Combine(Dir, "host-changed"));
                return 0;
            case "run":
                if (Build == "broken") { Event("run refused"); return 1; }
                try { ServiceBase.Run(new Node()); }
                catch (InvalidOperationException) { Event("run outside the service manager"); return 2; }
                return 0;
            case "device":
            case "device-status":
                Event(command + " refused");
                return 1;
            default:
                return 64;
        }
    }
}
