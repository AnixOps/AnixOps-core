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
//
// The commands the node installer calls besides those:
//   import --profile P --out-dir D --report R   writes one network file to D
//       and an empty report, exits 0;
//   takeover [--dry-run] --profile P --state-dir S --report R   a dry run
//       only reports; a real run writes S\takeover.json with one step, the
//       shape the real program writes ({"manifest_version","steps","runs"}),
//       but, like the real one on a machine that was taken over before,
//       finds nothing to do (exit 0, record untouched) when the record
//       already holds steps;
//   rollback --state-dir S [--report R]   empties the steps of the record
//       and exits 0; with the file rollback-fails in the stand-in folder it
//       leaves the record and exits 7, as a rollback that could not finish.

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

    static string Option(string[] args, string name)
    {
        int at = Array.IndexOf(args, name);
        return at >= 0 && at + 1 < args.Length ? args[at + 1] : null;
    }

    // The record in the shape of the real program's takeover.json.
    static string Record(bool withStep)
    {
        return withStep
            ? "{\n  \"manifest_version\": 1,\n  \"steps\": [\n    {\n      \"action\": {\"kind\": \"standin\"},\n      \"at\": 1,\n      \"run\": 1\n    }\n  ],\n  \"runs\": 1\n}"
            : "{\n  \"manifest_version\": 1,\n  \"steps\": [],\n  \"runs\": 0\n}";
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
            case "import":
            {
                string outDir = Option(args, "--out-dir");
                Event("import");
                Directory.CreateDirectory(outDir);
                File.WriteAllText(Path.Combine(outDir, "imported.json"), "{\"config_version\":1,\"name\":\"imported\"}");
                File.WriteAllText(Option(args, "--report"), "{}");
                return 0;
            }
            case "takeover":
            {
                bool dry = Array.IndexOf(args, "--dry-run") >= 0;
                string report = Option(args, "--report");
                if (dry)
                {
                    Event("takeover dry-run");
                    if (report != null) File.WriteAllText(report, "{\"outcome\":\"planned\"}");
                    return 0;
                }
                if (File.Exists(Path.Combine(Dir, "takeover-fails")))
                {
                    Event("takeover failed");
                    if (report != null) File.WriteAllText(report, "{\"outcome\":\"failed\"}");
                    return 7;
                }
                string record = Path.Combine(Option(args, "--state-dir"), "takeover.json");
                bool pending = File.Exists(record) && !File.ReadAllText(record).Contains("\"steps\": []");
                if (pending)
                {
                    Event("takeover nothing-found");
                }
                else
                {
                    Event("takeover");
                    Directory.CreateDirectory(Path.GetDirectoryName(record));
                    File.WriteAllText(record, Record(true));
                }
                if (report != null) File.WriteAllText(report, "{\"outcome\":\"done\"}");
                return 0;
            }
            case "rollback":
            {
                string record = Path.Combine(Option(args, "--state-dir"), "takeover.json");
                string report = Option(args, "--report");
                if (File.Exists(Path.Combine(Dir, "rollback-fails")))
                {
                    Event("rollback failed");
                    if (report != null) File.WriteAllText(report, "{\"ok\":false}");
                    return 7;
                }
                Event("rollback");
                if (File.Exists(record)) File.WriteAllText(record, Record(false));
                if (report != null) File.WriteAllText(report, "{\"ok\":true}");
                return 0;
            }
            case "device":
            case "device-status":
                Event(command + " refused");
                return 1;
            default:
                return 64;
        }
    }
}
