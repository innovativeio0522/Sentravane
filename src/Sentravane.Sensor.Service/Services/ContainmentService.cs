using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Sentravane.Sensor.Service.Native;

namespace Sentravane.Sensor.Service.Services;

public interface IContainmentService
{
    bool IsQuarantined { get; }
    ContainmentResult SuspendProcessTree(int rootPid, string reason);
    bool IsolateEndpointNetwork();
    bool RestoreEndpointNetwork();
}

public record ContainmentResult(bool Success, List<int> SuspendedPids, string Message);

public record C2IpPermitTarget(IPAddress Address, ushort? Port);

public record WfpQuarantineExemptions(
    bool PermitLoopbackV4,
    bool PermitLoopbackV6,
    IReadOnlyList<C2IpPermitTarget> C2Targets,
    string? SensorAppPath);

public class ContainmentService : IContainmentService, IDisposable
{
    private const byte PermitWeight = 15;
    private const byte BlockWeight = 1;
    private static readonly TimeSpan DefaultQuarantineDecayDuration = TimeSpan.FromHours(4);

    private readonly ILogger<ContainmentService> _logger;
    private readonly IConfiguration? _config;
    private readonly TimeSpan _quarantineDecayDuration;
    private readonly object _syncLock = new();
    private IntPtr _wfpEngineHandle = IntPtr.Zero;
    private readonly List<ulong> _activeFilterIds = new();
    private Timer? _decayTimer;

    public bool IsQuarantined
    {
        get
        {
            lock (_syncLock)
            {
                return _wfpEngineHandle != IntPtr.Zero;
            }
        }
    }

    public ContainmentService(
        ILogger<ContainmentService> logger,
        IConfiguration? config = null,
        TimeSpan? quarantineDecayDuration = null)
    {
        _logger = logger;
        _config = config;

        if (quarantineDecayDuration.HasValue && quarantineDecayDuration.Value > TimeSpan.Zero)
        {
            _quarantineDecayDuration = quarantineDecayDuration.Value;
        }
        else if (int.TryParse(_config?["Sentravane:QuarantineDecayMinutes"], out int decayMinutes) && decayMinutes > 0)
        {
            _quarantineDecayDuration = TimeSpan.FromMinutes(decayMinutes);
        }
        else
        {
            _quarantineDecayDuration = DefaultQuarantineDecayDuration;
        }
    }

    /// <summary>
    /// Computes the WFP permit exemptions needed so dynamic network quarantine preserves
    /// loopback traffic and Sentravane C2 connectivity for remote LiftQuarantine commands.
    /// </summary>
    public static WfpQuarantineExemptions BuildQuarantineExemptions(
        string? serverUrl,
        string? sensorExecutablePath = null,
        Func<string, IPAddress[]>? dnsResolver = null)
    {
        var c2Targets = new List<C2IpPermitTarget>();
        if (!string.IsNullOrWhiteSpace(serverUrl) && Uri.TryCreate(serverUrl.Trim(), UriKind.Absolute, out var uri))
        {
            ushort? port = uri.Port > 0 && uri.Port <= ushort.MaxValue ? (ushort)uri.Port : null;
            if (IPAddress.TryParse(uri.Host, out var literalIp))
            {
                if (!IPAddress.IsLoopback(literalIp))
                {
                    c2Targets.Add(new C2IpPermitTarget(literalIp, port));
                }
            }
            else if (!string.Equals(uri.Host, "localhost", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    var resolver = dnsResolver ?? Dns.GetHostAddresses;
                    foreach (var ip in resolver(uri.Host))
                    {
                        if (!IPAddress.IsLoopback(ip) &&
                            (ip.AddressFamily == AddressFamily.InterNetwork || ip.AddressFamily == AddressFamily.InterNetworkV6))
                        {
                            c2Targets.Add(new C2IpPermitTarget(ip, port));
                        }
                    }
                }
                catch
                {
                    // DNS resolution may be unavailable offline; App-ID permit rule still covers C2
                }
            }
        }

        string? resolvedAppPath = null;
        if (!string.IsNullOrWhiteSpace(sensorExecutablePath))
        {
            resolvedAppPath = sensorExecutablePath;
        }
        else if (!string.IsNullOrWhiteSpace(Environment.ProcessPath) &&
                 Environment.ProcessPath.EndsWith("Sentravane.Sensor.Service.exe", StringComparison.OrdinalIgnoreCase))
        {
            resolvedAppPath = Environment.ProcessPath;
        }

        return new WfpQuarantineExemptions(
            PermitLoopbackV4: true,
            PermitLoopbackV6: true,
            C2Targets: c2Targets,
            SensorAppPath: resolvedAppPath);
    }

    public ContainmentResult SuspendProcessTree(int rootPid, string reason)
    {
        _logger.LogWarning("Initiating atomic suspension for process tree rooted at PID {Pid}. Reason: {Reason}", rootPid, reason);

        var pidsToSuspend = new List<int>();
        try
        {
            var tree = BuildProcessTree(rootPid);
            pidsToSuspend.AddRange(tree);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to fully enumerate process tree for PID {Pid}", rootPid);
            pidsToSuspend.Add(rootPid);
        }

        var successfullySuspended = new List<int>();
        foreach (var pid in pidsToSuspend)
        {
            IntPtr hProcess = Kernel32Native.OpenProcess(Kernel32Native.PROCESS_SUSPEND_RESUME, false, (uint)pid);
            if (hProcess != IntPtr.Zero)
            {
                try
                {
                    int status = Ntdll.NtSuspendProcess(hProcess);
                    if (status == 0)
                    {
                        successfullySuspended.Add(pid);
                        _logger.LogInformation("Successfully suspended PID {Pid}", pid);
                    }
                    else
                    {
                        _logger.LogError("NtSuspendProcess failed on PID {Pid} with NTSTATUS {Status}", pid, status);
                    }
                }
                finally
                {
                    Kernel32Native.CloseHandle(hProcess);
                }
            }
            else
            {
                _logger.LogWarning("Failed to open process handle for PID {Pid}. Error: {Error}", pid, Marshal.GetLastWin32Error());
            }
        }

        return new ContainmentResult(successfullySuspended.Count > 0, successfullySuspended, $"Suspended {successfullySuspended.Count}/{pidsToSuspend.Count} processes in tree");
    }

    private static List<int> BuildProcessTree(int rootPid)
    {
        var result = new List<int> { rootPid };
        var parentChildMap = new Dictionary<int, List<int>>();

        IntPtr snapshot = Kernel32Native.CreateToolhelp32Snapshot(Kernel32Native.TH32CS_SNAPPROCESS, 0);
        if (snapshot == IntPtr.Zero || snapshot == new IntPtr(-1))
        {
            return result;
        }

        try
        {
            var entry = new Kernel32Native.PROCESSENTRY32();
            entry.dwSize = (uint)Marshal.SizeOf(typeof(Kernel32Native.PROCESSENTRY32));

            if (Kernel32Native.Process32First(snapshot, ref entry))
            {
                do
                {
                    int parentId = (int)entry.th32ParentProcessID;
                    int procId = (int)entry.th32ProcessID;

                    if (!parentChildMap.ContainsKey(parentId))
                    {
                        parentChildMap[parentId] = new List<int>();
                    }
                    parentChildMap[parentId].Add(procId);
                }
                while (Kernel32Native.Process32Next(snapshot, ref entry));
            }
        }
        finally
        {
            Kernel32Native.CloseHandle(snapshot);
        }

        var queue = new Queue<int>();
        queue.Enqueue(rootPid);

        while (queue.Count > 0)
        {
            int current = queue.Dequeue();
            if (parentChildMap.TryGetValue(current, out var children))
            {
                foreach (var child in children)
                {
                    if (!result.Contains(child))
                    {
                        result.Add(child);
                        queue.Enqueue(child);
                    }
                }
            }
        }

        return result;
    }

    public bool IsolateEndpointNetwork()
    {
        _logger.LogWarning("Activating Windows Filtering Platform ephemeral dynamic network quarantine");

        lock (_syncLock)
        {
            if (_wfpEngineHandle != IntPtr.Zero)
            {
                _logger.LogInformation("WFP dynamic quarantine is already active");
                ResetDecayTimer();
                return true;
            }

            var session = new WfpNative.FWPM_SESSION0
            {
                flags = WfpNative.FWPM_SESSION_FLAG_DYNAMIC,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0
                {
                    name = "Sentravane Dynamic Quarantine Session",
                    description = "Dynamic network quarantine session preserving C2 connectivity during active security incident"
                }
            };

            uint result = WfpNative.FwpmEngineOpen0(null, WfpNative.RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out _wfpEngineHandle);
            if (result != 0)
            {
                _logger.LogError("Failed to open WFP engine. Error code: {Error}", result);
                return false;
            }

            try
            {
                var exemptions = BuildQuarantineExemptions(_config?["Sentravane:ServerUrl"]);

                // 1. High-weight PERMIT exceptions so loopback and Sentravane C2 remain reachable
                if (exemptions.PermitLoopbackV4)
                {
                    AddIpv4SubnetPermitFilter("Sentravane Permit Loopback V4", IPAddress.Parse("127.0.0.0"), 0xFF000000, null);
                }

                if (exemptions.PermitLoopbackV6)
                {
                    AddIpv6SubnetPermitFilter("Sentravane Permit Loopback V6", IPAddress.IPv6Loopback, 128, null);
                }

                if (!string.IsNullOrWhiteSpace(exemptions.SensorAppPath))
                {
                    AddAppIdPermitFilters(exemptions.SensorAppPath);
                }

                foreach (var target in exemptions.C2Targets)
                {
                    if (target.Address.AddressFamily == AddressFamily.InterNetwork)
                    {
                        AddIpv4SubnetPermitFilter(
                            $"Sentravane Permit C2 V4 ({target.Address})",
                            target.Address,
                            0xFFFFFFFF,
                            target.Port);
                    }
                    else if (target.Address.AddressFamily == AddressFamily.InterNetworkV6)
                    {
                        AddIpv6SubnetPermitFilter(
                            $"Sentravane Permit C2 V6 ({target.Address})",
                            target.Address,
                            128,
                            target.Port);
                    }
                }

                // 2. Lower-weight catch-all BLOCK rules on IPv4 and IPv6 outbound ALE connect layers
                AddBlockAllFilter(
                    WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    "Sentravane Ephemeral IPv4 Block",
                    "Blocks all non-exempt outbound IPv4 connections during quarantine");

                AddBlockAllFilter(
                    WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    "Sentravane Ephemeral IPv6 Block",
                    "Blocks all non-exempt outbound IPv6 connections during quarantine");

                ResetDecayTimer();
                _logger.LogInformation(
                    "Dynamic WFP network quarantine established with {Count} filters (auto-decay in {Minutes}m)",
                    _activeFilterIds.Count,
                    _quarantineDecayDuration.TotalMinutes);
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Exception setting up WFP quarantine filters");
                RestoreEndpointNetwork();
                return false;
            }
        }
    }

    private void AddBlockAllFilter(Guid layerKey, string name, string description)
    {
        var filter = new WfpNative.FWPM_FILTER0
        {
            layerKey = layerKey,
            displayData = new WfpNative.FWPM_DISPLAY_DATA0
            {
                name = name,
                description = description
            },
            action = new WfpNative.FWPM_ACTION0
            {
                type = WfpNative.FWP_ACTION_BLOCK
            },
            weight = new WfpNative.FWP_VALUE0
            {
                type = WfpNative.FWP_UINT8,
                value = new UIntPtr(BlockWeight)
            }
        };

        uint res = WfpNative.FwpmFilterAdd0(_wfpEngineHandle, ref filter, IntPtr.Zero, out ulong filterId);
        if (res == 0)
        {
            _activeFilterIds.Add(filterId);
        }
        else
        {
            _logger.LogWarning("Failed to add WFP block filter {Name}. Error: {Error}", name, res);
        }
    }

    private void AddIpv4SubnetPermitFilter(string name, IPAddress address, uint maskHostOrder, ushort? remotePort)
    {
        byte[] bytes = address.GetAddressBytes();
        if (BitConverter.IsLittleEndian)
        {
            Array.Reverse(bytes);
        }
        uint addrHostOrder = BitConverter.ToUInt32(bytes, 0);

        var addrMask = new WfpNative.FWP_V4_ADDR_AND_MASK
        {
            addr = addrHostOrder,
            mask = maskHostOrder
        };

        IntPtr addrMaskPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WfpNative.FWP_V4_ADDR_AND_MASK>());
        IntPtr condPtr = IntPtr.Zero;
        try
        {
            Marshal.StructureToPtr(addrMask, addrMaskPtr, false);

            var conditions = new List<WfpNative.FWPM_FILTER_CONDITION0>
            {
                new()
                {
                    fieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType = WfpNative.FWP_MATCH_EQUAL,
                    conditionValue = new WfpNative.FWP_VALUE0
                    {
                        type = WfpNative.FWP_V4_ADDR_MASK,
                        value = (UIntPtr)(ulong)addrMaskPtr.ToInt64()
                    }
                }
            };

            if (remotePort.HasValue)
            {
                conditions.Add(new WfpNative.FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType = WfpNative.FWP_MATCH_EQUAL,
                    conditionValue = new WfpNative.FWP_VALUE0
                    {
                        type = WfpNative.FWP_UINT16,
                        value = new UIntPtr(remotePort.Value)
                    }
                });
            }

            condPtr = MarshalConditionArray(conditions);
            AddPermitFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, name, (uint)conditions.Count, condPtr);
        }
        finally
        {
            if (condPtr != IntPtr.Zero) Marshal.FreeHGlobal(condPtr);
            Marshal.FreeHGlobal(addrMaskPtr);
        }
    }

    private void AddIpv6SubnetPermitFilter(string name, IPAddress address, byte prefixLength, ushort? remotePort)
    {
        var addrMask = new WfpNative.FWP_V6_ADDR_AND_MASK
        {
            addr = address.GetAddressBytes(),
            prefixLength = prefixLength
        };

        IntPtr addrMaskPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WfpNative.FWP_V6_ADDR_AND_MASK>());
        IntPtr condPtr = IntPtr.Zero;
        try
        {
            Marshal.StructureToPtr(addrMask, addrMaskPtr, false);

            var conditions = new List<WfpNative.FWPM_FILTER_CONDITION0>
            {
                new()
                {
                    fieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType = WfpNative.FWP_MATCH_EQUAL,
                    conditionValue = new WfpNative.FWP_VALUE0
                    {
                        type = WfpNative.FWP_V6_ADDR_MASK,
                        value = (UIntPtr)(ulong)addrMaskPtr.ToInt64()
                    }
                }
            };

            if (remotePort.HasValue)
            {
                conditions.Add(new WfpNative.FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType = WfpNative.FWP_MATCH_EQUAL,
                    conditionValue = new WfpNative.FWP_VALUE0
                    {
                        type = WfpNative.FWP_UINT16,
                        value = new UIntPtr(remotePort.Value)
                    }
                });
            }

            condPtr = MarshalConditionArray(conditions);
            AddPermitFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, name, (uint)conditions.Count, condPtr);
        }
        finally
        {
            if (condPtr != IntPtr.Zero) Marshal.FreeHGlobal(condPtr);
            Marshal.FreeHGlobal(addrMaskPtr);
        }
    }

    private void AddAppIdPermitFilters(string executablePath)
    {
        IntPtr appIdBlob = IntPtr.Zero;
        uint appIdRes = WfpNative.FwpmGetAppIdFromFileName0(executablePath, out appIdBlob);
        if (appIdRes != 0 || appIdBlob == IntPtr.Zero)
        {
            _logger.LogWarning("Could not resolve WFP AppId for {Path}. Error: {Error}", executablePath, appIdRes);
            return;
        }

        IntPtr condPtr = IntPtr.Zero;
        try
        {
            var conditions = new List<WfpNative.FWPM_FILTER_CONDITION0>
            {
                new()
                {
                    fieldKey = WfpNative.FWPM_CONDITION_ALE_APP_ID,
                    matchType = WfpNative.FWP_MATCH_EQUAL,
                    conditionValue = new WfpNative.FWP_VALUE0
                    {
                        type = WfpNative.FWP_BYTE_BLOB_TYPE,
                        value = (UIntPtr)(ulong)appIdBlob.ToInt64()
                    }
                }
            };

            condPtr = MarshalConditionArray(conditions);
            AddPermitFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "Sentravane Permit Sensor App V4", 1, condPtr);
            AddPermitFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "Sentravane Permit Sensor App V6", 1, condPtr);
        }
        finally
        {
            if (condPtr != IntPtr.Zero) Marshal.FreeHGlobal(condPtr);
            WfpNative.FwpmFreeMemory0(ref appIdBlob);
        }
    }

    private void AddPermitFilter(Guid layerKey, string name, uint conditionCount, IntPtr conditionsPtr)
    {
        var filter = new WfpNative.FWPM_FILTER0
        {
            layerKey = layerKey,
            displayData = new WfpNative.FWPM_DISPLAY_DATA0
            {
                name = name,
                description = "Permits essential Sentravane C2 or loopback connectivity during quarantine"
            },
            numFilterConditions = conditionCount,
            filterCondition = conditionsPtr,
            action = new WfpNative.FWPM_ACTION0
            {
                type = WfpNative.FWP_ACTION_PERMIT
            },
            weight = new WfpNative.FWP_VALUE0
            {
                type = WfpNative.FWP_UINT8,
                value = new UIntPtr(PermitWeight)
            }
        };

        uint res = WfpNative.FwpmFilterAdd0(_wfpEngineHandle, ref filter, IntPtr.Zero, out ulong filterId);
        if (res == 0)
        {
            _activeFilterIds.Add(filterId);
        }
        else
        {
            _logger.LogWarning("Failed to add WFP permit filter {Name}. Error: {Error}", name, res);
        }
    }

    private static IntPtr MarshalConditionArray(IReadOnlyList<WfpNative.FWPM_FILTER_CONDITION0> conditions)
    {
        int structSize = Marshal.SizeOf<WfpNative.FWPM_FILTER_CONDITION0>();
        IntPtr buffer = Marshal.AllocHGlobal(structSize * conditions.Count);
        for (int i = 0; i < conditions.Count; i++)
        {
            IntPtr itemPtr = IntPtr.Add(buffer, i * structSize);
            Marshal.StructureToPtr(conditions[i], itemPtr, false);
        }
        return buffer;
    }

    private void ResetDecayTimer()
    {
        _decayTimer?.Dispose();
        _decayTimer = new Timer(_ =>
        {
            _logger.LogWarning(
                "Quarantine fail-safe decay timer expired after {Minutes} minutes; automatically releasing WFP quarantine",
                _quarantineDecayDuration.TotalMinutes);
            RestoreEndpointNetwork();
        }, null, _quarantineDecayDuration, Timeout.InfiniteTimeSpan);
    }

    public bool RestoreEndpointNetwork()
    {
        _logger.LogInformation("Releasing dynamic network quarantine filters");

        lock (_syncLock)
        {
            _decayTimer?.Dispose();
            _decayTimer = null;

            if (_wfpEngineHandle != IntPtr.Zero)
            {
                try
                {
                    foreach (var filterId in _activeFilterIds)
                    {
                        WfpNative.FwpmFilterDeleteById0(_wfpEngineHandle, filterId);
                    }
                    _activeFilterIds.Clear();
                    WfpNative.FwpmEngineClose0(_wfpEngineHandle);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Error closing WFP quarantine session");
                }
                finally
                {
                    _wfpEngineHandle = IntPtr.Zero;
                }
            }
            return true;
        }
    }

    public void Dispose()
    {
        RestoreEndpointNetwork();
    }
}
