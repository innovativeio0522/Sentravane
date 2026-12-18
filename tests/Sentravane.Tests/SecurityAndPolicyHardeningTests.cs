using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.Extensions.Logging.Abstractions;
using Sentravane.Sensor.Service.Services;
using Sentravane.Server.Web.Controllers;
using Sentravane.Server.Web.Data.Entities;
using Sentravane.Shared.Models;
using Xunit;

namespace Sentravane.Tests;

public class SecurityAndPolicyHardeningTests
{
    [Fact]
    public void BuildQuarantineExemptions_IncludesLoopbackC2IpAndSensorAppId()
    {
        var exemptions = ContainmentService.BuildQuarantineExemptions(
            "https://c2.sentravane.example:8443",
            @"C:\Program Files\Sentravane\Sentravane.Sensor.Service.exe",
            host => host == "c2.sentravane.example"
                ? [IPAddress.Parse("203.0.113.42"), IPAddress.Parse("127.0.0.1")]
                : []);

        Assert.True(exemptions.PermitLoopbackV4);
        Assert.True(exemptions.PermitLoopbackV6);
        Assert.Equal(@"C:\Program Files\Sentravane\Sentravane.Sensor.Service.exe", exemptions.SensorAppPath);

        var target = Assert.Single(exemptions.C2Targets);
        Assert.Equal(IPAddress.Parse("203.0.113.42"), target.Address);
        Assert.Equal((ushort)8443, target.Port);
    }

    [Fact]
    public void CorrelationEngine_ApplyPolicy_EnforcesTogglesDuringIncident()
    {
        var canaryManager = new FakeCanaryManager(@"C:\Users\alice\Documents\decoy.docx");
        var etwCollector = new FakeEtwCollector();
        var containment = new FakeContainmentService();
        var localStore = new FakeLocalStoreService();
        var rapidDetector = new RapidEncryptionDetector(NullLogger<RapidEncryptionDetector>.Instance);
        var dumpService = new FakeForensicDumpService();

        using var engine = new CorrelationEngine(
            NullLogger<CorrelationEngine>.Instance,
            canaryManager,
            etwCollector,
            containment,
            localStore,
            rapidDetector,
            dumpService);

        engine.Start();

        var incidentPayloads = new List<ForensicSnapshotPayload>();
        engine.IncidentDetected += (_, payload) => incidentPayloads.Add(payload);

        // 1. Disable canary tripwires via policy -> canary touch must not fire
        engine.ApplyPolicy(new EndpointPolicy
        {
            CanaryTripwiresEnabled = false,
            WfpQuarantineEnabled = false,
            CaptureMinidumpOnIncident = false,
            RapidBurstThresholdCount = 2,
            RapidBurstWindowSeconds = 5
        });

        Assert.False(engine.CanaryTripwiresEnabled);
        Assert.False(engine.WfpQuarantineEnabled);
        Assert.False(engine.CaptureMinidumpOnIncident);
        Assert.Equal(2, rapidDetector.ThresholdModificationCount);

        etwCollector.Emit(new FileAccessEvent(4001, "evil.exe", @"C:\Users\alice\Documents\decoy.docx", "Write"));
        Assert.Empty(incidentPayloads);
        Assert.Equal(0, containment.SuspendCalls);

        // 2. Trigger rapid encryption burst while WFP + Minidump are disabled by policy
        etwCollector.Emit(new FileAccessEvent(4002, "ransom.exe", @"C:\Users\alice\Documents\a.docx", "Write"));
        etwCollector.Emit(new FileAccessEvent(4002, "ransom.exe", @"C:\Users\alice\Documents\b.docx", "Write"));

        var incident = Assert.Single(incidentPayloads);
        Assert.Equal(IncidentReason.RapidEncryptionAnomaly, incident.TriggerReason);
        Assert.Equal(1, containment.SuspendCalls);
        Assert.Equal(0, containment.IsolateCalls);
        Assert.Equal(0, dumpService.DumpCalls);
        Assert.Contains("WFP Network Quarantine skipped by policy", incident.ContainmentActionsTaken);
    }

    [Fact]
    public void PolicyMapper_UsesStoredCanaryPathsAndFallsBackOnInvalidJson()
    {
        var customPolicy = new Policy
        {
            TenantId = "t1",
            CanaryTripwiresEnabled = false,
            WfpQuarantineEnabled = true,
            RapidBurstThresholdCount = 75,
            RapidBurstWindowSeconds = 12,
            CaptureMinidumpOnIncident = false,
            CanaryPathsJson = "[\"Documents\\\\custom_canary.docx\"]"
        };

        var mapped = PolicyController.ToEndpointPolicy(customPolicy);
        Assert.False(mapped.CanaryTripwiresEnabled);
        Assert.True(mapped.WfpQuarantineEnabled);
        Assert.Equal(75, mapped.RapidBurstThresholdCount);
        Assert.Equal(12, mapped.RapidBurstWindowSeconds);
        Assert.False(mapped.CaptureMinidumpOnIncident);
        Assert.Equal(["Documents\\custom_canary.docx"], mapped.CanaryRelativePaths);

        var malformed = new Policy { CanaryPathsJson = "not-valid-json" };
        var fallback = PolicyController.ToEndpointPolicy(malformed);
        Assert.Equal(3, fallback.CanaryRelativePaths.Count);
    }

    [Fact]
    public async Task FleetHub_RejectsAnonymousAndMismatchedAgentIdentities()
    {
        using var factory = new TestServerFixture();
        var adminClient = factory.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            HandleCookies = true
        });

        await adminClient.PostAsJsonAsync("/api/v1/auth/bootstrap-superadmin", new
        {
            email = "hubadmin@sentravane.internal",
            password = "EnterpriseSecurePassword123!"
        });

        var createResp = await adminClient.PostAsJsonAsync("/api/v1/admin/tenants", new
        {
            name = "Hub Security Corp",
            maxSeats = 5
        });
        var tenantJson = await createResp.Content.ReadFromJsonAsync<JsonElement>();
        string tenantId = tenantJson.GetProperty("id").GetString()!;
        string token = tenantJson.GetProperty("enrollmentToken").GetString()!;

        // Customize tenant policy so we can also verify enrollment returns stored tenant policy
        var policyUpdateResp = await adminClient.PostAsJsonAsync($"/api/v1/policies/{tenantId}", new Policy
        {
            TenantId = tenantId,
            CanaryTripwiresEnabled = true,
            WfpQuarantineEnabled = false,
            RapidBurstThresholdCount = 55,
            RapidBurstWindowSeconds = 9,
            CaptureMinidumpOnIncident = false,
            CanaryPathsJson = "[\"Documents\\\\finance_trap.xlsx\"]"
        });
        Assert.Equal(HttpStatusCode.OK, policyUpdateResp.StatusCode);

        var enrollResp = await adminClient.PostAsJsonAsync("/api/v1/fleet/enroll", new EnrollmentRequest
        {
            EnrollmentToken = token,
            HardwareUuid = "HW-HUB-001",
            Hostname = "HUB-TEST-PC",
            MacAddress = "11:22:33:44:55:66",
            OsVersion = "Windows 11",
            SensorVersion = "1.0.0"
        });
        Assert.Equal(HttpStatusCode.OK, enrollResp.StatusCode);
        var enrolled = (await enrollResp.Content.ReadFromJsonAsync<EnrollmentResponse>())!;
        Assert.NotNull(enrolled.Policies);
        Assert.False(enrolled.Policies.WfpQuarantineEnabled);
        Assert.Equal(55, enrolled.Policies.RapidBurstThresholdCount);
        Assert.Equal(["Documents\\finance_trap.xlsx"], enrolled.Policies.CanaryRelativePaths);

        // 1. Anonymous connection with no headers and no cookie must be aborted
        await using var anonHub = new HubConnectionBuilder()
            .WithUrl("http://localhost/hubs/fleet", opts =>
            {
                opts.HttpMessageHandlerFactory = _ => factory.Server.CreateHandler();
            })
            .Build();

        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await anonHub.StartAsync();
            await anonHub.InvokeAsync("SendHeartbeat", new HeartbeatPayload { EndpointId = enrolled.EndpointId });
        });

        // 2. Agent connection with wrong secret must be aborted
        await using var badSecretHub = new HubConnectionBuilder()
            .WithUrl("http://localhost/hubs/fleet", opts =>
            {
                opts.HttpMessageHandlerFactory = _ => factory.Server.CreateHandler();
                opts.Headers.Add("X-Endpoint-Id", enrolled.EndpointId);
                opts.Headers.Add("X-Agent-Secret", "wrong_secret");
            })
            .Build();

        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await badSecretHub.StartAsync();
            await badSecretHub.InvokeAsync("SendHeartbeat", new HeartbeatPayload { EndpointId = enrolled.EndpointId });
        });

        // 3. Valid agent connects, sends own heartbeat, but spoofing another EndpointId fails
        await using var validHub = new HubConnectionBuilder()
            .WithUrl("http://localhost/hubs/fleet", opts =>
            {
                opts.HttpMessageHandlerFactory = _ => factory.Server.CreateHandler();
                opts.Headers.Add("X-Endpoint-Id", enrolled.EndpointId);
                opts.Headers.Add("X-Agent-Secret", enrolled.AgentSecret);
            })
            .Build();

        await validHub.StartAsync();
        await validHub.InvokeAsync("SendHeartbeat", new HeartbeatPayload { EndpointId = enrolled.EndpointId });

        var spoofEx = await Assert.ThrowsAsync<HubException>(() =>
            validHub.InvokeAsync("SendHeartbeat", new HeartbeatPayload { EndpointId = "other-endpoint-id" }));
        Assert.Contains("mismatch", spoofEx.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void InstallSensorScript_ResolvesProjectsFromRepoRoot()
    {
        var repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var scriptPath = Path.Combine(repoRoot, "scripts", "install-sensor.ps1");
        Assert.True(File.Exists(scriptPath), $"Expected installer script at {scriptPath}");

        string content = File.ReadAllText(scriptPath);
        Assert.Contains("Split-Path $PSScriptRoot -Parent", content);
        Assert.DoesNotContain("Join-Path $PSScriptRoot \"src\\", content);
    }

    private sealed class FakeCanaryManager(params string[] paths) : ICanaryManager
    {
        private readonly HashSet<string> _paths = new(paths, StringComparer.OrdinalIgnoreCase);
        public void InitializeCanaries() { }
        public bool IsCanaryPath(string fullPath) => _paths.Contains(fullPath);
        public void CleanupCanaries() { }
        public IReadOnlyCollection<string> RegisteredPaths => _paths;
    }

    private sealed class FakeEtwCollector : IEtwCollectorService
    {
        public event EventHandler<FileAccessEvent>? FileAccessed;
        public void Start() { }
        public void Stop() { }
        public void Emit(FileAccessEvent evt) => FileAccessed?.Invoke(this, evt);
    }

    private sealed class FakeContainmentService : IContainmentService
    {
        public bool IsQuarantined { get; private set; }
        public int SuspendCalls { get; private set; }
        public int IsolateCalls { get; private set; }

        public ContainmentResult SuspendProcessTree(int rootPid, string reason)
        {
            SuspendCalls++;
            return new ContainmentResult(true, [rootPid], "suspended");
        }

        public bool IsolateEndpointNetwork()
        {
            IsolateCalls++;
            IsQuarantined = true;
            return true;
        }

        public bool RestoreEndpointNetwork()
        {
            IsQuarantined = false;
            return true;
        }
    }

    private sealed class FakeLocalStoreService : ILocalStoreService
    {
        public Task RecordIncidentAsync(ForensicSnapshotPayload snapshot) => Task.CompletedTask;
        public Task EnqueueHeartbeatAsync(HeartbeatPayload payload) => Task.CompletedTask;
        public Task<HeartbeatPayload?> DequeueHeartbeatAsync() => Task.FromResult<HeartbeatPayload?>(null);
    }

    private sealed class FakeForensicDumpService : IForensicDumpService
    {
        public int DumpCalls { get; private set; }
        public string? GenerateProcessMinidump(int pid, string incidentId)
        {
            DumpCalls++;
            return $"fake_{incidentId}_{pid}.dmp";
        }
    }
}
