using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Sentravane.Server.Web.Services;
using Sentravane.Shared.Models;
using Xunit;

namespace Sentravane.Tests;

public class SiemPayloadFormatterTests
{
    private static ForensicSnapshotPayload CreateTestSnapshot()
    {
        return new ForensicSnapshotPayload
        {
            EndpointId = "EP-TEST-001",
            IncidentId = "INC-12345",
            TimestampUtc = new DateTime(2026, 11, 30, 10, 0, 0, DateTimeKind.Utc),
            TriggerReason = IncidentReason.CanaryModification,
            CanaryFilePath = @"C:\Users\victim\Documents\!00_sentravane_canary.docx",
            OffendingProcess = new ProcessEntry
            {
                Pid = 9988,
                ProcessName = "lockbit.exe",
                ImagePath = @"C:\Temp\lockbit.exe",
                CommandLine = "lockbit.exe --encrypt",
                UserSid = "S-1-5-21-123456789",
                ParentPid = 1000,
                ParentName = "explorer.exe"
            },
            ActiveNetworkSockets = new List<SocketEntry>
            {
                new() { LocalIp = "192.168.1.100", LocalPort = 54321, RemoteIp = "198.51.100.1", RemotePort = 443 }
            },
            RecentModifiedFiles = new List<string>
            {
                @"C:\Users\victim\Documents\report.docx",
                @"C:\Users\victim\Documents\finances.xlsx"
            },
            ContainmentActionsTaken = new List<string>
            {
                "NtSuspendProcess(9988)",
                "WFP Network Quarantine Applied"
            }
        };
    }

    [Fact]
    public void SplunkHecFormatter_GeneratesValidHecEnvelope()
    {
        var snapshot = CreateTestSnapshot();
        var formatter = new SplunkHecFormatter();

        string json = formatter.FormatPayload(snapshot);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        Assert.True(root.TryGetProperty("time", out var timeProp));
        Assert.True(timeProp.GetInt64() > 0);
        Assert.Equal("EP-TEST-001", root.GetProperty("host").GetString());
        Assert.Equal("sentravane:incident", root.GetProperty("sourcetype").GetString());
        Assert.Equal("sentravane:sensor", root.GetProperty("source").GetString());

        var ev = root.GetProperty("event");
        Assert.Equal("INC-12345", ev.GetProperty("incident_id").GetString());
        Assert.Equal("CanaryModification", ev.GetProperty("trigger_reason").GetString());
        Assert.Equal(9988, ev.GetProperty("offending_process").GetProperty("pid").GetInt32());
        Assert.Equal("lockbit.exe", ev.GetProperty("offending_process").GetProperty("name").GetString());
        Assert.Equal(1, ev.GetProperty("active_sockets_count").GetInt32());
    }

    [Fact]
    public void MicrosoftSentinelFormatter_GeneratesValidLogAnalyticsRecordArray()
    {
        var snapshot = CreateTestSnapshot();
        var formatter = new MicrosoftSentinelFormatter();

        string json = formatter.FormatPayload(snapshot);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        // Sentinel payload must be an array of records
        Assert.Equal(JsonValueKind.Array, root.ValueKind);
        Assert.Equal(1, root.GetArrayLength());

        var record = root[0];
        Assert.Equal("EP-TEST-001", record.GetProperty("EndpointId").GetString());
        Assert.Equal("Sentravane Ransomware Containment Event", record.GetProperty("AlertName").GetString());
        Assert.Equal("High", record.GetProperty("Severity").GetString());
        Assert.Equal("CanaryModification", record.GetProperty("TriggerReason").GetString());
        Assert.Equal(9988, record.GetProperty("ProcessId").GetInt32());
        Assert.Equal("lockbit.exe", record.GetProperty("ProcessName").GetString());
        Assert.Equal("ProcessTreeSuspended_WfpNetworkIsolated", record.GetProperty("ContainmentAction").GetString());
    }

    [Fact]
    public void ElasticCommonSchemaFormatter_GeneratesValidEcsStructure()
    {
        var snapshot = CreateTestSnapshot();
        var formatter = new ElasticCommonSchemaFormatter();

        string json = formatter.FormatPayload(snapshot);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        Assert.True(root.TryGetProperty("@timestamp", out _));

        var ev = root.GetProperty("event");
        Assert.Equal("alert", ev.GetProperty("kind").GetString());
        Assert.Equal("ransomware-containment", ev.GetProperty("action").GetString());
        Assert.Equal("CanaryModification", ev.GetProperty("reason").GetString());

        var proc = root.GetProperty("process");
        Assert.Equal(9988, proc.GetProperty("pid").GetInt32());
        Assert.Equal("lockbit.exe", proc.GetProperty("name").GetString());

        var host = root.GetProperty("host");
        Assert.Equal("EP-TEST-001", host.GetProperty("id").GetString());

        var file = root.GetProperty("file");
        Assert.Equal(@"C:\Users\victim\Documents\!00_sentravane_canary.docx", file.GetProperty("path").GetString());
    }

    [Fact]
    public void GenericJsonFormatter_OutputsCleanSnapshotJson()
    {
        var snapshot = CreateTestSnapshot();
        var formatter = new GenericJsonFormatter();

        string json = formatter.FormatPayload(snapshot);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        Assert.Equal("EP-TEST-001", root.GetProperty("EndpointId").GetString());
        Assert.Equal("INC-12345", root.GetProperty("IncidentId").GetString());
    }

    private class StubHttpClientFactory(Func<HttpRequestMessage, HttpResponseMessage> handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name)
        {
            var stubHandler = new StubHttpMessageHandler(handler);
            return new HttpClient(stubHandler);
        }
    }

    private class StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(handler(request));
    }

    [Theory]
    [InlineData("https://splunk-hec.corp.internal:8088/services/collector", "sourcetype")]
    [InlineData("https://workspace.ods.opinsights.azure.com/api/logs", "TimeGenerated")]
    [InlineData("https://elastic-cloud.com:9200/_bulk", "@timestamp")]
    public async Task WebhookDispatcher_AutoDetectsSiemFormatFromUrl(string url, string expectedSubString)
    {
        string? capturedBody = null;
        var factory = new StubHttpClientFactory(req =>
        {
            capturedBody = req.Content?.ReadAsStringAsync().GetAwaiter().GetResult();
            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        var dispatcher = new WebhookDispatcher(factory, NullLogger<WebhookDispatcher>.Instance);
        var snapshot = CreateTestSnapshot();

        await dispatcher.BroadcastIncidentAsync(url, snapshot, SiemFormat.GenericJson);

        Assert.NotNull(capturedBody);
        Assert.Contains(expectedSubString, capturedBody);
    }
}
