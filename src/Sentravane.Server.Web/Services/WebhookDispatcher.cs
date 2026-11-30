using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Sentravane.Shared.Models;

namespace Sentravane.Server.Web.Services;

public interface ISiemPayloadFormatter
{
    SiemFormat Format { get; }
    string ContentType { get; }
    string FormatPayload(ForensicSnapshotPayload snapshot);
}

public class GenericJsonFormatter : ISiemPayloadFormatter
{
    public SiemFormat Format => SiemFormat.GenericJson;
    public string ContentType => "application/json";

    public string FormatPayload(ForensicSnapshotPayload snapshot)
    {
        return JsonSerializer.Serialize(snapshot, new JsonSerializerOptions
        {
            WriteIndented = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
        });
    }
}

public class SplunkHecFormatter : ISiemPayloadFormatter
{
    public SiemFormat Format => SiemFormat.SplunkHec;
    public string ContentType => "application/json";

    public string FormatPayload(ForensicSnapshotPayload snapshot)
    {
        var epochSeconds = new DateTimeOffset(snapshot.TimestampUtc).ToUnixTimeSeconds();
        var hecEnvelope = new
        {
            time = epochSeconds,
            host = snapshot.EndpointId,
            source = "sentravane:sensor",
            sourcetype = "sentravane:incident",
            index = "security",
            @event = new
            {
                incident_id = snapshot.IncidentId,
                endpoint_id = snapshot.EndpointId,
                timestamp = snapshot.TimestampUtc.ToString("o"),
                trigger_reason = snapshot.TriggerReason.ToString(),
                canary_file_path = snapshot.CanaryFilePath,
                offending_process = new
                {
                    pid = snapshot.OffendingProcess.Pid,
                    name = snapshot.OffendingProcess.ProcessName,
                    image_path = snapshot.OffendingProcess.ImagePath,
                    command_line = snapshot.OffendingProcess.CommandLine,
                    user_sid = snapshot.OffendingProcess.UserSid,
                    parent_pid = snapshot.OffendingProcess.ParentPid,
                    parent_name = snapshot.OffendingProcess.ParentName
                },
                active_sockets_count = snapshot.ActiveNetworkSockets.Count,
                active_sockets = snapshot.ActiveNetworkSockets,
                recent_modified_files = snapshot.RecentModifiedFiles,
                containment_actions = snapshot.ContainmentActionsTaken,
                status = "Quarantined"
            }
        };

        return JsonSerializer.Serialize(hecEnvelope, new JsonSerializerOptions { WriteIndented = false });
    }
}

public class MicrosoftSentinelFormatter : ISiemPayloadFormatter
{
    public SiemFormat Format => SiemFormat.MicrosoftSentinel;
    public string ContentType => "application/json";

    public string FormatPayload(ForensicSnapshotPayload snapshot)
    {
        var record = new Dictionary<string, object?>
        {
            ["TimeGenerated"] = snapshot.TimestampUtc.ToString("o"),
            ["IncidentId"] = snapshot.IncidentId,
            ["EndpointId"] = snapshot.EndpointId,
            ["AlertName"] = "Sentravane Ransomware Containment Event",
            ["Severity"] = "High",
            ["ThreatCategory"] = "Ransomware / Rapid Encryption",
            ["TriggerReason"] = snapshot.TriggerReason.ToString(),
            ["CanaryFilePath"] = snapshot.CanaryFilePath ?? string.Empty,
            ["ProcessId"] = snapshot.OffendingProcess.Pid,
            ["ProcessName"] = snapshot.OffendingProcess.ProcessName ?? string.Empty,
            ["ProcessImagePath"] = snapshot.OffendingProcess.ImagePath ?? string.Empty,
            ["ProcessCommandLine"] = snapshot.OffendingProcess.CommandLine ?? string.Empty,
            ["ParentProcessId"] = snapshot.OffendingProcess.ParentPid,
            ["ParentProcessName"] = snapshot.OffendingProcess.ParentName ?? string.Empty,
            ["UserSid"] = snapshot.OffendingProcess.UserSid ?? string.Empty,
            ["ActiveSocketCount"] = snapshot.ActiveNetworkSockets.Count,
            ["ModifiedFilesCount"] = snapshot.RecentModifiedFiles.Count,
            ["ContainmentAction"] = "ProcessTreeSuspended_WfpNetworkIsolated",
            ["Status"] = "Contained"
        };

        // Sentinel / Log Analytics API expects an array of records
        return JsonSerializer.Serialize(new[] { record }, new JsonSerializerOptions { WriteIndented = false });
    }
}

public class ElasticCommonSchemaFormatter : ISiemPayloadFormatter
{
    public SiemFormat Format => SiemFormat.ElasticCommonSchema;
    public string ContentType => "application/json";

    public string FormatPayload(ForensicSnapshotPayload snapshot)
    {
        var ecsDoc = new
        {
            timestamp = snapshot.TimestampUtc.ToString("o"),
            @event = new
            {
                id = snapshot.IncidentId,
                kind = "alert",
                category = new[] { "malware", "threat" },
                type = new[] { "denied", "quarantine" },
                action = "ransomware-containment",
                reason = snapshot.TriggerReason.ToString(),
                severity = 90
            },
            host = new
            {
                id = snapshot.EndpointId,
                hostname = snapshot.EndpointId
            },
            process = new
            {
                pid = snapshot.OffendingProcess.Pid,
                name = snapshot.OffendingProcess.ProcessName,
                executable = snapshot.OffendingProcess.ImagePath,
                command_line = snapshot.OffendingProcess.CommandLine,
                parent = new
                {
                    pid = snapshot.OffendingProcess.ParentPid,
                    name = snapshot.OffendingProcess.ParentName
                }
            },
            file = new
            {
                path = snapshot.CanaryFilePath
            },
            sentravane = new
            {
                incident_id = snapshot.IncidentId,
                trigger_reason = snapshot.TriggerReason.ToString(),
                active_sockets_count = snapshot.ActiveNetworkSockets.Count,
                recent_modified_files_count = snapshot.RecentModifiedFiles.Count,
                containment_actions = snapshot.ContainmentActionsTaken
            }
        };

        // ECS requires @timestamp at top level
        var json = JsonSerializer.Serialize(ecsDoc);
        return json.Replace("\"timestamp\":", "\"@timestamp\":");
    }
}

public class WebhookDispatcher(IHttpClientFactory httpClientFactory, ILogger<WebhookDispatcher> logger)
{
    private static readonly Dictionary<SiemFormat, ISiemPayloadFormatter> Formatters = new()
    {
        [SiemFormat.GenericJson] = new GenericJsonFormatter(),
        [SiemFormat.SplunkHec] = new SplunkHecFormatter(),
        [SiemFormat.MicrosoftSentinel] = new MicrosoftSentinelFormatter(),
        [SiemFormat.ElasticCommonSchema] = new ElasticCommonSchemaFormatter()
    };

    public static string FormatSnapshot(ForensicSnapshotPayload snapshot, SiemFormat format)
    {
        var formatter = Formatters.TryGetValue(format, out var f) ? f : Formatters[SiemFormat.GenericJson];
        return formatter.FormatPayload(snapshot);
    }

    public async Task BroadcastIncidentAsync(string webhookUrl, ForensicSnapshotPayload snapshot, SiemFormat format = SiemFormat.GenericJson)
    {
        if (string.IsNullOrWhiteSpace(webhookUrl)) return;

        // Auto-detect SIEM format from URL if caller supplied default GenericJson
        if (format == SiemFormat.GenericJson)
        {
            if (webhookUrl.Contains("/services/collector", StringComparison.OrdinalIgnoreCase))
            {
                format = SiemFormat.SplunkHec;
            }
            else if (webhookUrl.Contains(".ods.opinsights.azure.com", StringComparison.OrdinalIgnoreCase) ||
                     webhookUrl.Contains(".loganalytics.io", StringComparison.OrdinalIgnoreCase))
            {
                format = SiemFormat.MicrosoftSentinel;
            }
            else if (webhookUrl.Contains("/_bulk", StringComparison.OrdinalIgnoreCase) ||
                     webhookUrl.Contains(".elastic-cloud.com", StringComparison.OrdinalIgnoreCase))
            {
                format = SiemFormat.ElasticCommonSchema;
            }
        }

        var formatter = Formatters.TryGetValue(format, out var fmt) ? fmt : Formatters[SiemFormat.GenericJson];

        try
        {
            var client = httpClientFactory.CreateClient();
            var payload = formatter.FormatPayload(snapshot);
            using var content = new StringContent(payload, Encoding.UTF8, formatter.ContentType);

            logger.LogInformation("Dispatching incident {IncidentId} to {Url} using {Format} format ({Length} bytes)",
                snapshot.IncidentId, webhookUrl, format, payload.Length);

            var response = await client.PostAsync(webhookUrl, content);
            if (!response.IsSuccessStatusCode)
            {
                logger.LogWarning("SIEM Webhook dispatch returned non-success code: {StatusCode} from {Url}",
                    response.StatusCode, webhookUrl);
            }
            else
            {
                logger.LogInformation("Successfully dispatched SIEM alert to {Url}", webhookUrl);
            }
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Failed to dispatch incident webhook to {Url} (Format={Format})", webhookUrl, format);
        }
    }
}
