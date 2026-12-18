using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using Sentravane.Server.Web.Data;
using Sentravane.Server.Web.Data.Entities;
using Sentravane.Server.Web.Services;
using Sentravane.Shared.Contracts;
using Sentravane.Shared.Models;

namespace Sentravane.Server.Web.Hubs;

public class FleetHub(
    AppDbContext dbContext,
    WebhookDispatcher webhookDispatcher,
    ILogger<FleetHub> logger) : Hub<IFleetHubClient>, IFleetHubServer
{
    // Thread-safe mapping of ConnectionId -> EndpointId for authenticated sensor agents
    private static readonly ConcurrentDictionary<string, string> ConnectionMap = new();

    public override async Task OnConnectedAsync()
    {
        var httpContext = Context.GetHttpContext();
        var endpointId = httpContext?.Request.Headers["X-Endpoint-Id"].FirstOrDefault()
            ?? httpContext?.Request.Headers["X-Endpoint-ID"].FirstOrDefault();
        var agentSecret = httpContext?.Request.Headers["X-Agent-Secret"].FirstOrDefault();

        if (!string.IsNullOrEmpty(endpointId))
        {
            var endpoint = await dbContext.Endpoints
                .Include(e => e.Tenant)
                .FirstOrDefaultAsync(e => e.Id == endpointId);

            if (endpoint == null)
            {
                logger.LogWarning("Rejecting SignalR connection: Unknown endpoint {EndpointId}", endpointId);
                Context.Abort();
                return;
            }

            if (endpoint.Tenant is { IsActive: false })
            {
                logger.LogWarning("Rejecting SignalR connection: Tenant {TenantId} is suspended for endpoint {EndpointId}",
                    endpoint.TenantId, endpointId);
                Context.Abort();
                return;
            }

            if (string.IsNullOrEmpty(endpoint.AgentSecretHash) ||
                string.IsNullOrEmpty(agentSecret) ||
                !VerifySecret(agentSecret, endpoint.AgentSecretHash))
            {
                logger.LogWarning("Rejecting SignalR connection: Invalid or missing agent secret for endpoint {EndpointId}", endpointId);
                Context.Abort();
                return;
            }

            ConnectionMap[Context.ConnectionId] = endpointId;
            endpoint.CurrentConnectionId = Context.ConnectionId;
            endpoint.Status = EndpointStatus.Online;
            endpoint.LastHeartbeatUtc = DateTime.UtcNow;
            await dbContext.SaveChangesAsync();
            logger.LogInformation("Endpoint {EndpointId} connected with socket {ConnectionId}", endpointId, Context.ConnectionId);

            await Clients.Groups("superadmins", $"tenant_{endpoint.TenantId}").FleetUpdated();
        }
        else if (Context.User?.Identity?.IsAuthenticated == true)
        {
            // Dashboard browser session: join scoped tenant or superadmin group
            if (Context.User.IsInRole("SuperAdmin"))
            {
                await Groups.AddToGroupAsync(Context.ConnectionId, "superadmins");
            }
            else if (Context.User.FindFirst("TenantId")?.Value is { Length: > 0 } tenantId)
            {
                await Groups.AddToGroupAsync(Context.ConnectionId, $"tenant_{tenantId}");
            }
            else
            {
                logger.LogWarning("Rejecting SignalR connection: Authenticated user lacks valid role/tenant scope");
                Context.Abort();
                return;
            }
        }
        else
        {
            logger.LogWarning("Rejecting unauthenticated SignalR connection {ConnectionId}", Context.ConnectionId);
            Context.Abort();
            return;
        }

        await base.OnConnectedAsync();
    }

    public override async Task OnDisconnectedAsync(Exception? exception)
    {
        if (ConnectionMap.TryRemove(Context.ConnectionId, out var endpointId))
        {
            var endpoint = await dbContext.Endpoints.FindAsync(endpointId);
            if (endpoint != null)
            {
                endpoint.Status = EndpointStatus.Offline;
                endpoint.CurrentConnectionId = null;
                await dbContext.SaveChangesAsync();
                logger.LogInformation("Endpoint {EndpointId} disconnected", endpointId);

                await Clients.Groups("superadmins", $"tenant_{endpoint.TenantId}").FleetUpdated();
            }
        }

        await base.OnDisconnectedAsync(exception);
    }

    public async Task SendHeartbeat(HeartbeatPayload payload)
    {
        var authenticatedEndpointId = RequireAuthenticatedEndpointId();
        if (!string.IsNullOrWhiteSpace(payload.EndpointId) &&
            !string.Equals(payload.EndpointId, authenticatedEndpointId, StringComparison.Ordinal))
        {
            throw new HubException("Endpoint identity mismatch.");
        }

        var endpoint = await dbContext.Endpoints.FindAsync(authenticatedEndpointId);
        if (endpoint != null)
        {
            endpoint.LastHeartbeatUtc = DateTime.UtcNow;
            endpoint.Status = payload.ContainmentStatus == ContainmentStatus.Quarantined
                ? EndpointStatus.Quarantined
                : EndpointStatus.Online;
            await dbContext.SaveChangesAsync();

            await Clients.Groups("superadmins", $"tenant_{endpoint.TenantId}").FleetUpdated();
        }

        await Clients.Caller.AcknowledgeHeartbeat(DateTime.UtcNow);
    }

    public async Task ReportIncident(ForensicSnapshotPayload snapshot)
    {
        var authenticatedEndpointId = RequireAuthenticatedEndpointId();
        if (!string.IsNullOrWhiteSpace(snapshot.EndpointId) &&
            !string.Equals(snapshot.EndpointId, authenticatedEndpointId, StringComparison.Ordinal))
        {
            throw new HubException("Endpoint identity mismatch.");
        }

        var authoritativeSnapshot = snapshot with { EndpointId = authenticatedEndpointId };

        logger.LogWarning("Incident reported by {EndpointId}: {Reason} (PID {Pid})",
            authenticatedEndpointId, authoritativeSnapshot.TriggerReason, authoritativeSnapshot.OffendingProcess.Pid);

        var incident = new Incident
        {
            EndpointId = authenticatedEndpointId,
            Reason = authoritativeSnapshot.TriggerReason,
            CanaryPath = authoritativeSnapshot.CanaryFilePath,
            OffendingPid = authoritativeSnapshot.OffendingProcess.Pid,
            ProcessName = authoritativeSnapshot.OffendingProcess.ProcessName,
            CommandLine = authoritativeSnapshot.OffendingProcess.CommandLine,
            ForensicSnapshotJson = JsonSerializer.Serialize(authoritativeSnapshot),
            OccurredAtUtc = authoritativeSnapshot.TimestampUtc
        };

        dbContext.Incidents.Add(incident);

        var endpoint = await dbContext.Endpoints.FindAsync(authenticatedEndpointId);
        if (endpoint != null)
        {
            endpoint.Status = EndpointStatus.Quarantined;
        }

        await dbContext.SaveChangesAsync();

        // Notify authenticated dashboard browsers in real time
        if (endpoint != null)
        {
            await Clients.Groups("superadmins", $"tenant_{endpoint.TenantId}").ReportIncident(authoritativeSnapshot);
        }

        // Dispatch background webhook alert to tenant-configured webhook
        var tenant = endpoint != null ? await dbContext.Tenants.FindAsync(endpoint.TenantId) : null;
        var webhookUrl = tenant?.WebhookUrl;
        if (!string.IsNullOrWhiteSpace(webhookUrl))
        {
            var format = tenant?.WebhookFormat ?? SiemFormat.GenericJson;
            _ = webhookDispatcher.BroadcastIncidentAsync(webhookUrl, authoritativeSnapshot, format);
        }
    }

    private string RequireAuthenticatedEndpointId()
    {
        if (!ConnectionMap.TryGetValue(Context.ConnectionId, out var endpointId) ||
            string.IsNullOrWhiteSpace(endpointId))
        {
            throw new HubException("Unauthorized: connection is not an authenticated endpoint agent.");
        }

        return endpointId;
    }

    private static bool VerifySecret(string secret, string expectedHashHex)
    {
        try
        {
            var expectedBytes = Convert.FromHexString(expectedHashHex);
            var actualBytes = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(secret));
            return expectedBytes.Length == actualBytes.Length &&
                   CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public Task ReportUsbEvent(string serialNumber, bool isAuthorized, string actionTaken)
    {
        var endpointId = RequireAuthenticatedEndpointId();
        logger.LogInformation("USB Event from {EndpointId}: Serial={Serial}, Authorized={Authorized}, Action={Action}",
            endpointId, serialNumber, isAuthorized, actionTaken);
        return Task.CompletedTask;
    }
}
