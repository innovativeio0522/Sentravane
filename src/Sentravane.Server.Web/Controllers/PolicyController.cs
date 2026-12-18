using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using Sentravane.Server.Web.Data;
using Sentravane.Server.Web.Data.Entities;
using Sentravane.Server.Web.Hubs;
using Sentravane.Shared.Contracts;
using Sentravane.Shared.Models;

namespace Sentravane.Server.Web.Controllers;

[ApiController]
[Route("api/v1/policies")]
[Authorize]
public class PolicyController(
    AppDbContext dbContext,
    IHubContext<FleetHub, IFleetHubClient> hubContext) : ControllerBase
{
    [HttpGet("{tenantId}")]
    public async Task<IActionResult> GetPolicy(string tenantId)
    {
        if (!User.IsInRole("SuperAdmin") && tenantId != User.FindFirstValue("TenantId"))
        {
            return Forbid();
        }

        var policy = await dbContext.Policies.FirstOrDefaultAsync(p => p.TenantId == tenantId);
        if (policy == null)
        {
            policy = new Policy { TenantId = tenantId };
            dbContext.Policies.Add(policy);
            await dbContext.SaveChangesAsync();
        }

        return Ok(policy);
    }

    [HttpPost("{tenantId}")]
    public async Task<IActionResult> UpdatePolicy(string tenantId, [FromBody] Policy updated)
    {
        if (!User.IsInRole("SuperAdmin") && tenantId != User.FindFirstValue("TenantId"))
        {
            return Forbid();
        }

        var policy = await dbContext.Policies.FirstOrDefaultAsync(p => p.TenantId == tenantId);
        if (policy == null)
        {
            policy = new Policy { TenantId = tenantId };
            dbContext.Policies.Add(policy);
        }

        policy.CanaryTripwiresEnabled = updated.CanaryTripwiresEnabled;
        policy.WfpQuarantineEnabled = updated.WfpQuarantineEnabled;
        policy.RapidBurstThresholdCount = updated.RapidBurstThresholdCount > 0 ? updated.RapidBurstThresholdCount : 40;
        policy.RapidBurstWindowSeconds = updated.RapidBurstWindowSeconds > 0 ? updated.RapidBurstWindowSeconds : 5;
        policy.CaptureMinidumpOnIncident = updated.CaptureMinidumpOnIncident;

        if (!string.IsNullOrWhiteSpace(updated.CanaryPathsJson))
        {
            var parsedPaths = ParseStringList(updated.CanaryPathsJson);
            if (parsedPaths.Count > 0)
            {
                policy.CanaryPathsJson = JsonSerializer.Serialize(parsedPaths);
            }
        }

        policy.UpdatedAtUtc = DateTime.UtcNow;

        await dbContext.SaveChangesAsync();

        // Broadcast policy hot-reload to all online endpoints in this tenant
        var endpoints = await dbContext.Endpoints
            .Where(e => e.TenantId == tenantId && !string.IsNullOrEmpty(e.CurrentConnectionId))
            .ToListAsync();

        var contractPolicy = ToEndpointPolicy(policy);

        foreach (var ep in endpoints)
        {
            if (!string.IsNullOrEmpty(ep.CurrentConnectionId))
            {
                await hubContext.Clients.Client(ep.CurrentConnectionId).UpdatePolicy(contractPolicy);
            }
        }

        return Ok(policy);
    }

    public static EndpointPolicy ToEndpointPolicy(Policy? policy)
    {
        if (policy == null)
        {
            return new EndpointPolicy();
        }

        var canaryPaths = ParseStringList(policy.CanaryPathsJson);
        if (canaryPaths.Count == 0)
        {
            canaryPaths =
            [
                "Documents\\!00_sentravane_canary.docx",
                "Desktop\\!00_sentravane_canary.xlsx",
                "AppData\\!00_sentravane_canary.pdf"
            ];
        }

        var usbWhitelist = ParseUsbWhitelist(policy.UsbWhitelistJson);

        return new EndpointPolicy
        {
            CanaryTripwiresEnabled = policy.CanaryTripwiresEnabled,
            WfpQuarantineEnabled = policy.WfpQuarantineEnabled,
            RapidBurstThresholdCount = policy.RapidBurstThresholdCount > 0 ? policy.RapidBurstThresholdCount : 40,
            RapidBurstWindowSeconds = policy.RapidBurstWindowSeconds > 0 ? policy.RapidBurstWindowSeconds : 5,
            CaptureMinidumpOnIncident = policy.CaptureMinidumpOnIncident,
            UsbEnforcementEnabled = policy.UsbEnforcementEnabled,
            UsbWhitelist = usbWhitelist,
            OverrideTimeoutSeconds = policy.OverrideTimeoutSeconds > 0 ? policy.OverrideTimeoutSeconds : 20,
            CanaryRelativePaths = canaryPaths
        };
    }

    private static List<string> ParseStringList(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        try
        {
            return JsonSerializer.Deserialize<List<string>>(json)?
                .Where(p => !string.IsNullOrWhiteSpace(p))
                .ToList() ?? [];
        }
        catch
        {
            return [];
        }
    }

    private static List<UsbWhitelistEntry> ParseUsbWhitelist(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        try
        {
            return JsonSerializer.Deserialize<List<UsbWhitelistEntry>>(json) ?? [];
        }
        catch
        {
            return [];
        }
    }
}
