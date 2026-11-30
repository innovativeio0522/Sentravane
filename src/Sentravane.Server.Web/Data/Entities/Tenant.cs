using System.ComponentModel.DataAnnotations;
using Sentravane.Shared.Models;

namespace Sentravane.Server.Web.Data.Entities;

public class Tenant
{
    [Key]
    public string Id { get; set; } = Guid.NewGuid().ToString("N");

    [Required]
    public string Name { get; set; } = string.Empty;

    public string EnrollmentToken { get; set; } = Guid.NewGuid().ToString("N");

    public DateTime EnrollmentTokenExpiresUtc { get; set; } = DateTime.UtcNow.AddDays(30);

    public int MaxSeats { get; set; } = 50;

    public int UsedSeats { get; set; } = 0;

    public bool IsActive { get; set; } = true;

    public DateTime? LicenseExpiresAtUtc { get; set; }

    public string? WebhookUrl { get; set; }

    public SiemFormat WebhookFormat { get; set; } = SiemFormat.GenericJson;

    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;

    public List<Endpoint> Endpoints { get; set; } = [];

    public List<User> Users { get; set; } = [];
}
