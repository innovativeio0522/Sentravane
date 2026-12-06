# Sentravane Fleet Platform

Enterprise-grade, driverless Windows endpoint security and autonomous ransomware containment platform built with .NET 8 LTS and C# 12.

---

## Overview

Sentravane combines real-time kernel ETW monitoring, deceptive canary tripwires, behavioral burst detection, low-level process suspension, and ephemeral Windows Filtering Platform (WFP) network isolation to halt ransomware in user space without requiring Ring-0 kernel drivers.

### Key Capabilities
- **Canary Decoy Tripwires**: Hidden formatted decoy files deployed across interactive user profiles discovered in Session 0 via the Windows registry (`ProfileList`).
- **Real-Time ETW Kernel Tracing**: Subscribes to Windows Kernel File I/O and Process events (`DiskFileIO`, `FileIOInit`, `Process`) via `Microsoft.Diagnostics.Tracing.TraceEvent`.
- **Behavioral Burst Detection**: `RapidEncryptionDetector` flags rapid multi-file modification bursts in addition to direct canary touches.
- **Atomic Process Suspension**: Freezes offending process trees using `NtSuspendProcess` and `CreateToolhelp32Snapshot`, while capturing forensic process minidumps (`dbghelp.dll!MiniDumpWriteDump`).
- **Dynamic WFP Network Isolation**: Ephemeral outbound quarantine via `fwpuclnt.dll` (`FWPM_SESSION_FLAG_DYNAMIC`) for fail-open safety across service restarts or reboots.
- **Forensic Telemetry & Encrypted Offline Store**: Collects process ancestry, SHA-256 hashes, and active TCP connections (`iphlpapi.dll`), queuing events in a DPAPI-encrypted SQLite store (`Microsoft.Data.Sqlite`) when offline.
- **Multi-Tenant Control Plane & RBAC**: ASP.NET Core Web Console and SignalR Hub (`/hubs/fleet`) with first-run `SuperAdmin` bootstrap, `TenantAdmin` isolation, PBKDF2 password hashing, atomic seat-quota licensing, and enrollment token rotation (`sentra_etk_...`).
- **Dual Database Support**: Supports SQLite (default) and PostgreSQL (`Npgsql`) via `DatabaseProvider` configuration or connection string detection, plus Docker Compose deployment.
- **Structured SIEM Webhooks**: Outbound incident dispatchers for **Generic JSON**, **Splunk HEC**, **Microsoft Sentinel**, and **Elastic Common Schema (ECS)** with URL heuristic auto-detection.
- **Automated Sensor Self-Updater**: Polls `/api/v1/fleet/version` and verifies SHA-256 checksums before executing silent `.msi` upgrades.
- **Local CLI (`sentravane`)**: Administers the local sensor service over an SDDL-secured Named Pipe (`\\.\pipe\sentravane-sensor`).

---

## Repository Structure

```text
Sentravane/
├── docs/
│   ├── designs/                   # Architectural specifications and sitemap
│   └── reviews/                   # Design review reports and audit logs
├── scripts/
│   └── install-sensor.ps1         # Windows Service registration helper
├── src/
│   ├── Sentravane.Shared/         # Domain models, enums, IPC & SignalR contracts
│   ├── Sentravane.Server.Web/     # Fleet Web API, SignalR Hub, EF Core & Web Console
│   ├── Sentravane.Sensor.Service/ # Windows Background Service (Session 0 SYSTEM)
│   └── Sentravane.Cli/            # Local Named Pipe CLI utility
├── tests/
│   └── Sentravane.Tests/          # xUnit unit and integration test suite
├── Directory.Build.props          # Shared C# 12 / .NET 8 build properties
├── Dockerfile                     # Multi-stage ASP.NET Core server container
├── docker-compose.yml             # Server + optional PostgreSQL profile
└── Sentravane.slnx                # Solution manifest
```

---

## Prerequisites

- **OS**: Windows 10 / 11 / Windows Server 2019+ (for `Sentravane.Sensor.Service` and `Sentravane.Cli`)
- **SDK**: [.NET 8.0 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)
- **Privileges**: Administrator privileges required for Kernel ETW tracing, WFP quarantine, and Named Pipe CLI commands.

---

## Getting Started

### 1. Build the Solution
```powershell
dotnet build Sentravane.slnx
```

### 2. Run the Test Suite
```powershell
dotnet test Sentravane.slnx
```

### 3. Start the Central Fleet Server

**Local development (SQLite default):**
```powershell
cd src/Sentravane.Server.Web
dotnet run
```
Open `http://localhost:5000` in your browser to complete the first-run **SuperAdmin Bootstrap**, provision a tenant organization, and generate an enrollment token.

**PostgreSQL configuration:**
Set `DatabaseProvider` to `PostgreSql` (or provide a `Host=...` / `postgres://...` connection string) in [appsettings.json](src/Sentravane.Server.Web/appsettings.json) or environment variables.

**Docker Compose:**
```powershell
# SQLite server
docker compose up -d

# Server + PostgreSQL 16
docker compose --profile postgres up -d
```

### 4. Run or Install the Windows Sensor
Configure `Sentravane:ServerUrl` and `Sentravane:EnrollmentToken` in [appsettings.json](src/Sentravane.Sensor.Service/appsettings.json), then run from an elevated Administrator prompt:
```powershell
cd src/Sentravane.Sensor.Service
dotnet run
```

To register as a Windows Service under the Service Control Manager:
```powershell
sc.exe create SentravaneSensor binPath= "F:\path\to\Sentravane.Sensor.Service.exe" start= auto
sc.exe start SentravaneSensor
```

### 5. Local Sensor CLI
From an elevated Administrator terminal:
```powershell
sentravane status      # Sensor state, armed canaries, and endpoint ID
sentravane canaries    # List monitored canary decoy paths
sentravane isolate     # Trigger dynamic WFP network quarantine
sentravane release     # Lift dynamic WFP network quarantine
sentravane diag        # Run local sensor diagnostics
```

---

## License
Proprietary / Enterprise. All rights reserved.
