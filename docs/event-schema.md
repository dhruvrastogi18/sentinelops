
# SentinelOps Security Event Schema

## Overview

SentinelOps generates synthetic security events for ingestion into Azure Log Analytics and analysis using KQL.

Planned custom table: `SentinelOps_CL`

## Event fields

| Field | Data type | Description |
|---|---|---|
| TimeGenerated | datetime | Event timestamp in UTC |
| EventId_s | string | Unique event UUID |
| EventType_s | string | Security event category |
| Username_s | string | Account associated with the event |
| SourceIP_s | string | Source IP address |
| Location_s | string | Geographic login location |
| Status_s | string | Authentication status |
| Severity_s | string | Event severity |
| ScenarioId_s | string | Synthetic scenario identifier |
| ScenarioType_s | string | Synthetic scenario classification |

## Supported event types

- LOGIN_SUCCESS
- LOGIN_FAILURE
- PRIVILEGE_ESCALATION

## Data conventions

- Timestamps use ISO 8601 UTC format.
- Event IDs are UUID strings.
- IP addresses use documentation-only TEST-NET ranges.
- Scenario metadata supports testing and validation.
- Detection rules must not depend on synthetic scenario metadata.

## Detection rules

| Detection | Purpose |
|---|---|
| Detection 001 | Brute-force login followed by successful authentication |
| Detection 002 | Successful login from a previously unseen location |
