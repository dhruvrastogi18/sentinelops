
resource "azapi_resource" "sentinelops_dcr" {
  type      = "Microsoft.Insights/dataCollectionRules@2024-03-11"
  name      = "${var.project_name}-${var.environment}-dcr"
  parent_id = azurerm_resource_group.main.id
  location  = var.location

  body = {
    kind = "Direct"

    properties = {
      streamDeclarations = {
        "Custom-SentinelOps" = {
          columns = [
            { name = "timestamp", type = "datetime" },
            { name = "event_id", type = "string" },
            { name = "event_type", type = "string" },
            { name = "username", type = "string" },
            { name = "source_ip", type = "string" },
            { name = "location", type = "string" },
            { name = "status", type = "string" },
            { name = "severity", type = "string" },
            { name = "scenario_id", type = "string" },
            { name = "scenario_type", type = "string" }
          ]
        }
      }

      destinations = {
        logAnalytics = [
          {
            name                = "sentinelops-workspace"
            workspaceResourceId = azurerm_log_analytics_workspace.main.id
          }
        ]
      }

      dataFlows = [
        {
          streams      = ["Custom-SentinelOps"]
          destinations = ["sentinelops-workspace"]

          transformKql = join(" ", [
            "source",
            "| project",
            "TimeGenerated = now(),",
            "EventTimestamp_t = todatetime(['timestamp']),",
            "EventId_s = tostring(event_id),",
            "EventType_s = tostring(event_type),",
            "Username_s = tostring(username),",
            "SourceIP_s = tostring(source_ip),",
            "Location_s = tostring(location),",
            "Status_s = tostring(status),",
            "Severity_s = tostring(severity),",
            "ScenarioId_s = tostring(scenario_id),",
            "ScenarioType_s = tostring(scenario_type)"
          ])

          outputStream = "Custom-SentinelOps_CL"
        }
      ]
    }
  }

  depends_on = [
    azurerm_log_analytics_workspace_table_custom_log.security_events
  ]
}
