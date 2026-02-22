using Azure.Core;
using Azure.Identity;
using Azure.Monitor.Ingestion;
using Azure.Security.KeyVault.Secrets;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;
using System.Text.Json;

namespace KeyVaultExpiryMonitor
{
    public class KeyVaultMonitorFunction
    {
        private readonly ILogger<KeyVaultMonitorFunction> _logger;

        public KeyVaultMonitorFunction(ILogger<KeyVaultMonitorFunction> logger)
        {
            _logger = logger;
        }

        // Runs daily at 8:00 AM. Adjust the cron expression as needed.
        [Function("KeyVaultMonitorFunction")]
        public async Task Run([TimerTrigger("0 */5 * * * *")] TimerInfo myTimer)
        {
            _logger.LogInformation("KeyVault expiry monitor started at: {time}", DateTime.UtcNow);

            // --- Read configuration from environment variables (App Settings in Azure) ---
            var subscriptionId = Environment.GetEnvironmentVariable("SubscriptionId");
            var dcrImmutableId = Environment.GetEnvironmentVariable("DcrImmutableId")!;
            var dceEndpoint = Environment.GetEnvironmentVariable("DceEndpoint")!;
            var dcrStreamName = Environment.GetEnvironmentVariable("DcrStreamName")!;
            var keyVaultNames = Environment.GetEnvironmentVariable("KeyVaultNames")?
                .Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Select(name => name.Trim())
                .ToHashSet(StringComparer.OrdinalIgnoreCase); // For quick lookup, if specified
            int expiryWarningDays = int.Parse(Environment.GetEnvironmentVariable("ExpiryWarningDays") ?? "30");

            // --- Use Managed Identity for all Azure authentication ---
            var credential = new DefaultAzureCredential();

            // --- Set up Log Analytics ingestion client ---
            var logsClient = new LogsIngestionClient(new Uri(dceEndpoint), credential);

            var logEntries = new List<object>();

            // --- Loop through Key Vaults ---
            _logger.LogInformation("Scanning subscription: {subscriptionId}", subscriptionId);

                try
                {
                    if (keyVaultNames != null && keyVaultNames.Count > 0)
                    {
                        _logger.LogInformation("Filtering for specified Key Vaults");

                        foreach (var vaultName in keyVaultNames)
                        {

                            var vaultUri = new Uri($"https://{vaultName.Trim()}.vault.azure.net");

                            _logger.LogInformation("Checking Key Vault: {vaultName}", vaultName);

                            try
                            {
                                var secretClient = new SecretClient(vaultUri, credential);

                                // List all secrets
                                await foreach (var secretProperties in secretClient.GetPropertiesOfSecretsAsync())
                                {
                                    // Skip disabled secrets
                                    if (secretProperties.Enabled == false) continue;

                                    var expiryDate = secretProperties.ExpiresOn;
                                    DateTime? expiryUtc = expiryDate?.UtcDateTime;
                                    int? daysUntilExpiry = null;
                                    string status;

                                    if (expiryUtc.HasValue)
                                    {
                                        daysUntilExpiry = (int)(expiryUtc.Value - DateTime.UtcNow).TotalDays;

                                        if (daysUntilExpiry < 0)
                                            status = "Expired";
                                        else if (daysUntilExpiry <= expiryWarningDays)
                                            status = "ExpiringSoon";
                                        else
                                            status = "OK";

                                        // Only log if expired or expiring soon
                                        if (daysUntilExpiry > expiryWarningDays) continue;
                                    }
                                    else
                                    {
                                        // No expiry set — log it so you're aware
                                        status = "NoExpiry";
                                    }

                                    logEntries.Add(new
                                    {
                                        TimeGenerated = DateTime.UtcNow.ToString("o"),
                                        KeyVaultName = vaultName,
                                        SecretName = secretProperties.Name,
                                        ExpiryDate = expiryUtc?.ToString("o") ?? "N/A",
                                        DaysUntilExpiry = daysUntilExpiry ?? -9999, // -9999 means no expiry set
                                        SubscriptionId = subscriptionId,
                                        Status = status
                                    });
                                }
                            }
                            catch (Exception ex)
                            {
                                _logger.LogError(ex, "Error reading secrets from Key Vault {vaultName}", vaultName);
                            }
                        }
                    }
                    else
                    {
                        _logger.LogInformation("No specific Key Vault names provided. Scanning all Key Vaults in the subscription.");
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Error scanning in {subscriptionId}", subscriptionId);
                }


            // --- Send all log entries to Log Analytics in one batch ---
            if (logEntries.Count > 0)
            {
                _logger.LogInformation("Sending {count} log entries to Log Analytics", logEntries.Count);

                var jsonData = JsonSerializer.Serialize(logEntries);
                var content = new BinaryData(jsonData);

                await logsClient.UploadAsync(dcrImmutableId, dcrStreamName, RequestContent.Create(content));

                _logger.LogInformation("Log entries sent successfully.");
            }
            else
            {
                _logger.LogInformation("No secrets found matching the criteria.");
            }
        }
    }
}