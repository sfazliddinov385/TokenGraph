# Possible device token replay

Synthetic lab case D

The same device DEV-FIN-04 appears on windows and linux for alex@northwind.example. Confirm ownership and network history. [WAM-D1, CLOUD-D1, CORR-D1]
Before policy check: Finance browser access requires phishing-resistant MFA — gap. Require phishing-resistant MFA for finance browser access. [before/CA-FIN]
Before policy check: Security-info registration requires MFA — gap. Enable the MFA policy for security-info registration. [before/snapshot]
Before policy check: Records browser access requires MFA in both employee groups — gap. Cover the pilot group in the records MFA policy. [before/CA-RECORDS]
Before policy check: Device-code access to finance is blocked — gap. Enable the finance device-code block policy. [before/snapshot]
Before policy check: Native records access requires a protected token or is blocked — gap. Require protected sessions on the supported profile and block unsupported native profiles. [before/CA-BIND]
After policy check: Finance browser access requires phishing-resistant MFA — covered. [after/CA-FIN]
After policy check: Security-info registration requires MFA — covered. [after/CA-REG]
After policy check: Records browser access requires MFA in both employee groups — covered. [after/CA-RECORDS]
After policy check: Device-code access to finance is blocked — covered. [after/CA-DEVICE]
After policy check: Native records access requires a protected token or is blocked — covered. [after/CA-BIND, after/CA-NATIVE]

Proposed response
1. review | DEV-FIN-04 | Confirm ownership and corroborate the device finding before considering disablement. Review impact with the device owner. [CLOUD-D1]
   Update-MgDevice -DeviceId $verifiedDirectoryDeviceObjectId -BodyParameter @{accountEnabled=$false}
