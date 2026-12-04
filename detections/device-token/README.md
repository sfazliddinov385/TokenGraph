# Possible device token reuse

Open `InsideId` and `OutsideId` in the Entra sign-in tables. Check the account, device ID, managed state, reported operating system, token type, source addresses and UTC times. Verify the managed Windows sign-in occurred first. Confirm that the managed-network setting includes the intended IPv4 ranges.

**Triage.** Compare the device with endpoint inventory. Ask whether a VPN, proxy, browser or device-reporting change explains the pair. Escalate unexplained conflicting observations with both source IDs. Device ownership and independent endpoint evidence matter before containment.

**Control and limit.** The fixture includes an earlier outside sign-in, a sign-in beyond the ten-minute window and a managed-network comparison. The rule needs usable device IDs on both sides. A match alone cannot establish token theft.

[Rule](rule.yaml) · [Fixture](../../tests/native/device-token.json)
