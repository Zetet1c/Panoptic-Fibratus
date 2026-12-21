# Add a Windows endpoint

For a stock Windows installation start with [Sensor enrollment](ENROLLMENT.md). This page covers the manual alternative.

Use the production console and a Windows 11 test VM you administer. The demo cannot receive traffic. Panoptic provisions a receiver and displays a configuration fragment. You install it locally on Windows. Nothing on the endpoint changes when you click **Generate configuration**.

## 1. Establish the route

Complete [private HTTPS](INSTALLATION.md#private-https). Windows needs outbound TCP 443 to a DNS name covered by the server certificate, for example `panoptic.home.arpa`. The reverse proxy must allow the Windows host to POST to `/api/v1/ingest` and preserve Authorization. The default loopback URL and an SSH management tunnel alone cannot serve Windows hosts on the network.

In PowerShell, check the route and identify the hostname.

```powershell
Test-NetConnection panoptic.home.arpa -Port 443
$network = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
(@($network.HostName, $network.DomainName) | Where-Object { $_ }) -join '.'
```

Use the physical DNS name including the computer's primary DNS suffix if present. For a standalone machine without a suffix this is usually just the computer name. The PowerShell value is a starting point. Fibratus uses [GetComputerNameExW](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/util/hostname/hostname_windows.go) and falls back to the host name if the call fails. The receiver checks every reported `host` against enrollment, ignoring case. Avoid aliases and display labels.

## 2. Create the enrollment

1. Sign in as an administrator. Optionally create a **Host group** and publish a [detection policy](POLICIES.md).
2. Open **All endpoints → Add endpoint**. Enter the Windows hostname. Select a group and, if desired, a published policy. An explicit endpoint policy takes precedence over the group's policy. Install exported rules locally on stock Windows sensors. The [optional build](DEPLOYMENTS.md) can retrieve eligible policies after explicit opt-in.
3. Choose **Detections** for normal operation. Fibratus evaluates local rules and can send the events marked by a match. Existing alert senders continue independently. A detection enrollment rejects any batch containing events without a nonempty `meta["rule.name"]`.
4. Enter the private HTTPS origin, for example `https://panoptic.home.arpa`. Omit the path. Select **Generate configuration**, review the destination and mode, then **Download YAML**. Keep this dialog open to check for new traffic.
5. Transfer the file securely to the administrator of this one host. The embedded password is shown once and authorizes submissions for this enrollment. Keep it out of tickets, chat, source control, shared folders, synced browser downloads and shell history.

**Raw telemetry** is for a separate isolated lab host. It sets `forward: true`, which disables local rule evaluation and local rule alerting in this Fibratus instance. Raw events can include sensitive command lines and file paths. Review [storage and retention](INSTALLATION.md#storage-settings) first. This version fixes collection mode at enrollment. Editing a group or rotating a credential does not change the mode.

## 3. Apply and confirm

Follow [Windows sensor setup](FIBRATUS_SETUP.md) for installation, certificate trust, safe merge, native validation and the benign test. Open **Verify connection** after triggering the test. It checks for a new authenticated batch since the dialog opened. If you closed the dialog, reopen the host under **All endpoints** and inspect **Sensor health → Latest receipt**, **Last detection** and **Last raw event**. Check the **Detection feed** or **Event explorer** for the actual evidence.

Recent traffic confirms a successful submission. It cannot establish sensor health or which policy is installed. A quiet detection host may have nothing to forward. See [Sensor health](SENSOR_HEALTH.md).

## Rotate a credential

Open **All endpoints**, select the host and choose **Sensor health → Rotate credential**. Verify the HTTPS address first. Completing rotation invalidates the previous password immediately. Download the new fragment, apply it in a maintenance window and confirm new traffic. If the original is lost, rotate again. To cut off a compromised enrollment, rotate and withhold the replacement until the host is trusted again. Previous backups can contain invalidated credentials.

Rotation preserves the deployment selection and resets the last management report and offers. Verify a fresh report with the replacement credential. A disconnected sensor can still load its local cache. [Clear or archive the cache](DEPLOYMENTS.md#recover-or-turn-off-delivery) before reusing an enrollment.
