# Experimental macOS protection builds

These components are excluded from normal releases. Source and portable policy checks alone cannot verify macOS enforcement. Validate on a dedicated Apple silicon test Mac with macOS 26 and Xcode 26 before deployment. Use a separate test account and synthetic documents.

Set DEADFALL_SIGN_IDENTITY to the full Developer ID Application certificate name. Enable only the capabilities covered by your signing approval, then run scripts/build.sh. Each flag defaults to off. Keep private keys and provisioning profiles outside the repository.

## Native file authorization

DEADFALL_ES=1 requests Apple's restricted Endpoint Security client entitlement for the root helper. The team must have authorization to deploy that entitlement on the installed executable. Confirm the helper launches with its signing and provisioning configuration, grant Full Disk Access and check for warnings before testing. Apple may require different packaging for your provisioning profile.

Under Tripwire settings enable denial of unapproved opens, add a custom **file** in your home folder and apply. The client targets exact paths with AUTH_OPEN. It denies opens from unapproved non-platform processes of the configured user on their own guarded regular files. A denial generates an alert. Trusted readers, learning mode and alert-only mode are respected. Directories, decoys, system services, existing file handles and broader behaviors remain under the original monitoring model. This is a limited additional control. Client setup failure leaves monitoring running with a warning if the helper itself can launch.

Test one permitted and one denied open using harmless fixtures. Confirm that alert-only mode, removing the guard and disabling prevention restore normal access. Verify the log, authorization response times, sleep and wake, load, reboot and helper restart. Do not deploy on primary user data without those checks.

## Network Guard

DEADFALL_FILTER=1 builds the content filter system extension. Set DEADFALL_HOST_PROFILE and DEADFALL_FILTER_PROFILE to the paths of the matching Developer ID provisioning profiles for local.deadfall.app and local.deadfall.app.filter. Both need content-filter-provider-systemextension. The host also needs system-extension.install. Validate the signed app and extension against their profiles. Install in Applications.

On Network exposure → Connections, enable the filter and approve the system prompts. The UI reports macOS configuration state. It does not certify packet delivery. Test blocking and removing an exact numeric IP against a controlled test service. Confirm unrelated IPv4 and IPv6 destinations work. Check reboot, upgrade and filter removal in System Settings. Disable the filter and remove the system extension in System Settings before uninstalling a test build.

Use **Block an application** to choose a signed app. The provider resolves each flow’s audit token through Security and compares the signing identifier. All copies with that identifier match. Separately signed helpers and unidentified processes are outside that app rule. IP rules apply independently to all applications. A shared IP may serve many unrelated sites.

**Lock down for 15 minutes** denies all new outbound socket flows that macOS sends to the provider. The provider checks the expiry on each flow even if the app closes. Use **End lockdown** to lift it early. Both operations preserve app and IP rules. The filter does not close existing connections or replace physical network isolation. On an isolated test Mac check a selected app and an unrelated app, expiry, early release and the behavior of existing connections.

## Disposable virtual Mac

DEADFALL_VM=1 signs the host with the virtualization entitlement. In Cage select a trusted, powered-off Apple Virtualization framework macOS guest directory containing Disk.img, AuxiliaryStorage, HardwareModel and MachineIdentifier. The last two files must hold the raw data representations from VZMacHardwareModel and VZMacMachineIdentifier. Supply a guest compatible with two virtual CPUs and 4 GiB RAM. Provision test material inside the template beforehand. Do not store live secrets there.

The runner copies these files to a private temporary folder and starts the copy with no network adapter, directory shares or clipboard sharing configured. Shut down the guest before quitting Deadfall. On a crash, leftover temporary copies may need manual cleanup. Confirm the original images remain unchanged, guest changes disappear at shutdown and the guest has no shared folders or network interface. This runner does not install a guest OS or transfer host samples.
