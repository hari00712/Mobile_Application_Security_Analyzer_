"""
manifest_parser.py
Squad A - Manifest & Permissions module.
Parses AndroidManifest.xml from an APK and flags risky permissions,
exported components, and dangerous manifest flags.
"""

import logging
logging.getLogger("androguard").setLevel(logging.CRITICAL)  # silence noisy debug logs

from androguard.core.apk import APK

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

DANGEROUS_PERMISSIONS = [
    "READ_SMS", "READ_CONTACTS", "ACCESS_FINE_LOCATION",
    "CAMERA", "RECORD_AUDIO", "READ_CALL_LOG", "WRITE_EXTERNAL_STORAGE"
]


def load_apk(apk_path: str):
    """Load and parse an APK file using androguard."""
    return APK(apk_path)


def get_permissions(apk_obj) -> list:
    """Return all permissions declared in AndroidManifest.xml."""
    return apk_obj.get_permissions()


def flag_dangerous_permissions(permissions: list) -> list:
    """
    Cross-reference declared permissions against a known 'dangerous' list.
    Dangerous permissions grant access to sensitive user data (SMS, contacts,
    location, camera, mic, call logs, storage) - apps requesting more of
    these than their function requires is a common real-world red flag.
    """
    findings = []
    for perm in permissions:
        short_name = perm.split(".")[-1]
        if short_name in DANGEROUS_PERMISSIONS:
            findings.append({
                "finding": f"Dangerous permission requested: {perm}",
                "category": "Improper Platform Usage",
                "severity": "High"
            })
    return findings


def get_exported_components(apk_obj) -> list:
    """
    List all Activities, Services, Broadcast Receivers, and Content Providers
    where exported="true". An exported component can be triggered by OTHER
    apps on the phone - if it isn't meant to be public, this is a real
    attack surface (e.g. another malicious app could launch a hidden screen
    or trigger sensitive logic).
    """
    findings = []
    tag_map = {
        "activity": "Activity",
        "service": "Service",
        "receiver": "BroadcastReceiver",
        "provider": "ContentProvider",
    }

    manifest_root = apk_obj.get_android_manifest_xml()

    for tag, comp_type in tag_map.items():
        for node in manifest_root.iter(tag):
            name = node.get(f"{ANDROID_NS}name")
            exported = node.get(f"{ANDROID_NS}exported")
            if exported == "true":
                findings.append({
                    "finding": f"Exported {comp_type}: {name}",
                    "category": "Improper Platform Usage",
                    "severity": "Medium"
                })
    return findings


def check_manifest_flags(apk_obj) -> list:
    """
    Check top-level <application> flags:
    - debuggable=true: app can be attached to a debugger in production, huge risk
    - usesCleartextTraffic=true: app allows unencrypted HTTP traffic, exposing
      data in transit to interception
    """
    findings = []
    manifest_root = apk_obj.get_android_manifest_xml()
    app_node = manifest_root.find("application")

    if app_node is not None:
        debuggable = app_node.get(f"{ANDROID_NS}debuggable")
        cleartext = app_node.get(f"{ANDROID_NS}usesCleartextTraffic")

        if debuggable == "true":
            findings.append({
                "finding": "android:debuggable=true found in manifest",
                "category": "Extraneous Functionality",
                "severity": "High"
            })
        if cleartext == "true":
            findings.append({
                "finding": "android:usesCleartextTraffic=true found in manifest",
                "category": "Insecure Communication",
                "severity": "High"
            })

        allow_backup = app_node.get(f"{ANDROID_NS}allowBackup")
        if allow_backup == "true" or allow_backup is None:
            # allowBackup defaults to true if not explicitly set - either case is a risk
            findings.append({
                "finding": "android:allowBackup is true (or unset, which defaults to true) - "
                            "app data can be extracted via adb backup on a rooted/debug-enabled device",
                "category": "Insecure Data Storage",
                "severity": "Medium"
            })

    return findings


def check_min_sdk_version(apk_obj) -> list:
    """
    Check the minimum supported Android API level. A very low minSdkVersion
    means the app still supports very old, unpatched Android versions with
    known OS-level vulnerabilities - this widens the attack surface for
    users still on those old devices.
    """
    findings = []
    manifest_root = apk_obj.get_android_manifest_xml()
    sdk_node = manifest_root.find("uses-sdk")
    if sdk_node is not None:
        min_sdk = sdk_node.get(f"{ANDROID_NS}minSdkVersion")
        if min_sdk and int(min_sdk) < 21:  # below Android 5.0 (Lollipop)
            findings.append({
                "finding": f"minSdkVersion={min_sdk} - app supports very old Android "
                            f"versions with known unpatched OS vulnerabilities",
                "category": "Improper Platform Usage",
                "severity": "Low"
            })
    return findings
