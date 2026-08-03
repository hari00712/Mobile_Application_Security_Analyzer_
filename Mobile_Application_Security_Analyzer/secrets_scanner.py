"""
secrets_scanner.py
Squad B - Secrets Scanning module.
Scans extracted string resources from an APK for hardcoded secrets like
API keys, tokens, and passwords using regex patterns.
"""

import re

SECRET_PATTERNS = {
    "AWS Access Key":  r"AKIA[0-9A-Z]{16}",
    "Generic API Key": r"(?i)(api[_-]?key|apikey)['\"]?\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
    "Bearer Token":    r"(?i)bearer\s+[A-Za-z0-9\-\._~\+\/]{20,}",
    "Hardcoded Password": r"(?i)(password|passwd|pwd)['\"]?\s*[:=]\s*['\"][^'\"]{4,}['\"]",
    "Generic Secret":  r"(?i)(secret|token)['\"]?\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]",
}

# Weak/deprecated cryptographic algorithms - maps to OWASP "Insufficient Cryptography"
WEAK_CRYPTO_PATTERNS = {
    "MD5 (broken hash algorithm)": r"\bMD5\b",
    "SHA1 (weak hash algorithm)": r"\bSHA-?1\b",
    "DES (broken cipher)": r"\bDES\b(?!ede)",
    "RC4 (broken stream cipher)": r"\bRC4\b",
    "ECB cipher mode (insecure)": r"AES/ECB|ECB/NoPadding|Cipher\.getInstance\([\"']\w+/ECB",
}

# Plaintext HTTP URLs - maps to OWASP "Insecure Communication"
CLEARTEXT_URL_PATTERN = r"http://[^\s\"'<>]{4,}"


def get_all_code_strings(apk_obj) -> list:
    """
    Extract every string constant embedded in the app's compiled code (DEX
    bytecode), not just resource files. This catches secrets, crypto
    algorithm names, and URLs that are hardcoded directly in Java/Kotlin
    source - which resource-file scanning alone misses.
    """
    from androguard.core.dex import DEX
    all_strings = []
    try:
        for dex_bytes in apk_obj.get_all_dex():
            d = DEX(dex_bytes)
            all_strings.extend(d.get_strings())
    except Exception:
        pass
    return all_strings


def get_all_text_blobs(apk_obj) -> list:
    """Collect text from resource strings, config files, AND code strings."""
    all_text_blobs = []

    try:
        arsc = apk_obj.get_android_resources()
        if arsc:
            for package_name in arsc.get_packages_names():
                for locale in arsc.get_locales(package_name):
                    try:
                        res_strings = arsc.get_string_resources(package_name, locale)
                        all_text_blobs.append(res_strings.decode(errors="ignore") if isinstance(res_strings, bytes) else str(res_strings))
                    except Exception:
                        continue
    except Exception:
        pass

    for filename in apk_obj.get_files():
        if filename.endswith((".xml", ".json", ".txt", ".properties", ".cfg")):
            try:
                content = apk_obj.get_file(filename)
                all_text_blobs.append(content.decode(errors="ignore"))
            except Exception:
                continue

    all_text_blobs.extend(get_all_code_strings(apk_obj))

    return all_text_blobs


def scan_for_secrets(apk_obj) -> list:
    """
    Scan resource strings AND compiled code strings for patterns that
    resemble hardcoded API keys, tokens, or passwords. Hardcoded secrets
    inside an APK are a real risk because any APK can be decompiled -
    anything typed directly into the code or resources is effectively
    public once the app ships.
    """
    findings = []
    combined_text = "\n".join(get_all_text_blobs(apk_obj))

    for secret_type, pattern in SECRET_PATTERNS.items():
        matches = re.findall(pattern, combined_text)
        for match in matches[:5]:  # cap to avoid flooding the report
            findings.append({
                "finding": f"Possible {secret_type} found in app code/resources",
                "category": "Insufficient Cryptography",
                "severity": "High"
            })

    return findings


def scan_for_weak_crypto(apk_obj) -> list:
    """
    Scan code strings for references to broken/deprecated cryptographic
    algorithms (MD5, SHA1, DES, RC4, ECB mode). These are still
    mathematically "encryption" but are considered broken by modern
    standards and provide a false sense of security.
    """
    findings = []
    combined_text = "\n".join(get_all_text_blobs(apk_obj))
    seen = set()

    for algo_name, pattern in WEAK_CRYPTO_PATTERNS.items():
        if re.search(pattern, combined_text) and algo_name not in seen:
            seen.add(algo_name)
            findings.append({
                "finding": f"Weak cryptographic algorithm referenced in app code: {algo_name}",
                "category": "Insufficient Cryptography",
                "severity": "Medium"
            })

    return findings


def scan_for_cleartext_urls(apk_obj) -> list:
    """
    Scan code strings for hardcoded plaintext (http://) URLs. Even if the
    manifest doesn't explicitly allow cleartext traffic, a hardcoded HTTP
    endpoint in the code means that specific connection is unencrypted
    regardless of manifest settings.
    """
    findings = []
    combined_text = "\n".join(get_all_text_blobs(apk_obj))

    # Exclude common noisy third-party SDK URLs (analytics/ad libraries)
    # so the report stays focused on URLs relevant to the app itself.
    noisy_domains = ["goo.gl", "google.com", "googleapis.com", "w3.org", "apache.org"]

    matches = re.findall(CLEARTEXT_URL_PATTERN, combined_text)
    unique_matches = list(dict.fromkeys(matches))  # dedupe, preserve order
    relevant_matches = [m for m in unique_matches if not any(d in m for d in noisy_domains)]

    for url in relevant_matches[:5]:
        findings.append({
            "finding": f"Hardcoded plaintext HTTP URL found in code: {url}",
            "category": "Insecure Communication",
            "severity": "Medium"
        })

    return findings
