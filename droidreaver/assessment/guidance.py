"""General remediation guidance per weakness class, for findings that have no fix written yet.

Used only when neither the tester nor the agent wrote a remediation (for example in a session from
before the agent recorded one). The class is matched on the finding's title, first match wins, so the
report always labels it as general guidance to be checked against the app. No match gives no text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Guidance:
    name: str
    pattern: re.Pattern[str]
    steps: tuple[str, ...]
    reference: str
    example: str = ""  # Java or XML shown under the steps


def _g(name: str, pattern: str, steps: tuple[str, ...], reference: str, example: str = "") -> Guidance:
    return Guidance(name, re.compile(pattern, re.I), steps, reference, example)


GUIDANCE: tuple[Guidance, ...] = (
    _g("OAuth flow without state", r"\boauth\b.*\b(state|csrf)\b|\bstate parameter\b", (
        "Generate a random, single-use state value for every authorization request and keep it until the redirect.",
        "Reject any redirect whose state is missing or different, before the code is exchanged.",
        "Keep PKCE. It protects the code, not the user's session, so it does not replace state.",
    ), "CWE-352, MASVS-AUTH",
       'String state = UUID.randomUUID().toString();\n'
       'prefs.edit().putString("oauth_state", state).apply();\n'
       'authUri.appendQueryParameter("state", state);\n\n'
       '// in the redirect handler, before using the code\n'
       'String expected = prefs.getString("oauth_state", null);\n'
       'prefs.edit().remove("oauth_state").apply();\n'
       'if (expected == null || !expected.equals(uri.getQueryParameter("state"))) return;'),
    _g("Object access by identifier", r"\bidor\b|\bbola\b|insecure direct object|object[- ]level auth", (
        "On the server, check for every request that the authenticated user may access the requested object.",
        "Take the user's own ID from the verified token, not from the path, query or body.",
        "Add a test that uses one account's token with another account's identifier and expects 403 or 404.",
    ), "CWE-639, MASVS-AUTH"),
    _g("State change over GET", r"\b(via|over|using|with|by) (http )?get\b|state[- ]chang\w+ .*\bget\b", (
        "Move operations that change data to POST, PUT or DELETE, and make the server refuse them over GET.",
        "Send identifiers and tokens in the request body or headers, so they do not end up in URLs and logs.",
    ), "CWE-598, CWE-650, MASVS-NETWORK"),
    _g("Hardcoded secret", r"hard-?coded|\bembedded (key|secret|credential)|baked into|static .*\b(key|secret|token)\b"
                           r"|(key|secret|credential)s? in (the )?(apk|code|manifest|resources)", (
        "Treat the value as public: revoke and replace it, because everyone who has the APK has it.",
        "Move privileged calls behind your own server, and authenticate the user there rather than the app build.",
        "Keys that must ship, such as Maps keys, should be restricted by package name, signing certificate and API.",
    ), "CWE-798, MASVS-CRYPTO"),
    _g("Endpoint without authentication", r"unauthenticated|unprotected|(no|without|missing|lacks?) (user )?auth"
                                         r"|authentication (is )?missing", (
        "Require a valid user or service token on the server for this endpoint, and check it on every request.",
        "Limit the request rate, and return only the fields the caller needs.",
    ), "CWE-306, MASVS-AUTH"),
    _g("Sensitive data stored in plaintext", r"(plain ?text|unencrypted|clear ?text|insecure).*(stor|shared ?pref|sqlite|"
                                             r"database|file|token)|shared ?pref.*(token|secret|password)", (
        "Do not store what you do not need. Prefer short-lived tokens, and clear them at logout.",
        "Encrypt what stays with a key held in the Android Keystore, for example with Tink and DataStore. "
        "EncryptedSharedPreferences is deprecated, so avoid it for new code.",
        "Exclude the file from backups with dataExtractionRules and fullBackupContent.",
        "Revoke tokens that were already stored in plaintext.",
    ), "CWE-312, MASVS-STORAGE"),
    _g("WebView loads untrusted content", r"web ?view|javascript ?interface", (
        "Before loadUrl, allow only https and an exact list of hosts. Open anything else in the browser.",
        "Turn off JavaScript, file access and mixed content where the page does not need them.",
        "Send tokens only to those exact hosts, and expose no JavaScript interface to pages you do not control.",
    ), "CWE-749, CWE-939, MASVS-PLATFORM",
       'Uri uri = Uri.parse(url);\n'
       'if ("https".equals(uri.getScheme()) && ALLOWED_HOSTS.contains(uri.getHost())) {\n'
       '    webView.loadUrl(url);\n'
       '}'),
    _g("Deep link input is not validated", r"deep[- ]?link|\buri\b.*(forward|inject|saniti|valid)|open redirect"
                                         r"|(custom )?url scheme", (
        "Parse the link in one place, and accept only known hosts, paths and parameters.",
        "Build a new Intent with the validated values instead of forwarding the incoming data and extras.",
        "Use verified App Links (https with autoVerify) instead of a custom scheme for anything sensitive.",
    ), "CWE-939, CWE-20, MASVS-PLATFORM",
       '// instead of next.setData(getIntent().getData()); next.putExtras(getIntent());\n'
       'Uri in = getIntent().getData();\n'
       'if (in != null && ALLOWED_HOSTS.contains(in.getHost()) && ROUTES.containsKey(in.getPath())) {\n'
       '    startActivity(new Intent(this, ROUTES.get(in.getPath())));\n'
       '}'),
    _g("Cleartext traffic allowed", r"clear ?text|\bhttp traffic\b|unencrypted (traffic|connection)", (
        "Set cleartextTrafficPermitted to false in the base config of the network security config.",
        "If one host still needs HTTP, allow only that host, and plan its move to HTTPS.",
    ), "CWE-319, MASVS-NETWORK",
       '<network-security-config>\n    <base-config cleartextTrafficPermitted="false" />\n</network-security-config>'),
    _g("TLS certificate checks", r"certificate|\bpinning\b|trust ?manager|hostname ?verif|\btls\b|\bssl\b", (
        "Use the platform's default certificate and hostname checks, and remove any custom ones that accept everything.",
        "For high-risk hosts, consider pinning in the network security config, with a backup pin and an expiry date.",
    ), "CWE-295, MASVS-NETWORK"),
    _g("Debuggable build", r"debuggable|debug build", (
        "Set android:debuggable to false, or leave it out, and ship only the release build type.",
        "Add a build check that fails when the release manifest is debuggable.",
    ), "CWE-489, MASVS-RESILIENCE"),
    _g("App data in backups", r"\bback-?ups?\b", (
        "Set android:allowBackup to false, or exclude sensitive files with dataExtractionRules and fullBackupContent.",
        "Check the result with a backup of a signed-in test account.",
    ), "CWE-921, MASVS-STORAGE"),
    _g("SQL injection", r"sql ?injection|raw ?query", (
        "Use bound parameters (selectionArgs or Room), and never build SQL from input strings.",
        "In a content provider, also check projection and sort order against a fixed list.",
    ), "CWE-89, MASVS-CODE"),
    _g("Path traversal", r"path traversal|directory traversal|zip ?slip", (
        "Resolve the canonical path, and refuse anything outside the intended directory.",
        "Do not use names from outside the app as file names.",
    ), "CWE-22, MASVS-CODE"),
    _g("Weak cryptography", r"\b(md5|sha-?1|des|ecb|rc4)\b|weak (crypto|cipher|hash|encryption)|static iv|insecure random", (
        "Use AES-GCM with a random nonce, SHA-256 or better, and SecureRandom.",
        "Generate and keep keys in the Android Keystore. Re-encrypt data that used the old scheme.",
    ), "CWE-327, MASVS-CRYPTO"),
    _g("Sensitive data in logs", r"\blog(s|cat|ging|ged)?\b.*(token|password|secret|sensitive|credential|pii)"
                                 r"|(token|password|secret|sensitive|credential|pii).*\blog(s|cat|ging|ged)?\b", (
        "Remove the log statement, or mask the value before logging it.",
        "Strip debug logging from release builds, for example with an R8 rule.",
    ), "CWE-532, MASVS-STORAGE"),
    _g("Exported component", r"export|without permission", (
        "Set android:exported to false when no other app needs the component.",
        "If only your own apps need it, protect it with a permission of protectionLevel signature.",
        "If it must stay open, check the caller and every extra, and require a login before showing or changing data.",
    ), "CWE-926, MASVS-PLATFORM",
       '<activity\n    android:name=".InternalActivity"\n    android:exported="false" />'),
)


def guidance_for(title: str) -> Guidance | None:
    """General guidance for the weakness named in ``title``, or None when no class matches."""
    return next((g for g in GUIDANCE if g.pattern.search(title or "")), None)
