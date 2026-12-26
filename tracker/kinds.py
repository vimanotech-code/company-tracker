"""Details each type of task needs. "req" fields must be filled before a task can be submitted for approval."""
import re
from urllib.parse import urlsplit


def F(key, label, type="text", req=False, help="", options=None, auth=False, task_only=False):
    return dict(key=key, label=label, type=type, req=req, help=help, options=options, auth=auth, task_only=task_only)


KEY_HELP = "A label, not the key. Store the key itself under Encrypted keys."
REF_HELP = "Filled in automatically when a key is stored under Encrypted keys. Otherwise say where it is kept."
ENVS = ["UAT", "Pre-Prod", "Prod"]

KINDS = {
    "general": ("General", []),
    "vendor": ("API / vendor integration", [
        F("vendor", "Vendor", req=True, task_only=True),
        F("api_type", "API type", "select", options=["RE API", "NON-RE API", "Other"], task_only=True),
        F("endpoint_uat", "UAT endpoint", "url", req=True, help="Full URL, such as https://uat.vendor.com/v1"),
        F("endpoint_prod", "Production endpoint", "url", help="Required before an API can be marked Live."),
        F("domain", "Domain / host", "domain", req=True, help="Such as api.vendor.com"),
        F("auth_method", "Authentication", "select", req=True, options=["API key", "OAuth 2.0", "Basic auth", "HMAC signature", "Mutual TLS", "None"]),
        F("key_name", "API key name or ID", req=True, auth=True, help=KEY_HELP),
        F("secret_ref", "Key location", req=True, auth=True, help=REF_HELP),
        F("key_expiry", "Key expiry / rotation date", "date"),
        F("ip_whitelist", "IPs to whitelist", help="Comma-separated server IPs."),
        F("callback_url", "Webhook / callback URL", "url"),
        F("rate_limit", "Rate limit", help="Such as 100 requests per minute."),
        F("docs_url", "API documentation link", "url"),
    ]),
    "document": ("Legal / compliance document", [
        F("authority", "Issuing authority", req=True),
        F("issue_date", "Issue date", "date", req=True),
        F("expiry_date", "Expiry / renewal date", "date"),
        F("storage", "Where the original is kept", req=True),
    ]),
    "register": ("Registration", [
        F("authority", "Registering authority", req=True),
        F("application_ref", "Application reference", req=True),
        F("submitted_on", "Submitted on", "date", req=True),
        F("approved_on", "Approved on", "date"),
        F("portal_url", "Portal link", "url"),
    ]),
    "infra": ("Infrastructure", [
        F("provider", "Provider", req=True, help="Such as AWS or Microsoft 365."),
        F("account_name", "Account name or ID", req=True),
        F("region", "Region"),
        F("environment", "Environment", "select", options=ENVS),
        F("host", "Server name or IP"),
        F("access_owner", "Access owner", req=True),
        F("secret_ref", "Credentials location in secrets manager", help=REF_HELP),
    ]),
    "domain": ("Domain / SSL", [
        F("domain", "Domain", "domain", req=True),
        F("registrar", "Registrar or certificate issuer", req=True),
        F("expiry_date", "Expiry date", "date", req=True),
        F("dns_provider", "DNS provider"),
        F("mapped_to", "Mapped to server or load balancer"),
    ]),
    "design": ("Brand / design", [
        F("final_link", "Final files link", "url", req=True),
        F("figma_link", "Figma link", "url"),
        F("reviewer", "Reviewed by", req=True),
    ]),
    "dev": ("Development", [
        F("repo_url", "Repository link", "url", req=True),
        F("uat_url", "UAT link", "url", req=True),
        F("prod_url", "Production link", "url"),
        F("stack", "Technology"),
        F("version", "Released version"),
    ]),
    "store": ("App store account", [
        F("account_name", "Developer account name or ID", req=True),
        F("account_owner", "Account owner", req=True),
        F("console_url", "Console link", "url"),
        F("renewal_date", "Renewal date", "date"),
        F("secret_ref", "Credentials location in secrets manager", help=REF_HELP),
    ]),
    "bank": ("Bank / payment account", [
        F("bank_name", "Bank or provider", req=True),
        F("account_type", "Account purpose", "select", req=True, options=["Disbursal", "Collection", "Current", "Other"]),
        F("account_last4", "Account number, last 4 digits", "last4", req=True, help="Only the last 4 digits."),
        F("ifsc", "IFSC", "ifsc"),
        F("activated_on", "Activated on", "date"),
    ]),
    "account": ("Business / marketing account", [
        F("platform", "Platform", req=True),
        F("account_id", "Account ID", req=True),
        F("account_owner", "Account owner", req=True),
        F("console_url", "Console link", "url"),
        F("secret_ref", "Credentials location in secrets manager", help=REF_HELP),
    ]),
    "creative": ("Creative / message template", [
        F("channel", "Channel", req=True, help="Such as SMS, WhatsApp, RCS or Meta."),
        F("template_id", "Template or creative ID", req=True),
        F("approval_ref", "Approval reference"),
        F("approved_on", "Approved on", "date", req=True),
        F("asset_link", "Asset link", "url"),
    ]),
    "tracking": ("Tracking / analytics", [
        F("tool", "Tool", req=True, help="Such as GA4, GTM, Meta Pixel or AppsFlyer."),
        F("tracking_id", "Property, pixel or app ID", req=True),
        F("installed_on", "Installed on", "url", req=True),
        F("events", "Events verified"),
    ]),
    "website": ("Website content", [
        F("page_url", "Page link", "url", req=True),
        F("content_owner", "Content owner", req=True),
        F("reviewed_by", "Compliance reviewed by"),
        F("published_on", "Published on", "date"),
    ]),
    "hire": ("Hiring", [
        F("hiring_manager", "Hiring manager", req=True),
        F("openings", "Openings"),
        F("target_date", "Target joining date", "date"),
        F("joined_on", "Actual joining date", "date"),
    ]),
    "setup": ("System / product setup", [
        F("system_url", "System link", "url", req=True),
        F("environment", "Environment", "select", req=True, options=ENVS),
        F("version", "Version"),
        F("system_owner", "System owner", req=True),
        F("secret_ref", "Credentials location in secrets manager", help=REF_HELP),
    ]),
    "docs_finance": ("Finance documents", [
        F("storage", "Secure storage location", req=True),
        F("period", "Period covered"),
        F("shared_with", "Shared with"),
        F("verified_on", "Verified on", "date"),
    ]),
}


# Starting suggestions: (effort hours, working days). Departments replace these with their own standards.
SUGGESTED = {
    "general": (8, 2), "vendor": (40, 10), "document": (6, 5), "register": (8, 10), "infra": (16, 3), "domain": (4, 2),
    "design": (24, 7), "dev": (120, 20), "store": (6, 5), "bank": (12, 10), "account": (6, 3), "creative": (8, 5),
    "tracking": (8, 3), "website": (8, 3), "hire": (30, 20), "setup": (16, 5), "docs_finance": (6, 3),
}


def fields_for(kind, entity="task"):
    fields = KINDS.get(kind, KINDS["general"])[1]
    return [f for f in fields if not (entity == "api" and f["task_only"])]


def missing_required(fields, values):
    no_auth = values.get("auth_method") == "None"
    return [f["label"] for f in fields if f["req"] and not (f["auth"] and no_auth) and not values.get(f["key"])]


def looks_like_key(value):
    """True for long random-looking strings, which are almost always real keys rather than names."""
    for token in re.split(r"[\s/:?&=.@,#]+", value):
        mixed = re.search(r"[a-z]", token) and re.search(r"[A-Z]", token) and re.search(r"\d", token)
        if (len(token) >= 24 and mixed) or re.fullmatch(r"[0-9a-fA-F]{32,}", token):
            return True
    return False


def field_problem(field, value):
    """Returns what is wrong with a value, or None."""
    kind, label = field["type"], field["label"]
    if len(value) > 500:
        return "{} is too long.".format(label)
    if looks_like_key(value):
        return "{} looks like a real key or secret, so it was not saved as plain text. Store it under Encrypted keys instead.".format(label)
    if kind == "url":
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.netloc or parts.username or parts.password:
            return "{} must be a full web address starting with https://, with no login inside it.".format(label)
    elif kind == "domain" and not re.fullmatch(r"(?=.{1,253}$)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}", value):
        return "{} must be a host name such as api.vendor.com, without https://.".format(label)
    elif kind == "select" and value not in field["options"]:
        return "Choose a valid option for {}.".format(label)
    elif kind == "last4" and not re.fullmatch(r"\d{4}", value):
        return "{}: enter exactly 4 digits, not the full account number.".format(label)
    elif kind == "ifsc" and not re.fullmatch(r"[A-Za-z]{4}0[A-Za-z0-9]{6}", value):
        return "{} must be an 11-character code such as HDFC0001234.".format(label)
    elif kind == "date" and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        return "{} is not a valid date.".format(label)
    return None
